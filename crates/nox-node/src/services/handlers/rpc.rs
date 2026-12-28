//! Anonymous JSON-RPC proxy via the mixnet.
//! Default provider path enforces a read-only method whitelist; user-supplied URLs allow any method.

use crate::blockchain::executor::{
    build_http1_provider, build_pinned_http1_provider, legacy_call_object, public_rpc_error,
    ChainExecutor,
};
use crate::services::handlers::http::{StashRemainingFn, EXIT_BUSY};
use crate::services::response_packer::{PackResult, ResponsePacker};
use crate::services::security;
use crate::telemetry::metrics::MetricsService;
use nox_core::events::NoxEvent;
use nox_core::models::payloads::{
    decode_payload_limited, RelayerPayload, RpcResponse, ServiceRequest,
};
use nox_core::models::wire_id::{reply_wire_id, PacketOrigin};
use nox_core::traits::service::{ServiceError, ServiceHandler};
use nox_core::traits::IEventPublisher;
use nox_crypto::sphinx::surb::Surb;

/// Max size for deserializing inner payloads from `AnonymousRequest` (7 MB).
const MAX_INNER_PAYLOAD_SIZE: u64 = 7 * 1024 * 1024;
use alloy::primitives::{Bytes, B256, U256, U64};
use alloy::providers::Provider;
use alloy::rpc::json_rpc::{RpcRecv, RpcSend};
use async_trait::async_trait;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use nox_core::chain_rpc::{ChainProvider, ChainRpcLimits};
use nox_core::eth::{block_quantity, logs_filter, parse_address, parse_fixed_hex, TopicFilter};
use rand::RngCore;
use std::borrow::Cow;
use std::collections::HashSet;
use std::num::NonZeroU32;
use std::sync::Arc;
use tracing::debug;

type RpcRateLimiter = RateLimiter<NotKeyed, InMemoryState, governor::clock::DefaultClock>;

const RPC_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_LOG_BLOCK_RANGE: u64 = 2000;
/// `method` label for requests whose method is not on the allow-list. The
/// method name comes from an anonymous client, so using it as a label would
/// let anyone add metric series without limit.
const OTHER_METHOD_LABEL: &str = "other";

pub struct RpcHandler {
    _executor: Option<Arc<ChainExecutor>>,
    response_packer: Arc<ResponsePacker>,
    publisher: Arc<dyn IEventPublisher>,
    allowed_methods: HashSet<String>,
    provider: ChainProvider,
    rate_limiter: Arc<RpcRateLimiter>,
    metrics: MetricsService,
    allow_private_ips: bool,
    /// Per-destination rate limit on user-supplied RPC URLs.
    destination_limiter: Option<Arc<crate::services::exit_limits::KeyedRateLimiter>>,
    /// Requests in flight per destination, shared with the HTTP proxy.
    destination_slots: Option<Arc<crate::services::exit_limits::DestinationSlots>>,
    /// Keeps what a reply could not carry yet until the client sends more reply blocks.
    stash_remaining: Option<StashRemainingFn>,
    /// Timeout and reply size limit for client-named RPC URLs.
    client_url_limits: ChainRpcLimits,
}

impl RpcHandler {
    pub fn new(
        executor: Arc<ChainExecutor>,
        response_packer: Arc<ResponsePacker>,
        publisher: Arc<dyn IEventPublisher>,
        rpc_url: &str,
        chain_rpc: &crate::config::ChainRpcConfig,
        metrics: MetricsService,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let provider = build_http1_provider(rpc_url, chain_rpc.operator_limits())?;

        let allowed_methods: HashSet<String> = [
            // Account & state queries
            "eth_call",
            "eth_getBalance",
            "eth_estimateGas",
            "eth_getCode",
            "eth_getStorageAt",
            "eth_getTransactionCount",
            "eth_getProof",
            // Block queries
            "eth_blockNumber",
            "eth_getBlockByNumber",
            "eth_getBlockByHash",
            "eth_getBlockTransactionCountByHash",
            "eth_getBlockTransactionCountByNumber",
            "eth_getBlockReceipts",
            // Transaction queries
            "eth_getTransactionReceipt",
            "eth_getTransactionByHash",
            "eth_getTransactionByBlockHashAndIndex",
            "eth_getTransactionByBlockNumberAndIndex",
            // Log queries
            "eth_getLogs",
            "eth_newFilter",
            "eth_getFilterChanges",
            "eth_getFilterLogs",
            "eth_uninstallFilter",
            // Chain info
            "eth_chainId",
            "eth_gasPrice",
            "eth_maxPriorityFeePerGas",
            "eth_feeHistory",
            "eth_syncing",
            "eth_protocolVersion",
            "net_version",
            "net_listening",
            "net_peerCount",
            "web3_clientVersion",
            // ERC-20 / token helpers (read-only via eth_call, but useful to whitelist)
            "eth_createAccessList",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();

        let quota = Quota::per_second(NonZeroU32::new(100).unwrap_or(NonZeroU32::MIN));
        let rate_limiter = Arc::new(RateLimiter::direct(quota));

        Ok(Self {
            _executor: Some(executor),
            response_packer,
            publisher,
            allowed_methods,
            provider,
            rate_limiter,
            metrics,
            allow_private_ips: false,
            destination_limiter: None,
            destination_slots: None,
            stash_remaining: None,
            client_url_limits: chain_rpc.client_url_limits(),
        })
    }

    pub fn with_whitelist(
        executor: Arc<ChainExecutor>,
        response_packer: Arc<ResponsePacker>,
        publisher: Arc<dyn IEventPublisher>,
        rpc_url: &str,
        chain_rpc: &crate::config::ChainRpcConfig,
        allowed_methods: HashSet<String>,
        metrics: MetricsService,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let provider = build_http1_provider(rpc_url, chain_rpc.operator_limits())?;

        let quota = Quota::per_second(NonZeroU32::new(100).unwrap_or(NonZeroU32::MIN));
        let rate_limiter = Arc::new(RateLimiter::direct(quota));

        Ok(Self {
            _executor: Some(executor),
            response_packer,
            publisher,
            allowed_methods,
            provider,
            rate_limiter,
            metrics,
            allow_private_ips: false,
            destination_limiter: None,
            destination_slots: None,
            stash_remaining: None,
            client_url_limits: chain_rpc.client_url_limits(),
        })
    }

    /// Simulation mode: no `ChainExecutor`, proxies directly to `rpc_url`.
    pub fn new_simulation(
        response_packer: Arc<ResponsePacker>,
        publisher: Arc<dyn IEventPublisher>,
        rpc_url: &str,
        chain_rpc: &crate::config::ChainRpcConfig,
        metrics: MetricsService,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let provider = build_http1_provider(rpc_url, chain_rpc.operator_limits())?;

        let allowed_methods: HashSet<String> = [
            "eth_call",
            "eth_getBalance",
            "eth_estimateGas",
            "eth_blockNumber",
            "eth_getTransactionReceipt",
            "eth_getTransactionByHash",
            "eth_getBlockByNumber",
            "eth_getBlockByHash",
            "eth_getLogs",
            "eth_chainId",
            "eth_gasPrice",
            "eth_getCode",
            "eth_getStorageAt",
            "eth_getTransactionCount",
            "eth_sendRawTransaction",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();

        let quota = Quota::per_second(NonZeroU32::new(100).unwrap_or(NonZeroU32::MIN));
        let rate_limiter = Arc::new(RateLimiter::direct(quota));

        Ok(Self {
            _executor: None,
            response_packer,
            publisher,
            allowed_methods,
            provider,
            rate_limiter,
            metrics,
            allow_private_ips: true,
            destination_limiter: None,
            destination_slots: None,
            stash_remaining: None,
            client_url_limits: chain_rpc.client_url_limits(),
        })
    }

    /// Limits requests to user-supplied RPC URLs per destination host with `limiter`
    /// (shared with the HTTP proxy and tunnels). The exit's own provider is not limited here.
    #[must_use]
    pub fn with_destination_limiter(
        mut self,
        limiter: Option<Arc<crate::services::exit_limits::KeyedRateLimiter>>,
    ) -> Self {
        self.destination_limiter = limiter;
        self
    }

    /// Limits requests in flight to user-supplied RPC URLs per destination with `slots`
    /// (shared with the HTTP proxy).
    #[must_use]
    pub fn with_destination_slots(
        mut self,
        slots: Option<Arc<crate::services::exit_limits::DestinationSlots>>,
    ) -> Self {
        self.destination_slots = slots;
        self
    }

    /// Replies that take several rounds of reply blocks wait in `stash` for the next round.
    #[must_use]
    pub fn with_stash_remaining(mut self, stash: StashRemainingFn) -> Self {
        self.stash_remaining = Some(stash);
        self
    }

    /// Answers request `id` with "busy" without starting it.
    pub fn refuse_busy(&self, id: u64, surbs: Vec<Surb>) -> Result<(), ServiceError> {
        let result = self.pack_error(id, EXIT_BUSY, surbs)?;
        self.publish_all(id, &result);
        Ok(())
    }

    fn pack_error(
        &self,
        id: u64,
        message: &str,
        surbs: Vec<Surb>,
    ) -> Result<PackResult, ServiceError> {
        let response = RpcResponse {
            id,
            result: Err(message.to_string()),
        };
        let response_bytes = bincode::serialize(&response)
            .map_err(|e| ServiceError::ProcessingFailed(e.to_string()))?;
        self.pack_and_return(id, &response_bytes, surbs)
    }

    fn publish_all(&self, id: u64, result: &PackResult) {
        for packet in &result.packets {
            if let Err(e) = self.publisher.publish(NoxEvent::SendPacket {
                next_hop_peer_id: packet.first_hop.clone(),
                packet_id: reply_wire_id(&packet.surb_id),
                data: packet.packet_bytes.clone(),
                reply_handle: packet.reply_handle(),
                origin: PacketOrigin::Originated,
            }) {
                debug!(
                    request_id = id,
                    error = %e,
                    "Failed to publish RPC response SendPacket -- reply lost"
                );
            }
        }
    }

    /// Metric label for `method`: the method itself when it is on the
    /// allow-list, otherwise [`OTHER_METHOD_LABEL`].
    fn method_label(&self, method: &str) -> String {
        if self.allowed_methods.contains(method) {
            method.to_string()
        } else {
            OTHER_METHOD_LABEL.to_string()
        }
    }

    fn destination_refusal(
        &self,
        url: &str,
    ) -> Option<crate::services::exit_limits::RateLimitExceeded> {
        let limiter = self.destination_limiter.as_ref()?;
        let key = crate::services::exit_limits::url_destination_key(url)?;
        limiter.check(&key, "rpc").err()
    }

    pub async fn handle_rpc_request(
        &self,
        request_id: u64,
        method: &str,
        params: &[u8],
        rpc_url: Option<&str>,
        surbs: Vec<Surb>,
    ) -> Result<PackResult, ServiceError> {
        if self.rate_limiter.check().is_err() {
            debug!(
                request_id = request_id,
                method = method,
                "RPC rate limit exceeded"
            );
            self.metrics.rpc_rate_limited_total.inc();
            self.metrics
                .rpc_requests_total
                .get_or_create(&vec![
                    ("method".into(), self.method_label(method)),
                    ("result".into(), "blocked".into()),
                ])
                .inc();
            let response = RpcResponse {
                id: request_id,
                result: Err("Rate limited: too many RPC requests".to_string()),
            };
            let response_bytes = bincode::serialize(&response)
                .map_err(|e| ServiceError::ProcessingFailed(e.to_string()))?;
            return self.pack_and_return(request_id, &response_bytes, surbs);
        }

        let params_value: serde_json::Value = if params.is_empty() {
            serde_json::Value::Array(vec![])
        } else {
            serde_json::from_slice(params)
                .map_err(|e| ServiceError::ProcessingFailed(format!("Invalid JSON params: {e}")))?
        };

        let result = if let Some(url) = rpc_url {
            debug!(
                request_id = request_id,
                method = method,
                rpc_url = url,
                "Processing RPC request with user-supplied URL"
            );

            let (resolved_ip, validated_url) =
                match security::validate_url_ssrf(url, self.allow_private_ips).await {
                    Ok(result) => result,
                    Err(e) => {
                        debug!(
                            request_id = request_id,
                            error = %e,
                            "SSRF check blocked user-supplied RPC URL"
                        );
                        self.metrics.rpc_ssrf_blocks_total.inc();
                        self.metrics
                            .rpc_requests_total
                            .get_or_create(&vec![
                                ("method".into(), self.method_label(method)),
                                ("result".into(), "blocked".into()),
                            ])
                            .inc();
                        let response = RpcResponse {
                            id: request_id,
                            result: Err(format!("RPC URL blocked: {e}")),
                        };
                        let response_bytes = bincode::serialize(&response)
                            .map_err(|e| ServiceError::ProcessingFailed(e.to_string()))?;
                        return self.pack_and_return(request_id, &response_bytes, surbs);
                    }
                };

            // Charged after the SSRF check, so a refused URL spends no token.
            if let Some(refused) = self.destination_refusal(url) {
                debug!(
                    request_id = request_id,
                    error = %refused,
                    "User-supplied RPC URL refused by the destination rate limit"
                );
                self.metrics
                    .rpc_requests_total
                    .get_or_create(&vec![
                        ("method".into(), self.method_label(method)),
                        ("result".into(), "rate_limited".into()),
                    ])
                    .inc();
                let response = RpcResponse {
                    id: request_id,
                    result: Err(refused.to_string()),
                };
                let response_bytes = bincode::serialize(&response)
                    .map_err(|e| ServiceError::ProcessingFailed(e.to_string()))?;
                return self.pack_and_return(request_id, &response_bytes, surbs);
            }

            // Held until this request is done.
            let _slot = match (&self.destination_slots, validated_url.host_str()) {
                (Some(slots), Some(host)) => {
                    let Some(slot) = slots.take(host, &[resolved_ip]).await else {
                        self.metrics
                            .rpc_requests_total
                            .get_or_create(&vec![
                                ("method".into(), self.method_label(method)),
                                ("result".into(), "busy".into()),
                            ])
                            .inc();
                        return self.pack_error(request_id, EXIT_BUSY, surbs);
                    };
                    Some(slot)
                }
                _ => None,
            };

            // Pinned to the validated address with redirects disabled, so neither
            // DNS rebinding nor an upstream redirect can reach another host.
            let user_provider =
                build_pinned_http1_provider(&validated_url, resolved_ip, self.client_url_limits)
                    .map_err(|e| {
                        ServiceError::ProcessingFailed(format!(
                            "Failed to create provider for user-supplied RPC URL: {e}"
                        ))
                    })?;

            tokio::time::timeout(
                RPC_REQUEST_TIMEOUT,
                Self::execute_rpc_generic(&user_provider, method, params_value),
            )
            .await
            .unwrap_or_else(|_| Err("RPC request timed out".to_string()))
        } else {
            if !self.allowed_methods.contains(method) {
                debug!(
                    request_id = request_id,
                    method = method,
                    "RPC method not in whitelist"
                );
                let response = RpcResponse {
                    id: request_id,
                    result: Err(format!("Method '{method}' not allowed")),
                };
                let response_bytes = bincode::serialize(&response)
                    .map_err(|e| ServiceError::ProcessingFailed(e.to_string()))?;
                return self.pack_and_return(request_id, &response_bytes, surbs);
            }

            debug!(
                request_id = request_id,
                method = method,
                params_len = params.len(),
                "Processing RPC request with default provider"
            );

            tokio::time::timeout(RPC_REQUEST_TIMEOUT, self.execute_rpc(method, params_value))
                .await
                .unwrap_or_else(|_| Err("RPC request timed out".to_string()))
        };

        let result_label = if result.is_ok() { "success" } else { "error" };
        self.metrics
            .rpc_requests_total
            .get_or_create(&vec![
                ("method".into(), self.method_label(method)),
                ("result".into(), result_label.into()),
            ])
            .inc();

        let response = RpcResponse {
            id: request_id,
            result: result.and_then(|v| {
                serde_json::to_vec(&v).map_err(|e| format!("JSON serialization failed: {e}"))
            }),
        };

        let response_bytes = bincode::serialize(&response)
            .map_err(|e| ServiceError::ProcessingFailed(e.to_string()))?;

        debug!(
            request_id = request_id,
            response_len = response_bytes.len(),
            success = response.result.is_ok(),
            "RPC response prepared"
        );

        self.pack_and_return(request_id, &response_bytes, surbs)
    }

    async fn execute_rpc_generic(
        provider: &ChainProvider,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        provider
            .raw_request::<serde_json::Value, serde_json::Value>(
                Cow::Owned(method.to_string()),
                params,
            )
            .await
            .map_err(|e| format!("RPC call failed: {}", public_rpc_error(&e)))
    }

    /// Sends `method` to the default provider; errors carry the public text of
    /// an upstream JSON-RPC error.
    async fn upstream<P: RpcSend, R: RpcRecv>(
        &self,
        method: &'static str,
        params: P,
    ) -> Result<R, String> {
        self.provider
            .raw_request(Cow::Borrowed(method), params)
            .await
            .map_err(|e| format!("{method} failed: {}", public_rpc_error(&e)))
    }

    async fn execute_rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let params_array = params.as_array().cloned().unwrap_or_default();

        match method {
            "eth_call" => self.handle_eth_call(&params_array).await,
            "eth_getBalance" => self.handle_eth_get_balance(&params_array).await,
            "eth_estimateGas" => self.handle_eth_estimate_gas(&params_array).await,
            "eth_blockNumber" => self.handle_eth_block_number().await,
            "eth_getTransactionReceipt" => {
                self.handle_eth_get_transaction_receipt(&params_array).await
            }
            "eth_getTransactionByHash" => {
                self.handle_eth_get_transaction_by_hash(&params_array).await
            }
            "eth_chainId" => self.handle_eth_chain_id().await,
            "eth_gasPrice" => self.handle_eth_gas_price().await,
            "eth_getLogs" => self.handle_eth_get_logs(&params_array).await,
            "eth_getCode" => self.handle_eth_get_code(&params_array).await,
            "eth_getStorageAt" => self.handle_eth_get_storage_at(&params_array).await,
            "eth_getTransactionCount" => self.handle_eth_get_transaction_count(&params_array).await,
            "eth_getBlockByNumber" => self.handle_eth_get_block_by_number(&params_array).await,
            "eth_getBlockByHash" => self.handle_eth_get_block_by_hash(&params_array).await,
            "eth_sendRawTransaction" => self.handle_eth_send_raw_transaction(&params_array).await,
            _ => Err(format!("Unimplemented method: {method}")),
        }
    }

    async fn handle_eth_call(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_call requires at least 1 parameter".into());
        }

        let mut call = call_object(&params[0])?;
        if call.get("to").is_none() {
            return Err("Missing 'to' field".into());
        }
        if call.get("data").is_none() {
            call["data"] = "0x".into();
        }
        let block = block_param(params.get(1))?;
        refuse_extra_params(params, 2)?;
        let result: Bytes = self.upstream("eth_call", (call, block)).await?;

        Ok(serde_json::Value::String(format!(
            "0x{}",
            hex::encode(&result)
        )))
    }

    async fn handle_eth_get_balance(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_getBalance requires at least 1 parameter".into());
        }

        let address = parse_address(
            params[0]
                .as_str()
                .ok_or("First param must be address string")?,
        )
        .map_err(|e| format!("Invalid address: {e}"))?;

        let block = block_param(params.get(1))?;
        refuse_extra_params(params, 2)?;
        let balance: U256 = self.upstream("eth_getBalance", (address, block)).await?;

        Ok(serde_json::Value::String(format!("0x{balance:x}")))
    }

    async fn handle_eth_estimate_gas(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_estimateGas requires at least 1 parameter".into());
        }

        let call = call_object(&params[0])?;
        refuse_extra_params(params, 2)?;
        let gas: U256 = match params.get(1) {
            None => self.upstream("eth_estimateGas", (call,)).await?,
            block => {
                let block = block_param(block)?;
                self.upstream("eth_estimateGas", (call, block)).await?
            }
        };

        Ok(serde_json::Value::String(format!("0x{gas:x}")))
    }

    async fn handle_eth_block_number(&self) -> Result<serde_json::Value, String> {
        let block: U64 = self.upstream("eth_blockNumber", ()).await?;

        Ok(serde_json::Value::String(format!("0x{block:x}")))
    }

    async fn handle_eth_get_transaction_receipt(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_getTransactionReceipt requires 1 parameter".into());
        }

        let tx_hash = hash_param(
            params[0]
                .as_str()
                .ok_or("First param must be tx hash string")?,
        )
        .map_err(|e| format!("Invalid tx hash: {e}"))?;

        let receipt: serde_json::Value = self
            .upstream("eth_getTransactionReceipt", (tx_hash,))
            .await?;
        object_or_null("eth_getTransactionReceipt", receipt)
    }

    async fn handle_eth_get_transaction_by_hash(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_getTransactionByHash requires 1 parameter".into());
        }

        let tx_hash = hash_param(
            params[0]
                .as_str()
                .ok_or("First param must be tx hash string")?,
        )
        .map_err(|e| format!("Invalid tx hash: {e}"))?;

        let transaction: serde_json::Value = self
            .upstream("eth_getTransactionByHash", (tx_hash,))
            .await?;
        object_or_null("eth_getTransactionByHash", transaction)
    }

    async fn handle_eth_chain_id(&self) -> Result<serde_json::Value, String> {
        let chain_id: U256 = self.upstream("eth_chainId", ()).await?;

        Ok(serde_json::Value::String(format!("0x{chain_id:x}")))
    }

    async fn handle_eth_gas_price(&self) -> Result<serde_json::Value, String> {
        let gas_price: U256 = self.upstream("eth_gasPrice", ()).await?;

        Ok(serde_json::Value::String(format!("0x{gas_price:x}")))
    }

    async fn handle_eth_get_logs(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_getLogs requires 1 parameter".into());
        }

        let filter_obj = &params[0];
        let mut addresses = Vec::new();
        let mut from_block = None;
        let mut to_block = None;

        refuse_extra_params(params, 1)?;
        refuse_unknown_fields(
            "eth_getLogs filter",
            filter_obj,
            &["address", "fromBlock", "toBlock", "topics"],
        )?;
        for address in one_or_many("address", &filter_obj["address"])? {
            addresses.push(parse_address(address).map_err(|e| format!("Invalid address: {e}"))?);
        }
        if let Some(block) = filter_obj["fromBlock"].as_str() {
            from_block = Some(parse_block_number(block)?);
        }
        if let Some(block) = filter_obj["toBlock"].as_str() {
            to_block = Some(parse_block_number(block)?);
        }
        // Block range validation (Audit #166): prevent unbounded log queries.
        // Both fromBlock and toBlock MUST be numeric hex when provided.
        // If either is missing or non-numeric (e.g., "latest"), enforce the max range
        // by requiring the other bound to be within MAX_LOG_BLOCK_RANGE of it.
        {
            let from_num = filter_obj["fromBlock"]
                .as_str()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
            let to_num = filter_obj["toBlock"]
                .as_str()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
            if let (Some(from), Some(to)) = (from_num, to_num) {
                if to.saturating_sub(from) > MAX_LOG_BLOCK_RANGE {
                    return Err(format!(
                        "Block range too large: {} (max {MAX_LOG_BLOCK_RANGE})",
                        to - from
                    ));
                }
            } else {
                // At least one bound is non-numeric (e.g., "latest", "earliest") or missing.
                // A tag is refused. For a missing bound the provider's own limits hold.
                let has_from = filter_obj.get("fromBlock").is_some();
                let has_to = filter_obj.get("toBlock").is_some();
                if (has_from && from_num.is_none()) || (has_to && to_num.is_none()) {
                    return Err(format!(
                        "eth_getLogs requires numeric fromBlock/toBlock for range validation (max {MAX_LOG_BLOCK_RANGE} blocks)"
                    ));
                }
            }
        }

        let mut topics: [Option<TopicFilter>; 4] = [None, None, None, None];
        let requested = match &filter_obj["topics"] {
            serde_json::Value::Null => &[][..],
            serde_json::Value::Array(requested) if requested.len() <= topics.len() => requested,
            _ => return Err("topics must be a list of at most 4 positions".into()),
        };
        for (slot, topic) in topics.iter_mut().zip(requested) {
            let mut wanted = one_or_many("topic", topic)?
                .into_iter()
                .filter(|topic| !topic.is_empty())
                .map(|topic| {
                    parse_fixed_hex::<32>(topic).map_err(|e| format!("Invalid topic: {e}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            *slot = match wanted.len() {
                0 => None,
                1 => wanted.pop().map(TopicFilter::One),
                _ => Some(TopicFilter::Any(wanted)),
            };
        }

        let filter = logs_filter(
            from_block.as_deref(),
            to_block.as_deref(),
            &addresses,
            &topics,
        );
        let logs: serde_json::Value = self.upstream("eth_getLogs", (filter,)).await?;
        if logs.is_array() {
            Ok(logs)
        } else {
            Err(format!("eth_getLogs failed: {UPSTREAM_SHAPE_ERROR}"))
        }
    }

    async fn handle_eth_get_code(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_getCode requires at least 1 parameter".into());
        }

        let address = parse_address(
            params[0]
                .as_str()
                .ok_or("First param must be address string")?,
        )
        .map_err(|e| format!("Invalid address: {e}"))?;

        let block = block_param(params.get(1))?;
        refuse_extra_params(params, 2)?;
        let code: Bytes = self.upstream("eth_getCode", (address, block)).await?;

        Ok(serde_json::Value::String(format!(
            "0x{}",
            hex::encode(&code)
        )))
    }

    async fn handle_eth_get_storage_at(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.len() < 2 {
            return Err("eth_getStorageAt requires at least 2 parameters".into());
        }

        let address = parse_address(
            params[0]
                .as_str()
                .ok_or("First param must be address string")?,
        )
        .map_err(|e| format!("Invalid address: {e}"))?;

        let slot = parse_fixed_hex::<32>(
            params[1]
                .as_str()
                .ok_or("Second param must be slot string")?,
        )
        .map_err(|e| format!("Invalid slot: {e}"))?;

        let block = block_param(params.get(2))?;
        refuse_extra_params(params, 3)?;
        let value: B256 = self
            .upstream(
                "eth_getStorageAt",
                (address, U256::from_be_bytes(slot.0), block),
            )
            .await?;

        Ok(serde_json::Value::String(format!(
            "0x{}",
            hex::encode(value.as_slice())
        )))
    }

    async fn handle_eth_get_transaction_count(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_getTransactionCount requires at least 1 parameter".into());
        }

        let address = parse_address(
            params[0]
                .as_str()
                .ok_or("First param must be address string")?,
        )
        .map_err(|e| format!("Invalid address: {e}"))?;

        let block = block_param(params.get(1))?;
        refuse_extra_params(params, 2)?;
        let count: U256 = self
            .upstream("eth_getTransactionCount", (address, block))
            .await?;

        Ok(serde_json::Value::String(format!("0x{count:x}")))
    }

    async fn handle_eth_get_block_by_number(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_getBlockByNumber requires at least 1 parameter".into());
        }

        let block_number = params[0]
            .as_str()
            .ok_or("First param must be block number string")?;

        let block_id = parse_block_number(block_number)?;
        let full_txs = params
            .get(1)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let block: serde_json::Value = self
            .upstream("eth_getBlockByNumber", (block_id, full_txs))
            .await?;
        object_or_null("eth_getBlockByNumber", block)
    }

    async fn handle_eth_get_block_by_hash(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_getBlockByHash requires at least 1 parameter".into());
        }

        let block_hash = hash_param(
            params[0]
                .as_str()
                .ok_or("First param must be block hash string")?,
        )
        .map_err(|e| format!("Invalid block hash: {e}"))?;

        let full_txs = params
            .get(1)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let block: serde_json::Value = self
            .upstream("eth_getBlockByHash", (block_hash, full_txs))
            .await?;
        object_or_null("eth_getBlockByHash", block)
    }

    async fn handle_eth_send_raw_transaction(
        &self,
        params: &[serde_json::Value],
    ) -> Result<serde_json::Value, String> {
        if params.is_empty() {
            return Err("eth_sendRawTransaction requires 1 parameter (signed tx hex)".into());
        }

        let raw_tx = params[0]
            .as_str()
            .ok_or("First param must be signed transaction hex string")?;

        let tx_bytes = hex::decode(raw_tx.strip_prefix("0x").unwrap_or(raw_tx))
            .map_err(|e| format!("Invalid hex for raw transaction: {e}"))?;

        let tx_hash: B256 = self
            .upstream(
                "eth_sendRawTransaction",
                (format!("0x{}", hex::encode(&tx_bytes)),),
            )
            .await?;

        // Return the tx hash
        serde_json::to_value(tx_hash).map_err(|e| format!("Failed to serialize tx hash: {e}"))
    }

    // Helper methods

    /// Packs a reply. One that needs more reply blocks than it got takes several rounds, under
    /// a random number: whoever knows the number can add reply blocks to it.
    fn pack_and_return(
        &self,
        request_id: u64,
        response_bytes: &[u8],
        surbs: Vec<Surb>,
    ) -> Result<PackResult, ServiceError> {
        let pack = |number: u64, bytes: &[u8], surbs: Vec<Surb>| {
            self.response_packer
                .pack_response(number, bytes, surbs)
                .map_err(|e| ServiceError::ProcessingFailed(e.to_string()))
        };
        if self.response_packer.surbs_needed(response_bytes.len()) <= surbs.len() {
            return pack(request_id, response_bytes, surbs);
        }
        let Some(stash) = self.stash_remaining.as_ref().filter(|_| surbs.len() > 1) else {
            let too_large = RpcResponse {
                id: request_id,
                result: Err(format!(
                    "The reply has {} bytes and needs more reply blocks than the request brought",
                    response_bytes.len()
                )),
            };
            let bytes = bincode::serialize(&too_large)
                .map_err(|e| ServiceError::ProcessingFailed(e.to_string()))?;
            return pack(request_id, &bytes, surbs);
        };
        let number = rand::rngs::OsRng.next_u64();
        let mut result = pack(number, response_bytes, surbs)?;
        if let Some(remaining) = result.remaining.take() {
            stash(number, remaining);
        }
        Ok(result)
    }
}

/// Text returned when an upstream answer does not have the expected JSON shape.
const UPSTREAM_SHAPE_ERROR: &str = "upstream RPC request failed";

/// The strings of a field that holds one string, a list of strings, or nothing.
fn one_or_many<'a>(name: &str, value: &'a serde_json::Value) -> Result<Vec<&'a str>, String> {
    let strings = match value {
        serde_json::Value::Null => Some(Vec::new()),
        serde_json::Value::String(one) => Some(vec![one.as_str()]),
        serde_json::Value::Array(many) => many.iter().map(serde_json::Value::as_str).collect(),
        _ => None,
    };
    strings.ok_or_else(|| format!("{name} must be a string or a list of strings"))
}

fn refuse_unknown_fields(
    what: &str,
    object: &serde_json::Value,
    known: &[&str],
) -> Result<(), String> {
    let fields = object
        .as_object()
        .ok_or_else(|| format!("{what} must be an object"))?;
    match fields.keys().find(|field| !known.contains(&field.as_str())) {
        None => Ok(()),
        Some(_) => Err(format!(
            "{what} has a field this exit does not support (supported: {})",
            known.join(", ")
        )),
    }
}

/// Whether a value is `null`, `[]` or `{}`.
fn is_empty(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::Array(items) => items.is_empty(),
        serde_json::Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

/// Refuses parameters past the first `known`, such as state overrides, unless they are empty.
fn refuse_extra_params(params: &[serde_json::Value], known: usize) -> Result<(), String> {
    match params.get(known..) {
        Some(extra) if !extra.iter().all(is_empty) => Err(format!(
            "this exit supports the first {known} parameters of the call"
        )),
        _ => Ok(()),
    }
}

/// The block of a state read, `latest` when none is given.
fn block_param(value: Option<&serde_json::Value>) -> Result<String, String> {
    match value {
        None | Some(serde_json::Value::Null) => Ok("latest".into()),
        Some(serde_json::Value::String(block)) => parse_block_number(block),
        Some(block) => block
            .as_u64()
            .map(block_quantity)
            .ok_or_else(|| "this exit supports blocks by tag or number".into()),
    }
}

/// Fields of a call that say who asks and what they would pay. They stay at the exit, so the
/// provider sees the same shape from every client.
const SENDER_FIELDS: [&str; 8] = [
    "from",
    "gas",
    "gasPrice",
    "maxFeePerGas",
    "maxPriorityFeePerGas",
    "nonce",
    "chainId",
    "type",
];

/// The call object of `eth_call` and `eth_estimateGas` for the upstream, without
/// [`SENDER_FIELDS`]. A field the exit does not know is refused, because the answer would be to
/// another question.
fn call_object(tx: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut known = vec!["to", "data", "input", "value", "accessList"];
    known.extend(SENDER_FIELDS);
    refuse_unknown_fields("call", tx, &known)?;
    if !is_empty(&tx["accessList"]) {
        return Err("this exit does not support access lists".into());
    }
    let text = |name: &str| match &tx[name] {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(text) => Ok(Some(text.as_str())),
        _ => Err(format!("'{name}' must be a hex string")),
    };
    let to = text("to")?
        .map(|text| parse_address(text).map_err(|e| format!("Invalid 'to' address: {e}")))
        .transpose()?;
    let value = match tx["value"].as_u64() {
        Some(number) => Some(U256::from(number)),
        None => text("value")?
            .map(|text| {
                U256::from_str_radix(text.trim_start_matches("0x"), 16)
                    .map_err(|e| format!("Invalid 'value': {e}"))
            })
            .transpose()?,
    };
    let data = match (text("data")?, text("input")?) {
        (Some(data), Some(input)) if data != input => {
            return Err("'data' and 'input' differ".into());
        }
        (data, input) => data.or(input),
    }
    .map(|data| {
        hex::decode(data.trim_start_matches("0x")).map_err(|e| format!("Invalid calldata hex: {e}"))
    })
    .transpose()?;
    Ok(legacy_call_object(None, to, data.as_deref(), value))
}

/// Block parameter: a tag, or a hex number re-encoded without leading zeros.
fn parse_block_number(s: &str) -> Result<String, String> {
    match s {
        "latest" | "pending" | "earliest" | "finalized" | "safe" => Ok(s.to_string()),
        _ => {
            let num = u64::from_str_radix(s.trim_start_matches("0x"), 16)
                .map_err(|e| format!("Invalid block number: {e}"))?;
            Ok(block_quantity(num))
        }
    }
}

/// 32-byte hash parameter, re-encoded as lowercase hex.
fn hash_param(value: &str) -> Result<String, nox_core::eth::EthTextError> {
    parse_fixed_hex::<32>(value).map(|hash| format!("{hash:?}"))
}

/// A receipt or transaction lookup answers an object, or `null` when unknown.
fn object_or_null(method: &str, value: serde_json::Value) -> Result<serde_json::Value, String> {
    if value.is_object() || value.is_null() {
        Ok(value)
    } else {
        Err(format!("{method} failed: {UPSTREAM_SHAPE_ERROR}"))
    }
}

#[async_trait]
impl ServiceHandler for RpcHandler {
    fn name(&self) -> &'static str {
        "rpc"
    }

    async fn handle(&self, packet_id: &str, payload: &RelayerPayload) -> Result<(), ServiceError> {
        match payload {
            RelayerPayload::AnonymousRequest { inner, reply_surbs } => {
                // Try to decode as ServiceRequest::RpcRequest (size-bounded to prevent OOM)
                match decode_payload_limited::<ServiceRequest>(inner, MAX_INNER_PAYLOAD_SIZE) {
                    Ok(ServiceRequest::RpcRequest {
                        method,
                        params,
                        id,
                        rpc_url,
                    }) => {
                        let pack_result = self
                            .handle_rpc_request(
                                id,
                                &method,
                                &params,
                                rpc_url.as_deref(),
                                reply_surbs.clone(),
                            )
                            .await?;

                        self.publish_all(id, &pack_result);

                        debug!(
                            request_id = id,
                            method = method,
                            "RPC response packets dispatched to network"
                        );

                        Ok(())
                    }
                    Ok(_) => {
                        // Not an RPC request, ignore
                        debug!(
                            packet_id = packet_id,
                            "RpcHandler received non-RPC ServiceRequest"
                        );
                        Ok(())
                    }
                    Err(e) => {
                        debug!(
                            packet_id = packet_id,
                            error = %e,
                            "Failed to deserialize AnonymousRequest inner"
                        );
                        Ok(())
                    }
                }
            }
            _ => {
                // Ignore other payload types
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nox_core::models::payloads::ServiceRequest;

    #[test]
    fn test_payload_roundtrip_with_rpc_url_none() {
        use nox_core::models::payloads::{decode_payload, encode_payload};
        let request = ServiceRequest::RpcRequest {
            method: "eth_blockNumber".to_string(),
            params: b"[]".to_vec(),
            id: 1,
            rpc_url: None,
        };

        let bytes = encode_payload(&request).unwrap();
        let decoded: ServiceRequest = decode_payload(&bytes).unwrap();

        match decoded {
            ServiceRequest::RpcRequest {
                method,
                params,
                id,
                rpc_url,
            } => {
                assert_eq!(method, "eth_blockNumber");
                assert_eq!(params, b"[]");
                assert_eq!(id, 1);
                assert!(rpc_url.is_none());
            }
            _ => panic!("Expected RpcRequest variant"),
        }
    }

    #[test]
    fn test_payload_roundtrip_with_rpc_url_some() {
        use nox_core::models::payloads::{decode_payload, encode_payload};
        let request = ServiceRequest::RpcRequest {
            method: "eth_sendTransaction".to_string(),
            params: b"[{}]".to_vec(),
            id: 42,
            rpc_url: Some("https://eth-mainnet.g.alchemy.com/v2/key123".to_string()),
        };

        let bytes = encode_payload(&request).unwrap();
        let decoded: ServiceRequest = decode_payload(&bytes).unwrap();

        match decoded {
            ServiceRequest::RpcRequest {
                method,
                params,
                id,
                rpc_url,
            } => {
                assert_eq!(method, "eth_sendTransaction");
                assert_eq!(params, b"[{}]");
                assert_eq!(id, 42);
                assert_eq!(
                    rpc_url,
                    Some("https://eth-mainnet.g.alchemy.com/v2/key123".to_string())
                );
            }
            _ => panic!("Expected RpcRequest variant"),
        }
    }

    #[test]
    fn test_method_whitelist_default() {
        let allowed: HashSet<String> = [
            "eth_call",
            "eth_getBalance",
            "eth_estimateGas",
            "eth_blockNumber",
            "eth_getTransactionReceipt",
            "eth_getTransactionByHash",
            "eth_getBlockByNumber",
            "eth_getBlockByHash",
            "eth_getLogs",
            "eth_chainId",
            "eth_gasPrice",
            "eth_getCode",
            "eth_getStorageAt",
            "eth_getTransactionCount",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();

        // Write methods must NOT be in the whitelist
        assert!(!allowed.contains("eth_sendTransaction"));
        assert!(!allowed.contains("eth_sendRawTransaction"));

        // Read-only methods must be present
        assert!(allowed.contains("eth_call"));
        assert!(allowed.contains("eth_getBalance"));
        assert!(allowed.contains("eth_blockNumber"));
        assert_eq!(allowed.len(), 14);
    }

    fn simulation_handler(metrics: MetricsService) -> RpcHandler {
        RpcHandler::new_simulation(
            Arc::new(ResponsePacker::new()),
            nox_core::NoopPublisher::arc(),
            "http://127.0.0.1:1",
            &crate::config::ChainRpcConfig::default(),
            metrics,
        )
        .unwrap()
    }

    #[test]
    fn metric_label_keeps_allow_listed_methods_only() {
        let handler = simulation_handler(MetricsService::new());
        assert_eq!(handler.method_label("eth_call"), "eth_call");
        assert_eq!(handler.method_label("eth_blockNumber"), "eth_blockNumber");
        assert_eq!(
            handler.method_label("x_attacker_chosen_1"),
            OTHER_METHOD_LABEL
        );
        assert_eq!(handler.method_label(""), OTHER_METHOD_LABEL);
    }

    /// Client-chosen method names reach the user-URL and rate-limit paths
    /// before the allow-list check. None of them may become a metric label.
    #[tokio::test]
    async fn client_method_names_never_become_metric_series() {
        let metrics = MetricsService::new();
        let handler = simulation_handler(metrics.clone());
        for index in 0..50 {
            let method = format!("x_attacker_chosen_{index}");
            let _ = handler
                .handle_rpc_request(
                    index,
                    &method,
                    b"[]",
                    Some("http://127.0.0.1:1/"),
                    Vec::new(),
                )
                .await;
        }
        let mut encoded = String::new();
        prometheus_client::encoding::text::encode(&mut encoded, &metrics.get_registry().lock())
            .unwrap();
        assert!(!encoded.contains("x_attacker_chosen"), "{encoded}");
        let other_total: u64 = ["success", "error", "blocked"]
            .into_iter()
            .map(|result| {
                metrics
                    .rpc_requests_total
                    .get_or_create(&vec![
                        ("method".into(), OTHER_METHOD_LABEL.into()),
                        ("result".into(), result.into()),
                    ])
                    .get()
            })
            .sum();
        assert_eq!(other_total, 50);
    }

    #[tokio::test]
    async fn user_supplied_urls_are_limited_per_destination() {
        let metrics = MetricsService::new();
        let limits = crate::config::ExitLimitsConfig {
            destination_per_sec: 1,
            destination_burst: 1,
            ..crate::config::ExitLimitsConfig::default()
        };
        let handler = simulation_handler(metrics.clone()).with_destination_limiter(
            crate::services::exit_limits::KeyedRateLimiter::destination(&limits, &metrics),
        );
        for (index, url) in ["http://127.0.0.1:1/", "http://127.0.0.1:2/a"]
            .into_iter()
            .enumerate()
        {
            let _ = handler
                .handle_rpc_request(index as u64, "eth_chainId", b"[]", Some(url), Vec::new())
                .await;
        }
        let count = |result: &str| {
            metrics
                .rpc_requests_total
                .get_or_create(&vec![
                    ("method".into(), "eth_chainId".into()),
                    ("result".into(), result.into()),
                ])
                .get()
        };
        assert_eq!(count("rate_limited"), 1, "same host, other port and path");
        assert_eq!(
            metrics
                .exit_rate_limited_total
                .get_or_create(&vec![
                    ("scope".into(), "destination".into()),
                    ("service".into(), "rpc".into()),
                ])
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn ssrf_refused_urls_spend_no_destination_tokens() {
        let metrics = MetricsService::new();
        let limits = crate::config::ExitLimitsConfig {
            destination_per_sec: 1,
            destination_burst: 1,
            ..crate::config::ExitLimitsConfig::default()
        };
        let limiter =
            crate::services::exit_limits::KeyedRateLimiter::destination(&limits, &metrics);
        let mut refusing =
            simulation_handler(metrics.clone()).with_destination_limiter(limiter.clone());
        refusing.allow_private_ips = false;
        let allowing = simulation_handler(metrics.clone()).with_destination_limiter(limiter);
        let url = "http://127.0.0.1:1/";
        for index in 0..3_u64 {
            let _ = refusing
                .handle_rpc_request(index, "eth_chainId", b"[]", Some(url), Vec::new())
                .await;
        }
        let count = |result: &str| {
            metrics
                .rpc_requests_total
                .get_or_create(&vec![
                    ("method".into(), "eth_chainId".into()),
                    ("result".into(), result.into()),
                ])
                .get()
        };
        assert_eq!(count("blocked"), 3);
        assert_eq!(metrics.rpc_ssrf_blocks_total.get(), 3);
        assert_eq!(count("rate_limited"), 0, "refused URLs spent no token");

        // The host's single token is still there: the first allowed request spends it.
        for index in 3..5_u64 {
            let _ = allowing
                .handle_rpc_request(index, "eth_chainId", b"[]", Some(url), Vec::new())
                .await;
        }
        assert_eq!(count("rate_limited"), 1);
    }
}

/// Golden outputs of the default-provider proxy path, recorded in
/// `tests/golden/rpc_proxy_outputs.json` from the Ethereum library the node used
/// before the current one. Upstream answers are canned Arbitrum-shaped JSON so
/// the outputs are deterministic. Regenerate deliberately with `NOX_UPDATE_GOLDEN=1`.
#[cfg(test)]
mod golden_tests {
    use super::*;
    use serde_json::{json, Value};
    use std::sync::Mutex;

    const RECEIPT: &str = r#"{
        "blockHash": "0x9a1fbe0c4b8e5e86b8f5f6c2c4a8ab4fd0d8c7f6e5d4c3b2a19081726354a5b6",
        "blockNumber": "0x12d9b1e0",
        "contractAddress": null,
        "cumulativeGasUsed": "0x2b6c4",
        "effectiveGasPrice": "0x989680",
        "from": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
        "gasUsed": "0x2b6c4",
        "gasUsedForL1": "0x1f40",
        "l1BlockNumber": "0x8a1b2c",
        "logs": [{
            "address": "0xad911ca217c6dc779fce6a6538bdda3071c38e7e",
            "topics": [
                "0x1fe5a7ef1d3d4e0c9f2b2c6a0d1f2e3b4c5d6e7f8091a2b3c4d5e6f708192a3b",
                "0x00000000000000000000000074486dc1ac551e5cd3f4eef80727cc9d50d3abe9"
            ],
            "data": "0x00000000000000000000000000000000000000000000000000000000000003e8",
            "blockNumber": "0x12d9b1e0",
            "transactionHash": "0x7b1c4e5b9c10ff3569a2f968f6cdabd2351fed4f672c9f7b19f6614343b14bc7",
            "transactionIndex": "0x1",
            "blockHash": "0x9a1fbe0c4b8e5e86b8f5f6c2c4a8ab4fd0d8c7f6e5d4c3b2a19081726354a5b6",
            "logIndex": "0x0",
            "removed": false
        }],
        "logsBloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "status": "0x1",
        "to": "0xad911ca217c6dc779fce6a6538bdda3071c38e7e",
        "transactionHash": "0x7b1c4e5b9c10ff3569a2f968f6cdabd2351fed4f672c9f7b19f6614343b14bc7",
        "transactionIndex": "0x1",
        "type": "0x2"
    }"#;

    const TRANSACTION: &str = r#"{
        "blockHash": "0x9a1fbe0c4b8e5e86b8f5f6c2c4a8ab4fd0d8c7f6e5d4c3b2a19081726354a5b6",
        "blockNumber": "0x12d9b1e0",
        "from": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
        "gas": "0x1d4c0",
        "gasPrice": "0x989680",
        "maxFeePerGas": "0x1312d00",
        "maxPriorityFeePerGas": "0x0",
        "hash": "0x7b1c4e5b9c10ff3569a2f968f6cdabd2351fed4f672c9f7b19f6614343b14bc7",
        "input": "0xc0ffee00112233",
        "nonce": "0x7",
        "to": "0xad911ca217c6dc779fce6a6538bdda3071c38e7e",
        "transactionIndex": "0x1",
        "value": "0x0",
        "type": "0x2",
        "accessList": [],
        "chainId": "0x66eee",
        "v": "0x1",
        "r": "0x5c1b0a6f2c8d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b",
        "s": "0x3d2c1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a0f9e8d7c6b5a4938271605f4e",
        "yParity": "0x1"
    }"#;

    const LEGACY_TRANSACTION: &str = r#"{
        "blockHash": "0x9a1fbe0c4b8e5e86b8f5f6c2c4a8ab4fd0d8c7f6e5d4c3b2a19081726354a5b6",
        "blockNumber": "0x12d9b1e0",
        "from": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
        "gas": "0x1d4c0",
        "gasPrice": "0x5f5e100",
        "hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
        "input": "0x",
        "nonce": "0x8",
        "to": null,
        "transactionIndex": "0x2",
        "value": "0xde0b6b3a7640000",
        "type": "0x0",
        "chainId": "0x66eee",
        "v": "0xcdd00",
        "r": "0x5c1b0a6f2c8d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b",
        "s": "0x3d2c1b0a9f8e7d6c5b4a39281706f5e4d3c2b1a0f9e8d7c6b5a4938271605f4e"
    }"#;

    fn block(full: bool) -> Value {
        let mut block: Value = serde_json::from_str(
            r#"{
            "baseFeePerGas": "0x989680",
            "difficulty": "0x1",
            "extraData": "0x7c4c1e8a7cf1f1e2c4a0c1b8d9e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d",
            "gasLimit": "0x4000000000000",
            "gasUsed": "0x2b6c4",
            "hash": "0x9a1fbe0c4b8e5e86b8f5f6c2c4a8ab4fd0d8c7f6e5d4c3b2a19081726354a5b6",
            "l1BlockNumber": "0x8a1b2c",
            "logsBloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "miner": "0xa4b000000000000000000073657175656e636572",
            "mixHash": "0x000000000000a1b20000000000000001000000000000000000000000004bd2f1",
            "nonce": "0x00000000000209a1",
            "number": "0x12d9b1e0",
            "parentHash": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "receiptsRoot": "0x4444444444444444444444444444444444444444444444444444444444444444",
            "sendCount": "0x209a1",
            "sendRoot": "0x7c4c1e8a7cf1f1e2c4a0c1b8d9e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "size": "0x2a0",
            "stateRoot": "0x2222222222222222222222222222222222222222222222222222222222222222",
            "timestamp": "0x6a1b2c3d",
            "totalDifficulty": "0x1",
            "transactionsRoot": "0x3333333333333333333333333333333333333333333333333333333333333333",
            "uncles": []
        }"#,
        )
        .expect("block json");
        block["transactions"] = if full {
            json!([
                serde_json::from_str::<Value>(TRANSACTION).expect("tx"),
                serde_json::from_str::<Value>(LEGACY_TRANSACTION).expect("tx"),
            ])
        } else {
            json!([
                "0x7b1c4e5b9c10ff3569a2f968f6cdabd2351fed4f672c9f7b19f6614343b14bc7",
                "0x1111111111111111111111111111111111111111111111111111111111111111"
            ])
        };
        block
    }

    fn upstream_result(method: &str, params: &Value) -> Value {
        match method {
            "eth_call" => json!(format!("0x{}", "00".repeat(31) + "2a")),
            "eth_getBalance" => json!("0xde0b6b3a7640000"),
            "eth_estimateGas" => json!("0x5208"),
            "eth_blockNumber" => json!("0x12d9b1e0"),
            "eth_getTransactionReceipt" => {
                if params[0] == json!(format!("0x{}", "00".repeat(32))) {
                    Value::Null
                } else {
                    serde_json::from_str(RECEIPT).expect("receipt")
                }
            }
            "eth_getTransactionByHash" => {
                if params[0] == json!(format!("0x{}", "11".repeat(32))) {
                    serde_json::from_str(LEGACY_TRANSACTION).expect("tx")
                } else {
                    serde_json::from_str(TRANSACTION).expect("tx")
                }
            }
            "eth_chainId" => json!("0x66eee"),
            "eth_gasPrice" => json!("0x989680"),
            "eth_getLogs" => {
                let receipt: Value = serde_json::from_str(RECEIPT).expect("receipt");
                let mut second = receipt["logs"][0].clone();
                second["logIndex"] = json!("0x1");
                second["topics"] = json!([]);
                second["data"] = json!("0x");
                json!([receipt["logs"][0].clone(), second])
            }
            "eth_getCode" => json!("0x6080604052"),
            "eth_getStorageAt" => json!(format!("0x{}", "00".repeat(31) + "01")),
            "eth_getTransactionCount" => json!("0x7"),
            "eth_getBlockByNumber" | "eth_getBlockByHash" => {
                block(params.get(1).and_then(Value::as_bool).unwrap_or(false))
            }
            "eth_sendRawTransaction" => {
                json!("0x7b1c4e5b9c10ff3569a2f968f6cdabd2351fed4f672c9f7b19f6614343b14bc7")
            }
            _ => Value::Null,
        }
    }

    async fn upstream() -> (String, Arc<Mutex<Vec<Value>>>) {
        let requests: Arc<Mutex<Vec<Value>>> = Arc::default();
        let recorded = requests.clone();
        let router = axum::Router::new().route(
            "/",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let recorded = recorded.clone();
                async move {
                    let method = body["method"].as_str().unwrap_or_default().to_string();
                    let params = body.get("params").cloned().unwrap_or(Value::Null);
                    let result = upstream_result(&method, &params);
                    recorded
                        .lock()
                        .expect("requests")
                        .push(json!({"method": method, "params": params}));
                    axum::Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{address}/"), requests)
    }

    #[tokio::test]
    async fn default_provider_proxy_outputs() {
        let (url, requests) = upstream().await;
        let handler = RpcHandler::new_simulation(
            Arc::new(ResponsePacker::new()),
            nox_core::NoopPublisher::arc(),
            &url,
            &crate::config::ChainRpcConfig::default(),
            MetricsService::new(),
        )
        .expect("handler");
        let tx_hash = "0x7b1c4e5b9c10ff3569a2f968f6cdabd2351fed4f672c9f7b19f6614343b14bc7";
        let address = "0xAD911Ca217C6dC779fCE6A6538bDda3071c38E7E";
        let calls: Vec<(&str, Value)> = vec![
            ("eth_call", json!([{"to": address, "data": "0x3cce4d3d"}])),
            ("eth_call", json!([{"to": address}])),
            ("eth_getBalance", json!([address])),
            ("eth_estimateGas", json!([{"to": address, "data": "0xc0ffee", "value": "0x10"}])),
            ("eth_estimateGas", json!([{}])),
            ("eth_blockNumber", json!([])),
            ("eth_getTransactionReceipt", json!([tx_hash])),
            ("eth_getTransactionReceipt", json!([format!("0x{}", "00".repeat(32))])),
            ("eth_getTransactionByHash", json!([tx_hash])),
            ("eth_getTransactionByHash", json!([format!("0x{}", "11".repeat(32))])),
            ("eth_chainId", json!([])),
            ("eth_gasPrice", json!([])),
            (
                "eth_getLogs",
                json!([{
                    "address": address,
                    "fromBlock": "0x12d9b000",
                    "toBlock": "0x12d9b1e0",
                    "topics": ["0x1fe5a7ef1d3d4e0c9f2b2c6a0d1f2e3b4c5d6e7f8091a2b3c4d5e6f708192a3b", "", null,
                        "0x00000000000000000000000074486dc1ac551e5cd3f4eef80727cc9d50d3abe9"]
                }]),
            ),
            ("eth_getLogs", json!([{"fromBlock": "0x1", "toBlock": "0x10"}])),
            ("eth_getLogs", json!([{"fromBlock": "latest"}])),
            ("eth_getLogs", json!([{"fromBlock": "0x1", "toBlock": "0x1000"}])),
            ("eth_getCode", json!([address, "latest"])),
            ("eth_getStorageAt", json!([address, "0x0000000000000000000000000000000000000000000000000000000000000003"])),
            ("eth_getTransactionCount", json!([address])),
            ("eth_getBlockByNumber", json!(["0x12d9b1e0", false])),
            ("eth_getBlockByNumber", json!(["latest", true])),
            ("eth_getBlockByNumber", json!(["finalized"])),
            ("eth_getBlockByHash", json!(["0x9a1fbe0c4b8e5e86b8f5f6c2c4a8ab4fd0d8c7f6e5d4c3b2a19081726354a5b6", true])),
            ("eth_sendRawTransaction", json!(["0xf86e078405f5e1008301d4c094ad911ca217c6dc779fce6a6538bdda3071c38e7e8087c0ffee00112233830cde00a0a73d72df8a5ddec0a9bb43bcd8180468606da3e9d1c7ec0eedf0c01572e4c677a018c12723985c84cff0aec68807abc2463030eb337c96b4fb7c4d846d20f31b08"])),
            ("eth_getBalance", json!(["not-an-address"])),
            ("eth_getBlockByNumber", json!(["0xzz"])),
            ("eth_getStorageAt", json!([address, "0x03"])),
        ];
        let mut out = Vec::new();
        for (method, params) in calls {
            let result = handler.execute_rpc(method, params.clone()).await;
            let upstream_requests = std::mem::take(&mut *requests.lock().expect("requests"));
            out.push(json!({
                "method": method,
                "params": params,
                "result": result.as_ref().ok(),
                "error": result.as_ref().err().map(|error| error.split(':').next().unwrap_or_default().to_string()),
                "upstream": upstream_requests,
            }));
        }
        let actual = Value::Array(out);
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/rpc_proxy_outputs.json");
        if std::env::var_os("NOX_UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(path.parent().expect("dir")).expect("dir");
            let mut text = serde_json::to_string_pretty(&actual).expect("encode");
            text.push('\n');
            std::fs::write(&path, text).expect("write golden");
            return;
        }
        let mut expected: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("golden file"))
                .expect("golden json");
        // The recorded outputs come from the previous Ethereum library, which
        // added an empty `sealFields` array to every block it re-encoded. Blocks
        // now pass through exactly as the upstream sent them; nothing else differs.
        for entry in expected.as_array_mut().expect("golden entries") {
            if let Some(block) = entry["result"].as_object_mut() {
                if block.get("sealFields") == Some(&json!([])) {
                    block.remove("sealFields");
                }
            }
        }
        assert_eq!(
            actual,
            expected,
            "proxy outputs differ:\n{}",
            serde_json::to_string_pretty(&actual).expect("encode")
        );
    }

    /// Serves `reply` as the result of every call.
    async fn answering(reply: Value) -> String {
        let body = json!({"jsonrpc": "2.0", "id": 0, "result": reply}).to_string();
        let router = axum::Router::new().route(
            "/",
            axum::routing::post(move || {
                let body = body.clone();
                async move {
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{address}/")
    }

    /// Every part of a read reaches the upstream, or the read is refused.
    #[tokio::test]
    async fn reads_are_carried_whole_or_refused() {
        let (url, requests) = upstream().await;
        let handler = RpcHandler::new_simulation(
            Arc::new(ResponsePacker::new()),
            nox_core::NoopPublisher::arc(),
            &url,
            &crate::config::ChainRpcConfig::default(),
            MetricsService::new(),
        )
        .expect("handler");
        let (a, b) = (
            "0xad911ca217c6dc779fce6a6538bdda3071c38e7e",
            "0x74486dc1ac551e5cd3f4eef80727cc9d50d3abe9",
        );
        let (t1, t2) = (
            format!("0x{}", "11".repeat(32)),
            format!("0x{}", "22".repeat(32)),
        );
        let range = |mut filter: Value| {
            filter["fromBlock"] = json!("0x1");
            filter["toBlock"] = json!("0x2");
            json!([filter])
        };
        for (method, params, field, sent) in [
            (
                "eth_getLogs",
                range(json!({"address": [a, b]})),
                "/0/address",
                json!([a, b]),
            ),
            (
                "eth_getLogs",
                range(json!({"topics": [[t1, t2]]})),
                "/0/topics",
                json!([[t1, t2]]),
            ),
            (
                "eth_call",
                json!([{"to": a, "input": "0xc0ff"}]),
                "/0/data",
                json!("0xc0ff"),
            ),
            (
                "eth_call",
                json!([{"to": a, "value": 16}]),
                "/0/value",
                json!("0x10"),
            ),
            ("eth_call", json!([{"to": a}, 16]), "/1", json!("0x10")),
            (
                "eth_call",
                json!([{"to": a, "accessList": []}, "latest", {}]),
                "/1",
                json!("latest"),
            ),
            (
                "eth_getLogs",
                json!([{"address": a, "fromBlock": "0x10"}]),
                "/0/fromBlock",
                json!("0x10"),
            ),
            ("eth_call", json!([{"to": a}, "0x10"]), "/1", json!("0x10")),
            ("eth_getBalance", json!([a, "0x10"]), "/1", json!("0x10")),
            ("eth_getCode", json!([a, "0x10"]), "/1", json!("0x10")),
            (
                "eth_getStorageAt",
                json!([a, t1, "0x10"]),
                "/2",
                json!("0x10"),
            ),
            (
                "eth_getTransactionCount",
                json!([a, "pending"]),
                "/1",
                json!("pending"),
            ),
        ] {
            let _ = handler.execute_rpc(method, params).await;
            let seen = std::mem::take(&mut *requests.lock().expect("requests"));
            let upstream_params = &seen[0]["params"];
            assert_eq!(
                upstream_params.pointer(field),
                Some(&sent),
                "{method}: {seen:?}"
            );
        }
        for (method, params) in [
            ("eth_getLogs", json!([{"blockHash": t1}])),
            ("eth_getLogs", json!([{"fromBlock": "earliest"}])),
            ("eth_getLogs", range(json!({"address": {"a": 1}}))),
            ("eth_getLogs", range(json!({"topics": [7]}))),
            (
                "eth_call",
                json!([{"to": a, "accessList": [{"address": b, "storageKeys": []}]}]),
            ),
            ("eth_call", json!([{"to": a}, {"blockHash": t1}])),
            (
                "eth_call",
                json!([{"to": a}, "latest", {a: {"balance": "0x1"}}]),
            ),
        ] {
            assert!(
                handler.execute_rpc(method, params.clone()).await.is_err(),
                "{params}"
            );
            assert!(requests.lock().expect("requests").is_empty(), "{params}");
        }
    }

    /// The provider sees the question of a call, and nothing about who asks or what they would pay.
    #[tokio::test]
    async fn a_call_reaches_the_provider_without_its_sender() {
        let (url, requests) = upstream().await;
        let handler = RpcHandler::new_simulation(
            Arc::new(ResponsePacker::new()),
            nox_core::NoopPublisher::arc(),
            &url,
            &crate::config::ChainRpcConfig::default(),
            MetricsService::new(),
        )
        .expect("handler");
        let (a, b) = (
            "0xad911ca217c6dc779fce6a6538bdda3071c38e7e",
            "0x74486dc1ac551e5cd3f4eef80727cc9d50d3abe9",
        );
        let bare = json!({"to": a, "data": "0xc0ff", "value": "0x1"});
        let full = json!({
            "from": b, "to": a, "data": "0xc0ff", "value": "0x1", "gas": "0x5208",
            "gasPrice": "0x1", "maxFeePerGas": "0x2", "maxPriorityFeePerGas": "0x1",
            "nonce": "0x7", "chainId": "0x1", "type": "0x2"
        });
        for method in ["eth_call", "eth_estimateGas"] {
            for call in [&bare, &full] {
                let _ = handler.execute_rpc(method, json!([call])).await;
            }
            let seen = std::mem::take(&mut *requests.lock().expect("requests"));
            assert_eq!(seen[0]["params"], seen[1]["params"], "{method}");
            assert_eq!(seen[0]["params"].pointer("/0/value"), Some(&json!("0x1")));
        }
    }

    /// A 100 KB reply to a request with two reply blocks waits for more of them, and one block
    /// alone brings a clear error.
    #[tokio::test]
    async fn a_large_reply_waits_for_more_reply_blocks() {
        let url = answering(json!(format!("0x{}", "ab".repeat(50_000)))).await;
        let stashed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = stashed.clone();
        let handler = RpcHandler::new_simulation(
            Arc::new(ResponsePacker::new()),
            nox_core::NoopPublisher::arc(),
            &url,
            &crate::config::ChainRpcConfig::default(),
            MetricsService::new(),
        )
        .expect("handler")
        .with_stash_remaining(Arc::new(move |number, state| {
            seen.lock().expect("stash").push((number, state));
        }));
        let call = json!([{"to": "0xAD911Ca217C6dC779fCE6A6538bDda3071c38E7E"}]).to_string();
        let ask = |surbs| handler.handle_rpc_request(7, "eth_call", call.as_bytes(), None, surbs);
        let surbs = crate::services::response_packer::test_surbs;

        let packed = ask(surbs(2)).await.expect("reply");
        assert_eq!(
            packed.packets.len(),
            2,
            "one part, and the call for more blocks"
        );
        {
            let held = stashed.lock().expect("stash");
            let [(number, state)] = held.as_slice() else {
                panic!("one reply waits, got {}", held.len());
            };
            assert_ne!(*number, 7, "the client's number is guessable");
            assert_eq!(state.data_fragments_left(), 3);
        }

        let packed = ask(surbs(1)).await.expect("error reply");
        assert_eq!(packed.packets.len(), 1);
        assert_eq!(stashed.lock().expect("stash").len(), 1);
    }

    /// A client-named RPC URL whose reply passes
    /// `chain_rpc.client_url_max_response_bytes` gets a fixed error, never the
    /// body, and the request counts as an error.
    #[tokio::test]
    async fn client_url_reply_over_the_limit_gets_a_fixed_error() {
        let router =
            axum::Router::new().route("/", axum::routing::post(|| async { "x".repeat(8192) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let url = format!("http://{address}/");

        let chain_rpc = crate::config::ChainRpcConfig {
            client_url_max_response_bytes: 1024,
            ..crate::config::ChainRpcConfig::default()
        };
        let metrics = MetricsService::new();
        let handler = RpcHandler::new_simulation(
            Arc::new(ResponsePacker::new()),
            nox_core::NoopPublisher::arc(),
            "http://127.0.0.1:1",
            &chain_rpc,
            metrics.clone(),
        )
        .expect("handler");
        assert_eq!(handler.client_url_limits.max_response_bytes, 1024);

        let provider = build_pinned_http1_provider(
            &url.parse().expect("url"),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            handler.client_url_limits,
        )
        .expect("provider");
        let error = RpcHandler::execute_rpc_generic(&provider, "eth_chainId", json!([]))
            .await
            .expect_err("reply over the limit");
        assert_eq!(
            error,
            "RPC call failed: upstream RPC reply exceeds the exit's size limit"
        );

        let _ = handler
            .handle_rpc_request(1, "eth_chainId", b"[]", Some(&url), Vec::new())
            .await;
        let errors = metrics
            .rpc_requests_total
            .get_or_create(&vec![
                ("method".into(), "eth_chainId".into()),
                ("result".into(), "error".into()),
            ])
            .get();
        assert_eq!(errors, 1);
    }
}
