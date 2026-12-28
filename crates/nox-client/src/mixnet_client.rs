//! Client for routing blockchain operations through the Nox mixnet with full IP privacy.

use crate::steady::{is_padded, SteadyQueue, CONFIRMATION_AGE};
use crate::surb_budget::{
    AdaptiveSurbBudget, SurbBudget, DEFAULT_RPC_SURBS, USABLE_RESPONSE_PER_SURB,
};
use crate::topology_node::TopologyNode;
use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::rpc::types::{BlockNumberOrTag, Filter, FilterSet, Log};
use base64::{prelude::BASE64_STANDARD, Engine};
use nox_core::models::payloads::{decode_payload, encode_payload};
use nox_core::protocol::steady::{clamp_interval, DEFAULT_INTERVAL};

use futures_util::{SinkExt, StreamExt};
use nox_core::traits::transport::PacketTransport;
use nox_core::IEventPublisher;
use nox_core::NoxEvent;
use nox_core::{Fragment, Fragmenter, Reassembler, ReassemblerConfig};
use nox_core::{RelayerPayload, RpcResponse, ServiceRequest};
use nox_crypto::sphinx::packet::MAX_PAYLOAD_SIZE;
use nox_crypto::sphinx::surb::{Surb, SurbError, SurbRecovery};
use nox_crypto::sphinx::{build_multi_hop_packet, PathHop, SphinxError};
use parking_lot::RwLock;
use rand::{rngs::OsRng, Rng};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::time::MissedTickBehavior;
use tokio_tungstenite::tungstenite::{Error as WsError, Message as WsMessage};
use tracing::{debug, info, warn};

/// When a client's packets leave.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrafficMode {
    /// At once and without cover: fastest, and no traffic while the client is idle. Someone who
    /// watches the client's connection sees when it is used.
    #[default]
    Normal,
    /// One packet in each direction per interval, real or not, for as long as the client runs. The
    /// connection looks the same whether or not the client is used, and exits start its requests at a
    /// random moment within one interval. Needs a transport, a running response loop, an entry node
    /// with the `steady_replies` capability and exits with `held_requests`. Requests fail with
    /// [`MixnetClientError::NotHidden`] while the entry node does not answer steadily. The entry node
    /// itself still sees which messages are replies.
    Hidden {
        /// Moved into the range in [`nox_core::protocol::steady`].
        interval: Duration,
    },
}

impl TrafficMode {
    /// Hidden mode at the default interval.
    #[must_use]
    pub const fn hidden() -> Self {
        Self::Hidden {
            interval: DEFAULT_INTERVAL,
        }
    }

    fn interval(self) -> Option<Duration> {
        match self {
            Self::Normal => None,
            Self::Hidden { interval } => Some(clamp_interval(interval)),
        }
    }
}

/// Configuration for `MixnetClient`.
#[derive(Debug, Clone)]
pub struct MixnetClientConfig {
    pub timeout: Duration,
    pub pow_difficulty: u32,
    pub surbs_per_request: usize,
    /// Routes always start with this entry node if set.
    pub entry_node_pubkey: Option<[u8; 32]>,
    /// FEC parity ratio: 0.0=none, 0.3=30% extra parity SURBs (default), 1.0=100%.
    pub default_fec_ratio: f64,
    /// HTTP poll interval (ms) for SURB responses from entry node.
    pub http_poll_interval_ms: u64,
    /// Accept a 2-hop `[entry, exit]` path when no mix with a distinct key is
    /// available. Off by default: route selection then returns `NoRoute`.
    pub allow_short_paths: bool,
    /// Fewest SURBs to attach to a request, on top of what its budget asks for. 0 adds none.
    pub min_surbs: usize,
    /// Ask for format 2 replies, which carry no handle on the wire.
    pub v2_replies: bool,
    /// When packets leave: at once, or in a steady stream.
    pub traffic: TrafficMode,
}

impl Default for MixnetClientConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_mins(5),
            pow_difficulty: 0,
            surbs_per_request: 10,
            entry_node_pubkey: None,
            default_fec_ratio: 0.3,
            http_poll_interval_ms: 25,
            allow_short_paths: false,
            min_surbs: 0,
            v2_replies: false,
            traffic: TrafficMode::Normal,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BroadcastOptions {
    /// `None` uses exit node's default. SSRF-validated by exit node.
    pub rpc_url: Option<String>,
    /// `None` defaults to `eth_sendRawTransaction`.
    pub rpc_method: Option<String>,
    /// Hint for SURB budget; 0 uses default RPC budget.
    pub expected_response_bytes: usize,
    /// `None` uses `MixnetClientConfig::default_fec_ratio`.
    pub fec_ratio: Option<f64>,
}

/// Errors for `MixnetClient` operations.
#[derive(Debug, Error)]
pub enum MixnetClientError {
    #[error("Request timed out")]
    Timeout,
    #[error("No route available: {0}")]
    NoRoute(String),
    #[error("Packet construction failed: {0}")]
    PacketConstruction(String),
    #[error("SURB construction failed: {0}")]
    SurbConstruction(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("RPC error: {0}")]
    RpcError(String),
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Fragmentation error: {0}")]
    Fragmentation(String),
    #[error("Channel closed")]
    ChannelClosed,
    #[error("Invalid response format")]
    InvalidResponse,
    #[error("Parse error: {0}")]
    Parse(String),
    #[error("SURB budget exceeds forward capacity: {0} fragments needed, max {1}")]
    BudgetExceeded(usize, u32),
    #[error("Hidden mode is not in effect: {0}")]
    NotHidden(&'static str),
    #[error("Transaction rejected by exit node: {0}")]
    TransactionFailed(String),
}

impl From<SphinxError> for MixnetClientError {
    fn from(e: SphinxError) -> Self {
        MixnetClientError::PacketConstruction(e.to_string())
    }
}

impl From<SurbError> for MixnetClientError {
    fn from(e: SurbError) -> Self {
        MixnetClientError::SurbConstruction(e.to_string())
    }
}

impl From<nox_core::InfrastructureError> for MixnetClientError {
    fn from(e: nox_core::InfrastructureError) -> Self {
        MixnetClientError::PacketConstruction(e.to_string())
    }
}

/// Reply IDs in one WebSocket message. An entry node reads messages up to 512 KiB.
const IDS_PER_SUBSCRIBE: usize = 4_096;

const FORWARD_FRAGMENT_CHUNK_SIZE: usize = MAX_PAYLOAD_SIZE - 32;
/// Max replenishment rounds before giving up (matches SDK).
const MAX_REPLENISHMENT_ROUNDS: u32 = 50;
/// Stall timeout: if no new fragments arrive for this long, trigger replenishment.
const STALL_TIMEOUT: Duration = Duration::from_secs(8);

/// Most replenishment packets on their way to one exit.
const MAX_REPLENISHMENT_PACKETS: usize = 16;

/// One spare packet for every this many, so a slow or lost one does not hold up the reply.
const PACKETS_PER_SPARE: usize = 4;

/// Replenishment packets sent without a pause.
const REPLENISHMENT_BATCH: usize = 5;

/// Pause between those batches, so the entry node is not overwhelmed.
const REPLENISHMENT_PAUSE: Duration = Duration::from_millis(50);

type EntrySocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Time limits of the WebSocket to the entry node.
struct SocketTimes {
    /// Longest wait for a connection to open.
    connect: Duration,
    /// Longest time without any frame. Entry nodes ping every 15 s.
    silence: Duration,
    /// How often requests and the socket are checked.
    check: Duration,
    /// Pause before the first try to connect again. It doubles with every failed try.
    first_pause: Duration,
    longest_pause: Duration,
}

impl Default for SocketTimes {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            silence: Duration::from_secs(45),
            check: Duration::from_secs(5),
            first_pause: Duration::from_secs(1),
            longest_pause: Duration::from_mins(1),
        }
    }
}

/// Opens the WebSocket of an entry node, for a `wss` address over TLS with the web's usual roots.
async fn open_socket(url: &str) -> Result<EntrySocket, WsError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| WsError::Tls(error.into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls = tokio_tungstenite::Connector::Rustls(Arc::new(config));
    let (socket, _) =
        tokio_tungstenite::connect_async_tls_with_config(url, None, false, Some(tls)).await?;
    Ok(socket)
}

/// Asks the entry node to push the replies to these SURBs, with their bytes as base64.
fn subscribe_message(surb_ids: &[String]) -> serde_json::Value {
    serde_json::json!({"type": "subscribe", "surb_ids": surb_ids, "encoding": "base64"})
}

/// The reply in a pushed message: base64, or an array of numbers from nodes without base64.
fn reply_bytes(message: &serde_json::Value) -> Option<Vec<u8>> {
    if let Some(text) = message.get("data_b64").and_then(|v| v.as_str()) {
        return BASE64_STANDARD.decode(text).ok();
    }
    let numbers = message.get("data")?.as_array()?;
    let byte = |v: &serde_json::Value| v.as_u64().and_then(|n| u8::try_from(n).ok());
    numbers.iter().map(byte).collect()
}

enum ResponseLoopEnd {
    ChannelClosed,
    Disconnected,
}

struct PendingRequest {
    response_tx: oneshot::Sender<Result<Vec<u8>, MixnetClientError>>,
    reassembler: Reassembler,
    created_at: Instant,
    last_progress_at: Instant,
    replenishment_rounds: u32,
    /// The exit's own number for this request, known once a fragment arrives.
    exit_request_id: Option<u64>,
    /// Set while the exit is asking for more SURBs.
    replenishment: Option<Replenishment>,
}

/// What an exit has been sent since it first ran out of SURBs.
///
/// It uses one SURB per fragment and one per request for more, and asks only when it has
/// none left. The rest of what it was sent is still on its way.
struct Replenishment {
    first_remaining: usize,
    /// Lowest number of missing fragments reported. Requests can arrive out of order.
    remaining: usize,
    repeat_requests: usize,
    sent: usize,
}

impl Replenishment {
    fn new(remaining: usize) -> Self {
        Self {
            first_remaining: remaining,
            remaining,
            repeat_requests: 0,
            sent: 0,
        }
    }

    fn asked_again(&mut self, remaining: usize) {
        self.remaining = self.remaining.min(remaining);
        self.repeat_requests += 1;
    }

    fn on_the_way(&self) -> usize {
        let used = self.first_remaining - self.remaining + self.repeat_requests;
        self.sent.saturating_sub(used)
    }
}

type ResponseReceiver = Arc<RwLock<Option<mpsc::Receiver<(String, Vec<u8>)>>>>;
type SurbRegistry = Arc<RwLock<HashMap<[u8; 16], (u64, SurbRecovery)>>>;
type WsSubscribeSender = Arc<RwLock<Option<mpsc::Sender<Vec<String>>>>>;

pub struct MixnetClient {
    topology: Arc<RwLock<Vec<TopologyNode>>>,
    entry_publisher: Arc<dyn IEventPublisher>,
    transport: Option<Arc<dyn PacketTransport>>,
    entry_url: Option<String>,
    response_rx: ResponseReceiver,
    pending_requests: Arc<RwLock<HashMap<u64, PendingRequest>>>,
    surb_registry: SurbRegistry,
    ws_subscribe_tx: WsSubscribeSender,
    /// `Relaxed` ordering: monotonic counter for unique IDs, no cross-thread deps.
    request_counter: AtomicU64,
    config: MixnetClientConfig,
    packets_sent: AtomicU64,
    responses_received: AtomicU64,
    pub adaptive_budget: AdaptiveSurbBudget,
    /// `request_id` -> path for `NeedMoreSurbs` replenishment.
    replenishment_paths: Arc<RwLock<HashMap<u64, Vec<PathHop>>>>,
    socket_times: SocketTimes,
    /// In use in hidden mode.
    steady: SteadyQueue,
}

impl MixnetClient {
    pub fn new(
        topology: Arc<RwLock<Vec<TopologyNode>>>,
        entry_publisher: Arc<dyn IEventPublisher>,
        response_rx: mpsc::Receiver<(String, Vec<u8>)>,
        config: MixnetClientConfig,
    ) -> Self {
        Self {
            topology,
            entry_publisher,
            transport: None,
            entry_url: None,
            response_rx: Arc::new(RwLock::new(Some(response_rx))),
            pending_requests: Arc::new(RwLock::new(HashMap::new())),
            surb_registry: Arc::new(RwLock::new(HashMap::new())),
            ws_subscribe_tx: Arc::new(RwLock::new(None)),
            request_counter: AtomicU64::new(0),
            config,
            packets_sent: AtomicU64::new(0),
            responses_received: AtomicU64::new(0),
            adaptive_budget: AdaptiveSurbBudget::new(),
            replenishment_paths: Arc::new(RwLock::new(HashMap::new())),
            socket_times: SocketTimes::default(),
            steady: SteadyQueue::default(),
        }
    }

    #[must_use]
    pub fn with_transport(
        mut self,
        transport: Arc<dyn PacketTransport>,
        entry_url: String,
    ) -> Self {
        self.transport = Some(transport);
        self.entry_url = Some(entry_url);
        self
    }

    /// Spawned as a background task to process incoming SURB responses.
    pub async fn run_response_loop(&self) {
        tokio::select! {
            () = self.receive_responses() => {}
            () = self.send_steadily() => {}
        }
    }

    /// Sends one packet per interval: the next one waiting, or one the exit discards.
    async fn send_steadily(&self) {
        let (Some(interval), Some(transport), Some(url)) = (
            self.config.traffic.interval(),
            &self.transport,
            &self.entry_url,
        ) else {
            return std::future::pending().await;
        };
        let mut ticks = tokio::time::interval(interval);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // Built ahead, so that building it does not delay the packet after a tick.
        let mut spare = None;
        loop {
            if spare.is_none() {
                spare = self
                    .dummy_packet()
                    .inspect_err(|error| warn!(%error, "No cover packet"))
                    .ok();
            }
            ticks.tick().await;
            if let Some(packet) = self.steady.next_packet().or_else(|| spare.take()) {
                let (transport, url) = (transport.clone(), url.clone());
                tokio::spawn(async move {
                    if let Err(error) = transport.send_packet(&url, &packet).await {
                        warn!(%error, "Packet was not sent");
                    }
                });
            }
        }
    }

    /// Waits a moment for the entry node's steady stream. Without it, replies would show.
    async fn wait_until_hidden(&self) -> Result<(), MixnetClientError> {
        if self.transport.is_none() || self.entry_url.is_none() {
            return Err(MixnetClientError::NotHidden("it needs a transport"));
        }
        let confirmed = async {
            while !self.steady.is_confirmed() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(CONFIRMATION_AGE, confirmed)
            .await
            .map_err(|_| {
                MixnetClientError::NotHidden("the entry node does not answer in a steady stream")
            })
    }

    fn dummy_packet(&self) -> Result<Vec<u8>, MixnetClientError> {
        let payload = encode_payload(&RelayerPayload::Dummy {
            padding: vec![0; 32],
        })
        .map_err(MixnetClientError::Serialization)?;
        let path = self.select_route()?;
        Ok(build_multi_hop_packet(
            &path,
            &payload,
            self.config.pow_difficulty,
        )?)
    }

    async fn receive_responses(&self) {
        let Some(mut rx) = self.response_rx.write().take() else {
            warn!("Response loop already running or receiver taken");
            return;
        };

        info!("MixnetClient response loop started");

        let times = &self.socket_times;
        let mut cleanup_interval = tokio::time::interval(times.check);

        let Some(url) = self
            .entry_url
            .as_ref()
            .map(|u| u.replace("http://", "ws://").replace("https://", "wss://") + "/api/v1/ws")
        else {
            self.run_poll_response_loop(
                &mut rx,
                &mut cleanup_interval,
                std::future::pending::<()>(),
            )
            .await;
            return;
        };

        let mut pause = Duration::ZERO;
        loop {
            // The client polls over HTTP whenever it has no WebSocket.
            let connect = async {
                tokio::time::sleep(pause).await;
                tokio::time::timeout(times.connect, Box::pin(open_socket(&url))).await
            };
            let Some(connected) = self
                .run_poll_response_loop(&mut rx, &mut cleanup_interval, connect)
                .await
            else {
                return;
            };
            let next_pause = match connected {
                Ok(Ok(ws)) => {
                    info!("WebSocket connected to {url}");
                    match self
                        .run_ws_response_loop(&mut rx, ws, &mut cleanup_interval)
                        .await
                    {
                        ResponseLoopEnd::ChannelClosed => return,
                        // Entry nodes close every WebSocket after a few minutes.
                        ResponseLoopEnd::Disconnected => info!("WebSocket closed, reconnecting"),
                    }
                    times.first_pause
                }
                Ok(Err(error)) => {
                    warn!("WebSocket connection failed ({error}), polling over HTTP");
                    (pause * 2).clamp(times.first_pause, times.longest_pause)
                }
                Err(_) => {
                    warn!("WebSocket connection timed out, polling over HTTP");
                    (pause * 2).clamp(times.first_pause, times.longest_pause)
                }
            };
            // Up to a quarter more, so the clients of a restarted node do not all return at once.
            pause = next_pause.mul_f64(1.0 + rand::random::<f64>() / 4.0);
        }
    }

    async fn run_ws_response_loop(
        &self,
        rx: &mut mpsc::Receiver<(String, Vec<u8>)>,
        ws: EntrySocket,
        cleanup_interval: &mut tokio::time::Interval,
    ) -> ResponseLoopEnd {
        let (mut ws_tx, mut ws_rx) = ws.split();

        // Channel for new SURB subscriptions from request creation. It is in place before the
        // open SURBs are read, so a SURB made in between is subscribed too.
        let (sub_tx, mut sub_rx) = mpsc::channel::<Vec<String>>(64);
        *self.ws_subscribe_tx.write() = Some(sub_tx);

        // Subscribe all active SURBs
        let ids: Vec<_> = self.surb_registry.read().keys().map(hex::encode).collect();
        let steady = self.config.traffic.interval();
        let now = if steady.is_some() {
            self.steady.restart_announcements(ids);
            Vec::new()
        } else {
            ids
        };
        for ids in now.chunks(IDS_PER_SUBSCRIBE) {
            let msg = subscribe_message(ids);
            let _ = ws_tx.send(WsMessage::Text(msg.to_string())).await;
        }
        let interval = steady.unwrap_or(DEFAULT_INTERVAL);
        let mut announcements = tokio::time::interval(interval);
        announcements.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // The entry node learns reply IDs only on a connection that is steady: otherwise it would
        // push the replies at once.
        let mut is_steady = false;

        let mut last_frame_at = Instant::now();
        loop {
            tokio::select! {
                _ = announcements.tick(), if steady.is_some() => {
                    let msg = self.steady.next_announcement(interval.as_millis(), is_steady);
                    let _ = ws_tx.send(WsMessage::Text(msg)).await;
                }
                msg = rx.recv() => {
                    if let Some((packet_id, data)) = msg {
                        self.handle_response(&packet_id, &data).await;
                    } else {
                        return ResponseLoopEnd::ChannelClosed;
                    }
                }
                ws_msg = ws_rx.next() => {
                    last_frame_at = Instant::now();
                    match ws_msg {
                        Some(Ok(WsMessage::Text(text))) => {
                            if steady.is_some() && is_padded(&text) {
                                self.steady.confirm();
                                is_steady = true;
                            }
                            if let Ok(msg) = serde_json::from_str::<serde_json::Value>(&text) {
                                if msg.get("type").and_then(|v| v.as_str()) == Some("response") {
                                    if let (Some(id), Some(bytes)) = (
                                        msg.get("id").and_then(|v| v.as_str()),
                                        reply_bytes(&msg),
                                    ) {
                                        self.handle_response(id, &bytes).await;
                                    }
                                }
                            }
                        }
                        Some(Ok(WsMessage::Close(_))) | None => {
                            return ResponseLoopEnd::Disconnected;
                        }
                        _ => {}
                    }
                }
                new_ids = sub_rx.recv() => {
                    for ids in new_ids.iter().flat_map(|ids| ids.chunks(IDS_PER_SUBSCRIBE)) {
                        let msg = subscribe_message(ids);
                        let _ = ws_tx.send(WsMessage::Text(msg.to_string())).await;
                    }
                }
                _ = cleanup_interval.tick() => {
                    self.cleanup_stale_requests();
                    self.check_stalled_requests();
                    if last_frame_at.elapsed() > self.socket_times.silence {
                        warn!("No sign of the entry node, closing the WebSocket");
                        return ResponseLoopEnd::Disconnected;
                    }
                }
            }
        }
    }

    /// Polls for replies until `until` is done, and returns its output. `None` if the response
    /// channel closed first.
    async fn run_poll_response_loop<T>(
        &self,
        rx: &mut mpsc::Receiver<(String, Vec<u8>)>,
        cleanup_interval: &mut tokio::time::Interval,
        until: impl std::future::Future<Output = T>,
    ) -> Option<T> {
        tokio::pin!(until);
        let poll_ms = self.config.http_poll_interval_ms;
        let mut http_poll_interval = tokio::time::interval(Duration::from_millis(poll_ms));

        loop {
            tokio::select! {
                done = &mut until => return Some(done),
                msg = rx.recv() => {
                    if let Some((packet_id, data)) = msg {
                        self.handle_response(&packet_id, &data).await;
                    } else {
                        warn!("MixnetClient response channel closed");
                        return None;
                    }
                }
                // In hidden mode polling would show when replies are expected.
                _ = http_poll_interval.tick(),
                    if self.transport.is_some() && self.config.traffic == TrafficMode::Normal => {
                    if let (Some(transport), Some(url)) = (&self.transport, &self.entry_url) {
                        let surb_ids: Vec<String> =
                            self.surb_registry.read().keys().map(hex::encode).collect();
                        if surb_ids.is_empty() {
                            continue;
                        }
                        match transport.recv_responses_batch(url, &surb_ids).await {
                            Ok(responses) if responses.len() > 10 => {
                                self.handle_responses_parallel(responses);
                            }
                            Ok(responses) => {
                                for (id, data) in responses {
                                    self.handle_response(&id, &data).await;
                                }
                            }
                            Err(e) => {
                                warn!("HTTP batch poll failed: {e}");
                            }
                        }
                    }
                }
                _ = cleanup_interval.tick() => {
                    self.cleanup_stale_requests();
                    self.check_stalled_requests();
                }
            }
        }
    }

    /// Parallel batch: decrypt via rayon, then feed fragments into reassemblers.
    fn handle_responses_parallel(&self, responses: Vec<(String, Vec<u8>)>) {
        type DecryptedItem = ([u8; 16], u64, Vec<u8>);
        let decrypted: Vec<Option<DecryptedItem>> = {
            let registry = self.surb_registry.read();
            use rayon::prelude::*;
            responses
                .par_iter()
                .map(|(packet_id, data)| {
                    let surb_id_hex = Self::extract_surb_id(packet_id)?;
                    let (request_id, recovery) = registry.get(&surb_id_hex)?;
                    let plain = recovery.decrypt(data).ok()?;
                    Some((surb_id_hex, *request_id, plain))
                })
                .collect()
        };

        for (surb_id, request_id, decrypted_data) in decrypted.into_iter().flatten() {
            match decode_payload::<RelayerPayload>(&decrypted_data) {
                Ok(RelayerPayload::ServiceResponse { fragment, .. }) => {
                    self.surb_registry.write().remove(&surb_id);
                    self.responses_received.fetch_add(1, Ordering::Relaxed);
                    self.process_response_fragment(request_id, fragment);
                }
                Ok(RelayerPayload::NeedMoreSurbs {
                    request_id: exit_request_id,
                    fragments_remaining,
                }) => {
                    self.surb_registry.write().remove(&surb_id);
                    self.responses_received.fetch_add(1, Ordering::Relaxed);
                    self.handle_need_more_surbs(request_id, exit_request_id, fragments_remaining);
                }
                _ => {
                    debug!("Parallel batch: unknown payload type, skipping");
                }
            }
        }
    }

    /// SURBs consumed only after decrypted data parses (prevents false-positive consumption).
    async fn handle_response(&self, packet_id: &str, data: &[u8]) {
        // O(1) fast path: parse SURB ID from packet_id to avoid trial decryption
        let match_result = if let Some(surb_id_hex) = Self::extract_surb_id(packet_id) {
            let registry = self.surb_registry.read();
            if let Some((request_id, recovery)) = registry.get(&surb_id_hex) {
                match recovery.decrypt(data) {
                    Ok(decrypted) => Some((surb_id_hex, *request_id, decrypted)),
                    Err(_) => None,
                }
            } else {
                None
            }
        } else {
            // Fallback: trial decryption (event-bus path without SURB ID in packet_id)
            let registry = self.surb_registry.read();
            let mut found = None;
            for (surb_id, (request_id, recovery)) in registry.iter() {
                if let Ok(decrypted) = recovery.decrypt(data) {
                    found = Some((*surb_id, *request_id, decrypted));
                    break;
                }
            }
            found
        };

        let Some((surb_id, request_id, decrypted)) = match_result else {
            let pending_count = self.pending_requests.read().len();
            if pending_count > 0 {
                debug!(
                    "SURB response could not be matched/decrypted (data_len={}, pending_count={})",
                    data.len(),
                    pending_count
                );
            } else {
                debug!(
                    "Received response but no pending requests (data_len={})",
                    data.len()
                );
            }
            return;
        };

        match decode_payload::<RelayerPayload>(&decrypted) {
            Ok(RelayerPayload::ServiceResponse {
                request_id: _resp_request_id,
                fragment,
            }) => {
                // Use request_id from SURB registry (mixnet-level), not ServiceResponse's
                self.surb_registry.write().remove(&surb_id);
                self.responses_received.fetch_add(1, Ordering::Relaxed);
                self.process_response_fragment(request_id, fragment);
            }
            Ok(RelayerPayload::NeedMoreSurbs {
                request_id: exit_request_id,
                fragments_remaining,
            }) => {
                self.surb_registry.write().remove(&surb_id);
                self.responses_received.fetch_add(1, Ordering::Relaxed);
                self.handle_need_more_surbs(request_id, exit_request_id, fragments_remaining);
            }
            Ok(_) => {
                self.surb_registry.write().remove(&surb_id);
                self.responses_received.fetch_add(1, Ordering::Relaxed);
                debug!("Received non-ServiceResponse payload, ignoring");
            }
            Err(e) => {
                // Backward compat: try raw RpcResponse
                if let Ok(rpc_response) = bincode::deserialize::<RpcResponse>(&decrypted) {
                    self.surb_registry.write().remove(&surb_id);
                    self.responses_received.fetch_add(1, Ordering::Relaxed);
                    match rpc_response.result {
                        Ok(data) => self.complete_request(request_id, Ok(data)),
                        Err(err) => {
                            self.complete_request(
                                request_id,
                                Err(MixnetClientError::RpcError(err)),
                            );
                        }
                    }
                } else {
                    debug!(
                        "Decrypted data failed to parse, keeping SURB (data_len={}): {}",
                        decrypted.len(),
                        e
                    );
                }
            }
        }
    }

    /// Parse SURB ID from `"reply-{request_id}-{32hex_surb_id}"` format.
    fn extract_surb_id(packet_id: &str) -> Option<[u8; 16]> {
        let rest = packet_id.strip_prefix("reply-")?;
        let last_dash = rest.rfind('-')?;
        let hex_part = &rest[last_dash + 1..];
        let mut id = [0u8; 16];
        hex::decode_to_slice(hex_part, &mut id).ok()?;
        Some(id)
    }

    fn process_response_fragment(&self, request_id: u64, fragment: Fragment) {
        if let Some(ref fec) = fragment.fec {
            debug!(
                request_id = request_id,
                sequence = fragment.sequence,
                total = fragment.total_fragments,
                data_shards = fec.data_shard_count,
                parity_shards = fragment
                    .total_fragments
                    .saturating_sub(fec.data_shard_count),
                is_parity = fragment.sequence >= fec.data_shard_count,
                "Received FEC-protected fragment"
            );
        }

        let mut pending = self.pending_requests.write();
        let Some(request) = pending.get_mut(&request_id) else {
            debug!(request_id = request_id, "Fragment for unknown request");
            return;
        };

        request.last_progress_at = Instant::now();
        request.exit_request_id = Some(fragment.message_id);

        match request.reassembler.add_fragment(fragment) {
            Ok(Some(assembled_data)) => {
                let Some(request) = pending.remove(&request_id) else {
                    warn!(
                        request_id = request_id,
                        "Request disappeared between get_mut and remove"
                    );
                    return;
                };
                drop(pending);
                self.cleanup_surbs_for_request(request_id);

                if let Ok(rpc_response) = bincode::deserialize::<RpcResponse>(&assembled_data) {
                    match rpc_response.result {
                        Ok(data) => {
                            let _ = request.response_tx.send(Ok(data));
                            info!(request_id = request_id, "RPC response reassembled");
                        }
                        Err(err) => {
                            let _ = request
                                .response_tx
                                .send(Err(MixnetClientError::RpcError(err)));
                        }
                    }
                } else {
                    debug!(
                        request_id = request_id,
                        data_len = assembled_data.len(),
                        "Response is not RpcResponse, forwarding raw bytes"
                    );
                    let _ = request.response_tx.send(Ok(assembled_data));
                }
            }
            Ok(None) => {
                debug!(
                    request_id = request_id,
                    progress = ?request.reassembler.message_progress(request_id),
                    "Fragment received, awaiting more"
                );
            }
            Err(e) => {
                warn!(request_id = request_id, error = %e, "Fragment reassembly error");
            }
        }
    }

    fn complete_request(&self, request_id: u64, result: Result<Vec<u8>, MixnetClientError>) {
        let mut pending = self.pending_requests.write();
        if let Some(request) = pending.remove(&request_id) {
            let _ = request.response_tx.send(result);
            debug!(request_id = request_id, "Request completed");
        }
        drop(pending);
        self.cleanup_surbs_for_request(request_id);
    }

    fn cleanup_surbs_for_request(&self, request_id: u64) {
        let mut registry = self.surb_registry.write();
        registry.retain(|_, (rid, _)| *rid != request_id);
        self.replenishment_paths.write().remove(&request_id);
    }

    /// Check for stalled requests and trigger replenishment if fragments stopped arriving.
    fn check_stalled_requests(&self) {
        if self.steady.has_packets() {
            return; // what the exit needs may still wait for its turn
        }
        let mut stalled = Vec::new();
        for (id, req) in self.pending_requests.write().iter_mut() {
            let Some(exit_request_id) = req.exit_request_id else {
                continue;
            };
            if req.last_progress_at.elapsed() > STALL_TIMEOUT
                && req.replenishment_rounds < MAX_REPLENISHMENT_ROUNDS
            {
                req.replenishment_rounds += 1;
                req.last_progress_at = Instant::now(); // reset to avoid rapid re-triggering
                req.replenishment = None; // what was on its way is lost
                stalled.push((*id, exit_request_id, req.replenishment_rounds));
            }
        }

        for (request_id, exit_request_id, round) in stalled {
            warn!(request_id, round, "Stall detected -- sending SURBs");
            self.replenish(request_id, exit_request_id, DEFAULT_RPC_SURBS * 2, 0);
        }
    }

    /// Answers an exit that ran out of SURBs with `fragments_remaining` still to send.
    fn handle_need_more_surbs(
        &self,
        request_id: u64,
        exit_request_id: u64,
        fragments_remaining: u32,
    ) {
        warn!(
            request_id,
            fragments_remaining, "Exit node ran out of SURBs -- sending replenishment batch"
        );
        let mut pending = self.pending_requests.write();
        let Some(request) = pending.get_mut(&request_id) else {
            return;
        };
        let fragments = fragments_remaining as usize;
        if let Some(replenishment) = &mut request.replenishment {
            replenishment.asked_again(fragments);
        }
        let state = request
            .replenishment
            .get_or_insert_with(|| Replenishment::new(fragments));
        if state.on_the_way() < state.remaining {
            state.sent += self.replenish(
                request_id,
                exit_request_id,
                state.remaining,
                state.on_the_way(),
            );
        }
    }

    /// Sends fresh SURBs for `fragments` more fragments of `request_id`, which the exit knows
    /// as `exit_request_id`, less the `on_the_way` ones. Returns how many it sent.
    fn replenish(
        &self,
        request_id: u64,
        exit_request_id: u64,
        fragments: usize,
        on_the_way: usize,
    ) -> usize {
        let Some(path) = self.replenishment_paths.read().get(&request_id).cloned() else {
            warn!(request_id, "No path stored for replenishment");
            return 0;
        };
        let (surbs, packets) = match self.replenishment_packets(
            &path,
            request_id,
            exit_request_id,
            fragments,
            on_the_way,
        ) {
            Ok(built) => built,
            Err(error) => {
                warn!(request_id, %error, "Replenishment failed");
                return 0;
            }
        };
        info!(
            request_id,
            surbs,
            packets = packets.len(),
            "Sending replenishment"
        );

        if self.config.traffic != TrafficMode::Normal {
            if let Err(error) = self.steady.push_packets(packets) {
                warn!(request_id, %error, "Replenishment failed");
                return 0;
            }
            return surbs;
        }
        let publisher = self.entry_publisher.clone();
        let transport = self.transport.clone();
        let entry_url = self.entry_url.clone();
        let counter_base = self
            .request_counter
            .fetch_add(packets.len() as u64, Ordering::Relaxed);
        tokio::spawn(async move {
            for (i, packet) in packets.into_iter().enumerate() {
                if i > 0 && i % REPLENISHMENT_BATCH == 0 {
                    tokio::time::sleep(REPLENISHMENT_PAUSE).await;
                }
                if let (Some(transport), Some(url)) = (&transport, &entry_url) {
                    let _ = transport.send_packet(url, &packet).await;
                } else {
                    let _ = publisher.publish(NoxEvent::PacketReceived {
                        packet_id: format!("replenish-{}", counter_base + i as u64),
                        size_bytes: packet.len(),
                        data: packet,
                        reply_handle: None,
                        prev_peer: None,
                    });
                }
            }
        });
        surbs
    }

    fn replenishment_packets(
        &self,
        path: &[PathHop],
        request_id: u64,
        exit_request_id: u64,
        fragments: usize,
        on_the_way: usize,
    ) -> Result<(usize, Vec<Vec<u8>>), MixnetClientError> {
        let payload = |surbs: Vec<Surb>| {
            let inner = encode_payload(&ServiceRequest::ReplenishSurbs {
                request_id: exit_request_id,
                surbs,
            })?;
            encode_payload(&RelayerPayload::AnonymousRequest {
                inner,
                reply_surbs: vec![],
            })
        };
        // SURBs of one path all have the same size, so the first shows how many fit.
        let mut surbs = self.create_surbs(path, request_id, 1)?;
        let surb_size = bincode::serialized_size(&surbs)
            .map_err(|error| MixnetClientError::Serialization(error.to_string()))?;
        let empty = payload(vec![])
            .map_err(MixnetClientError::Serialization)?
            .len();
        let per_packet = ((MAX_PAYLOAD_SIZE - 2).saturating_sub(empty) / surb_size as usize).max(1);
        // Each packet that does not complete the reply costs one SURB to ask for more.
        let needed_packets = fragments
            .saturating_sub(1)
            .div_ceil((per_packet - 1).max(1))
            .max(1);
        let spare_packets = needed_packets.div_ceil(PACKETS_PER_SPARE);
        let count = (fragments + needed_packets - 1 + spare_packets * per_packet)
            .min(per_packet * MAX_REPLENISHMENT_PACKETS)
            .saturating_sub(on_the_way)
            .max(1);
        surbs.extend(self.create_surbs(path, request_id, count - 1)?);

        let mut packets = Vec::new();
        while !surbs.is_empty() {
            let rest = surbs.split_off(per_packet.min(surbs.len()));
            let bytes = payload(std::mem::replace(&mut surbs, rest))
                .map_err(MixnetClientError::Serialization)?;
            packets.push(build_multi_hop_packet(
                path,
                &bytes,
                self.config.pow_difficulty,
            )?);
        }
        Ok((count, packets))
    }

    fn cleanup_stale_requests(&self) {
        let now = Instant::now();
        let timeout = self.config.timeout;

        let mut pending = self.pending_requests.write();
        let stale_ids: Vec<_> = pending
            .iter()
            .filter(|(_, req)| now.duration_since(req.created_at) > timeout)
            .map(|(id, _)| *id)
            .collect();

        for &id in &stale_ids {
            if let Some(request) = pending.remove(&id) {
                let _ = request.response_tx.send(Err(MixnetClientError::Timeout));
                warn!(request_id = id, "Request timed out");
            }
        }
        drop(pending);

        for &id in &stale_ids {
            self.cleanup_surbs_for_request(id);
        }
    }

    fn select_route(&self) -> Result<Vec<PathHop>, MixnetClientError> {
        let topology = self.topology.read();
        let mut rng = rand::rngs::OsRng;
        crate::route::select_path(
            &topology,
            self.config.entry_node_pubkey.as_ref(),
            self.config.allow_short_paths,
            &mut rng,
        )
        .map_err(MixnetClientError::NoRoute)
    }

    fn get_first_hop(&self, path: &[PathHop]) -> String {
        path.first().map(|h| h.address.clone()).unwrap_or_default()
    }

    async fn send_request_with_budget(
        &self,
        payload: RelayerPayload,
        budget: SurbBudget,
        fec_ratio: f64,
    ) -> Result<Vec<u8>, MixnetClientError> {
        let t0 = Instant::now();

        let hidden = self.config.traffic.interval();
        if hidden.is_some() {
            self.wait_until_hidden().await?;
        }

        // Smart SURB fill: if request fits in 1 packet, pack remaining space with SURBs.
        // Use the larger of budget-calculated or packet-fill count.
        let budget_surbs = budget.surb_count_with_fec(fec_ratio);
        let inner_bytes = match &payload {
            RelayerPayload::AnonymousRequest { inner, .. } => inner.len(),
            _ => 0,
        };
        let fill_surbs = SurbBudget::fill_remaining_packet(inner_bytes);
        let surb_count = match hidden {
            // The exit uses every SURB, and each reply takes one interval to arrive.
            Some(_) => budget_surbs,
            None => budget_surbs.max(fill_surbs),
        }
        .max(self.config.min_surbs);

        let path = self.select_route()?;

        let request_id: u64 = rand::random();
        let surbs = self.create_surbs(&path, request_id, surb_count)?;
        let t_surbs = t0.elapsed();

        let payload_with_surbs = match payload {
            RelayerPayload::AnonymousRequest { inner, .. } => match hidden {
                Some(interval) => RelayerPayload::HeldRequest {
                    hold_ms: OsRng.gen_range(0..interval.as_millis() as u32),
                    inner,
                    reply_surbs: surbs,
                },
                None => RelayerPayload::AnonymousRequest {
                    inner,
                    reply_surbs: surbs,
                },
            },
            other => other,
        };

        let payload_bytes =
            encode_payload(&payload_with_surbs).map_err(MixnetClientError::Serialization)?;

        // Register pending request BEFORE sending (avoids race).
        // Buffer sized to expected response + 20% headroom for FEC/framing.
        let reassembler_buffer = {
            let expected = budget.expected_response_bytes;
            let derived = expected + expected / 5;
            let default_bytes = ReassemblerConfig::default().max_buffer_bytes;
            derived.max(default_bytes)
        };
        let reassembler_config = ReassemblerConfig {
            max_buffer_bytes: reassembler_buffer,
            ..ReassemblerConfig::default()
        };
        let (response_tx, response_rx) = oneshot::channel();
        {
            let mut pending = self.pending_requests.write();
            pending.insert(
                request_id,
                PendingRequest {
                    response_tx,
                    reassembler: Reassembler::new(reassembler_config),
                    created_at: Instant::now(),
                    last_progress_at: Instant::now(),
                    replenishment_rounds: 0,
                    exit_request_id: None,
                    replenishment: None,
                },
            );
        }
        self.replenishment_paths
            .write()
            .insert(request_id, path.clone());

        let first_hop = self.get_first_hop(&path);
        let counter_id = self.request_counter.fetch_add(1, Ordering::Relaxed);

        if payload_bytes.len() < MAX_PAYLOAD_SIZE - 1 {
            let packet = build_multi_hop_packet(&path, &payload_bytes, self.config.pow_difficulty)?;

            if hidden.is_some() {
                self.steady.push_packets(vec![packet])?;
            } else if let (Some(transport), Some(url)) = (&self.transport, &self.entry_url) {
                transport.send_packet(url, &packet).await.map_err(|e| {
                    MixnetClientError::PacketConstruction(format!("HTTP transport: {e}"))
                })?;
            } else {
                self.entry_publisher
                    .publish(NoxEvent::PacketReceived {
                        packet_id: format!("mixnet-{counter_id}"),
                        data: packet,
                        size_bytes: payload_bytes.len(),
                        reply_handle: None,
                        prev_peer: None,
                    })
                    .map_err(|_| MixnetClientError::ChannelClosed)?;
            }

            self.packets_sent.fetch_add(1, Ordering::Relaxed);

            debug!(
                request_id = request_id,
                first_hop = %first_hop,
                surbs = surb_count,
                payload_size = payload_bytes.len(),
                "Sent single packet via mixnet"
            );
        } else {
            let fragmenter = Fragmenter::new();
            let fragments = fragmenter
                .fragment(request_id, &payload_bytes, FORWARD_FRAGMENT_CHUNK_SIZE)
                .map_err(|e| MixnetClientError::Fragmentation(e.to_string()))?;

            let num_fragments = fragments.len();

            let mut waiting = Vec::new();
            for (i, frag) in fragments.into_iter().enumerate() {
                let frag_payload = RelayerPayload::Fragment { frag };
                let frag_bytes =
                    encode_payload(&frag_payload).map_err(MixnetClientError::Serialization)?;

                let packet =
                    build_multi_hop_packet(&path, &frag_bytes, self.config.pow_difficulty)?;

                if hidden.is_some() {
                    waiting.push(packet);
                } else if let (Some(transport), Some(url)) = (&self.transport, &self.entry_url) {
                    transport.send_packet(url, &packet).await.map_err(|e| {
                        MixnetClientError::PacketConstruction(format!("HTTP transport: {e}"))
                    })?;
                } else {
                    self.entry_publisher
                        .publish(NoxEvent::PacketReceived {
                            packet_id: format!("mixnet-{counter_id}-frag-{i}"),
                            data: packet,
                            size_bytes: frag_bytes.len(),
                            reply_handle: None,
                            prev_peer: None,
                        })
                        .map_err(|_| MixnetClientError::ChannelClosed)?;
                }
            }

            self.steady.push_packets(waiting)?;

            self.packets_sent
                .fetch_add(num_fragments as u64, Ordering::Relaxed);

            info!(
                request_id = request_id,
                first_hop = %first_hop,
                surbs = surb_count,
                fragments = num_fragments,
                total_bytes = payload_bytes.len(),
                "Sent fragmented request via mixnet"
            );
        }

        let t_sent = t0.elapsed();

        let result = match tokio::time::timeout(self.config.timeout, response_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(MixnetClientError::ChannelClosed),
            Err(_) => {
                self.pending_requests.write().remove(&request_id);
                self.cleanup_surbs_for_request(request_id);
                Err(MixnetClientError::Timeout)
            }
        };
        let t_total = t0.elapsed();
        info!(
            request_id,
            surb_gen_ms = t_surbs.as_millis() as u64,
            send_ms = t_sent.saturating_sub(t_surbs).as_millis() as u64,
            wait_ms = t_total.saturating_sub(t_sent).as_millis() as u64,
            total_ms = t_total.as_millis() as u64,
            surb_count,
            "Request timing breakdown"
        );
        result
    }

    /// Return path: forward path reversed, excluding exit node.
    fn create_surbs(
        &self,
        forward_path: &[PathHop],
        request_id: u64,
        surb_count: usize,
    ) -> Result<Vec<Surb>, MixnetClientError> {
        let return_path: Vec<_> = if forward_path.len() > 1 {
            forward_path[..forward_path.len() - 1]
                .iter()
                .rev()
                .cloned()
                .collect()
        } else {
            forward_path.iter().rev().cloned().collect()
        };

        let pow = self.config.pow_difficulty;
        let v2_replies = self.config.v2_replies;
        type SurbResult = Result<([u8; 16], Surb, SurbRecovery), SurbError>;
        let results: Vec<SurbResult> = {
            use rayon::prelude::*;
            (0..surb_count)
                .into_par_iter()
                .map(|_| {
                    if v2_replies {
                        let (surb, recovery) = Surb::new_v2(&return_path, pow)?;
                        Ok((recovery.id, surb, recovery))
                    } else {
                        let surb_id: [u8; 16] = rand::random();
                        let (surb, recovery) = Surb::new(&return_path, surb_id, pow)?;
                        Ok((surb_id, surb, recovery))
                    }
                })
                .collect()
        };

        let mut surbs = Vec::with_capacity(surb_count);
        let mut new_ids = Vec::with_capacity(surb_count);
        let mut registry = self.surb_registry.write();
        for result in results {
            let (surb_id, surb, recovery) = result?;
            new_ids.push(hex::encode(surb_id));
            registry.insert(surb_id, (request_id, recovery));
            surbs.push(surb);
        }
        drop(registry);

        if self.config.traffic != TrafficMode::Normal {
            self.steady.announce(new_ids);
        } else if let Some(tx) = self.ws_subscribe_tx.read().as_ref() {
            let _ = tx.try_send(new_ids);
        }

        Ok(surbs)
    }

    pub async fn rpc_call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, MixnetClientError> {
        self.rpc_call_to(method, params, None).await
    }

    /// RPC call targeting a custom RPC URL (SSRF-validated by exit node).
    pub async fn rpc_call_to(
        &self,
        method: &str,
        params: serde_json::Value,
        rpc_url: Option<String>,
    ) -> Result<serde_json::Value, MixnetClientError> {
        let budget = self.adaptive_budget.budget_for(method);
        let result = self
            .rpc_call_with_budget_and_url(method, params, budget, rpc_url)
            .await;
        if let Ok(ref val) = result {
            let size = serde_json::to_vec(val).map_or(0, |value| value.len());
            self.adaptive_budget.record(method, size);
        }
        result
    }

    pub async fn rpc_call_with_budget(
        &self,
        method: &str,
        params: serde_json::Value,
        budget: SurbBudget,
    ) -> Result<serde_json::Value, MixnetClientError> {
        self.rpc_call_with_budget_and_url(method, params, budget, None)
            .await
    }

    pub async fn rpc_call_with_budget_and_url(
        &self,
        method: &str,
        params: serde_json::Value,
        budget: SurbBudget,
        rpc_url: Option<String>,
    ) -> Result<serde_json::Value, MixnetClientError> {
        let request_id = self.request_counter.fetch_add(1, Ordering::Relaxed);

        let params_bytes = serde_json::to_vec(&params)
            .map_err(|e| MixnetClientError::Serialization(e.to_string()))?;

        let service_request = ServiceRequest::RpcRequest {
            method: method.to_string(),
            params: params_bytes,
            id: request_id,
            rpc_url,
        };

        let inner = encode_payload(&service_request).map_err(MixnetClientError::Serialization)?;

        let payload = RelayerPayload::AnonymousRequest {
            inner,
            reply_surbs: vec![],
        };

        let response_bytes = self
            .send_request_with_budget(payload, budget, self.config.default_fec_ratio)
            .await?;

        serde_json::from_slice(&response_bytes).map_err(|e| MixnetClientError::Parse(e.to_string()))
    }

    /// One value as a string, several as a sorted array, none as `None`.
    fn filter_set_value<T>(set: &FilterSet<T>) -> Option<serde_json::Value>
    where
        T: Eq + std::hash::Hash + std::fmt::Debug,
    {
        let mut items: Vec<String> = set.iter().map(|item| format!("{item:?}")).collect();
        items.sort();
        match items.len() {
            0 => None,
            1 => items.pop().map(serde_json::Value::from),
            _ => Some(serde_json::json!(items)),
        }
    }

    fn build_get_logs_params(filter: &Filter) -> serde_json::Value {
        let address_value = Self::filter_set_value(&filter.address);

        let topics_value: Vec<_> = filter
            .topics
            .iter()
            .map(|topic| Self::filter_set_value(topic).unwrap_or(serde_json::Value::Null))
            .collect();

        let mut filter_obj = serde_json::Map::new();

        if let Some(addr) = address_value {
            filter_obj.insert("address".to_string(), addr);
        }

        if let Some(from) = filter.block_option.get_from_block() {
            if let Some(num) = from.as_number() {
                filter_obj.insert(
                    "fromBlock".to_string(),
                    serde_json::json!(format!("0x{:x}", num)),
                );
            }
        }

        if let Some(to) = filter.block_option.get_to_block() {
            if let Some(num) = to.as_number() {
                filter_obj.insert(
                    "toBlock".to_string(),
                    serde_json::json!(format!("0x{:x}", num)),
                );
            }
        }

        if !topics_value.is_empty() && !topics_value.iter().all(serde_json::Value::is_null) {
            filter_obj.insert("topics".to_string(), serde_json::json!(topics_value));
        }

        serde_json::json!([filter_obj])
    }

    pub async fn get_logs(&self, filter: &Filter) -> Result<Vec<Log>, MixnetClientError> {
        let params = Self::build_get_logs_params(filter);
        // Use adaptive budget if available, otherwise heuristic from block range
        let budget = {
            let adaptive = self.adaptive_budget.budget_for("eth_getLogs");
            if adaptive.expected_response_bytes > 0 {
                adaptive
            } else {
                Self::estimate_log_budget(filter)
            }
        };
        let result = self
            .rpc_call_with_budget("eth_getLogs", params, budget)
            .await?;

        let logs: Vec<Log> =
            serde_json::from_value(result).map_err(|e| MixnetClientError::Parse(e.to_string()))?;
        let response_size = serde_json::to_vec(&logs).map_or(0, |value| value.len());
        self.adaptive_budget.record("eth_getLogs", response_size);
        Ok(logs)
    }

    pub async fn get_logs_with_budget(
        &self,
        filter: &Filter,
        budget: SurbBudget,
    ) -> Result<Vec<Log>, MixnetClientError> {
        let params = Self::build_get_logs_params(filter);
        let result = self
            .rpc_call_with_budget("eth_getLogs", params, budget)
            .await?;

        serde_json::from_value(result).map_err(|e| MixnetClientError::Parse(e.to_string()))
    }

    /// Heuristic: ~2 events/block * ~500 bytes/event for `DarkPool` contract.
    fn estimate_log_budget(filter: &Filter) -> SurbBudget {
        let block_range = match (
            filter
                .block_option
                .get_from_block()
                .and_then(BlockNumberOrTag::as_number),
            filter
                .block_option
                .get_to_block()
                .and_then(BlockNumberOrTag::as_number),
        ) {
            (Some(from), Some(to)) => to.saturating_sub(from),
            _ => return SurbBudget::rpc(),
        };

        let estimated_bytes = (block_range as usize) * 2 * 500;

        if estimated_bytes <= USABLE_RESPONSE_PER_SURB * DEFAULT_RPC_SURBS {
            SurbBudget::rpc()
        } else {
            SurbBudget::for_response_size(estimated_bytes)
        }
    }

    pub async fn submit_transaction(
        &self,
        to: Address,
        data: Bytes,
    ) -> Result<B256, MixnetClientError> {
        let service_request = ServiceRequest::SubmitTransaction {
            to: to.into_array(),
            data: data.to_vec(),
        };

        let inner = encode_payload(&service_request).map_err(MixnetClientError::Serialization)?;

        let wrapper = RelayerPayload::AnonymousRequest {
            inner,
            reply_surbs: vec![],
        };

        let budget = self.adaptive_budget.budget_for("submit_transaction");
        let response_bytes = self
            .send_request_with_budget(wrapper, budget, self.config.default_fec_ratio)
            .await?;

        self.adaptive_budget
            .record("submit_transaction", response_bytes.len());
        Self::parse_tx_hash_response(&response_bytes)
    }

    pub async fn broadcast_signed_transaction(
        &self,
        raw_tx: Bytes,
    ) -> Result<B256, MixnetClientError> {
        let service_request = ServiceRequest::BroadcastSignedTransaction {
            signed_tx: raw_tx.to_vec(),
            rpc_url: None,
            rpc_method: None,
        };

        let inner = encode_payload(&service_request).map_err(MixnetClientError::Serialization)?;

        let wrapper = RelayerPayload::AnonymousRequest {
            inner,
            reply_surbs: vec![],
        };

        let budget = self.adaptive_budget.budget_for("broadcast_tx");
        let response_bytes = self
            .send_request_with_budget(wrapper, budget, self.config.default_fec_ratio)
            .await?;

        self.adaptive_budget
            .record("broadcast_tx", response_bytes.len());
        Self::parse_tx_hash_response(&response_bytes)
    }

    /// Broadcast with custom RPC target, method, and response budget.
    pub async fn broadcast_signed_transaction_with_options(
        &self,
        raw_tx: Bytes,
        options: BroadcastOptions,
    ) -> Result<Vec<u8>, MixnetClientError> {
        let service_request = ServiceRequest::BroadcastSignedTransaction {
            signed_tx: raw_tx.to_vec(),
            rpc_url: options.rpc_url,
            rpc_method: options.rpc_method,
        };

        let inner = encode_payload(&service_request).map_err(MixnetClientError::Serialization)?;

        let wrapper = RelayerPayload::AnonymousRequest {
            inner,
            reply_surbs: vec![],
        };

        let budget = if options.expected_response_bytes > 0 {
            SurbBudget::for_response_size(options.expected_response_bytes)
        } else {
            self.adaptive_budget.budget_for("broadcast_tx")
        };

        let fec_ratio = options.fec_ratio.unwrap_or(self.config.default_fec_ratio);
        let result = self
            .send_request_with_budget(wrapper, budget, fec_ratio)
            .await;
        if let Ok(ref data) = result {
            self.adaptive_budget.record("broadcast_tx", data.len());
        }
        result
    }

    /// Check `tx_error:` prefix BEFORE interpreting as raw hash (errors can be >32 bytes).
    fn parse_tx_hash_response(response_bytes: &[u8]) -> Result<B256, MixnetClientError> {
        if let Ok(s) = std::str::from_utf8(response_bytes) {
            if let Some(msg) = s.strip_prefix("tx_error:") {
                return Err(MixnetClientError::TransactionFailed(msg.to_string()));
            }
        }

        if response_bytes.len() >= 32 {
            Ok(B256::from_slice(&response_bytes[..32]))
        } else {
            let hex_str = std::str::from_utf8(response_bytes)
                .map_err(|e| MixnetClientError::Parse(e.to_string()))?
                .trim_start_matches("0x");

            nox_core::eth::parse_fixed_hex::<32>(hex_str)
                .map_err(|e| MixnetClientError::Parse(e.to_string()))
        }
    }

    pub async fn estimate_gas(&self, to: Address, data: Bytes) -> Result<U256, MixnetClientError> {
        let params = serde_json::json!([{
            "to": format!("{:?}", to),
            "data": format!("0x{}", hex::encode(data.as_ref()))
        }]);

        let result = self.rpc_call("eth_estimateGas", params).await?;

        let hex_str = result
            .as_str()
            .ok_or(MixnetClientError::InvalidResponse)?
            .trim_start_matches("0x");

        U256::from_str_radix(hex_str, 16).map_err(|e| MixnetClientError::Parse(e.to_string()))
    }

    pub async fn block_number(&self) -> Result<u64, MixnetClientError> {
        let result = self
            .rpc_call("eth_blockNumber", serde_json::json!([]))
            .await?;

        let hex_str = result
            .as_str()
            .ok_or(MixnetClientError::InvalidResponse)?
            .trim_start_matches("0x");

        u64::from_str_radix(hex_str, 16).map_err(|e| MixnetClientError::Parse(e.to_string()))
    }

    pub async fn get_transaction_receipt(
        &self,
        tx_hash: B256,
    ) -> Result<Option<serde_json::Value>, MixnetClientError> {
        let params = serde_json::json!([format!("{:?}", tx_hash)]);

        let result = self.rpc_call("eth_getTransactionReceipt", params).await?;

        if result.is_null() {
            Ok(None)
        } else {
            Ok(Some(result))
        }
    }

    /// Round-trip latency test: exit node echoes data back via SURBs.
    pub async fn send_echo(&self, data: Vec<u8>) -> Result<Vec<u8>, MixnetClientError> {
        let service_request = ServiceRequest::Echo { data };

        let inner = encode_payload(&service_request).map_err(MixnetClientError::Serialization)?;

        let payload = RelayerPayload::AnonymousRequest {
            inner,
            reply_surbs: vec![],
        };

        let budget = self.adaptive_budget.budget_for("echo");
        let result = self
            .send_request_with_budget(payload, budget, self.config.default_fec_ratio)
            .await;
        if let Ok(ref data) = result {
            self.adaptive_budget.record("echo", data.len());
        }
        result
    }

    /// HTTP proxy via mixnet. Returns bincode `SerializableHttpResponse`.
    pub async fn send_http_request(
        &self,
        url: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        expected_response_bytes: usize,
    ) -> Result<Vec<u8>, MixnetClientError> {
        let service_request = ServiceRequest::HttpRequest {
            method: method.to_string(),
            url: url.to_string(),
            headers,
            body,
        };

        let inner = encode_payload(&service_request).map_err(MixnetClientError::Serialization)?;

        let payload = RelayerPayload::AnonymousRequest {
            inner,
            reply_surbs: vec![],
        };

        // Use explicit size hint if provided, else check adaptive, else default 512KB
        let budget = if expected_response_bytes > 0 {
            SurbBudget::for_response_size(expected_response_bytes)
        } else {
            let adaptive = self.adaptive_budget.budget_for("http_request");
            if adaptive.expected_response_bytes > 0 {
                adaptive
            } else {
                SurbBudget::for_response_size(512 * 1024)
            }
        };

        let result = self
            .send_request_with_budget(payload, budget, self.config.default_fec_ratio)
            .await;
        if let Ok(ref data) = result {
            self.adaptive_budget.record("http_request", data.len());
        }
        result
    }

    pub fn packets_sent(&self) -> u64 {
        self.packets_sent.load(Ordering::Relaxed)
    }

    pub fn responses_received(&self) -> u64 {
        self.responses_received.load(Ordering::Relaxed)
    }

    pub fn pending_count(&self) -> usize {
        self.pending_requests.read().len()
    }

    /// Graceful shutdown: reject all pending requests and clean up SURBs.
    pub fn disconnect(&self) {
        let mut pending = self.pending_requests.write();
        let ids: Vec<_> = pending.keys().copied().collect();
        for id in &ids {
            if let Some(req) = pending.remove(id) {
                let _ = req.response_tx.send(Err(MixnetClientError::ChannelClosed));
            }
        }
        drop(pending);

        self.surb_registry.write().clear();
        self.replenishment_paths.write().clear();

        info!(
            rejected = ids.len(),
            "MixnetClient disconnected: pending requests rejected, SURBs cleared"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nox_core::models::payloads::decode_padded_relayer_payload_limited;
    use nox_core::protocol::steady::MIN_INTERVAL;
    use nox_core::traits::interfaces::{EventBusError, InfrastructureError};
    use nox_crypto::sphinx::packet::PACKET_SIZE;
    use nox_crypto::sphinx::{into_result, ProcessResult, SphinxHeader};
    use x25519_dalek::{PublicKey, StaticSecret};

    struct NoopPublisher;

    impl IEventPublisher for NoopPublisher {
        fn publish(&self, _event: NoxEvent) -> Result<usize, EventBusError> {
            Ok(0)
        }
    }

    struct NoopTransport;

    #[async_trait::async_trait]
    impl PacketTransport for NoopTransport {
        async fn send_packet(&self, _url: &str, _packet: &[u8]) -> Result<(), InfrastructureError> {
            Ok(())
        }

        async fn recv_response(
            &self,
            _url: &str,
            _request_id: &str,
            _timeout: std::time::Duration,
        ) -> Result<Vec<u8>, InfrastructureError> {
            Ok(vec![])
        }
    }

    #[test]
    fn test_config_default() {
        let config = MixnetClientConfig::default();
        assert_eq!(config.timeout, Duration::from_mins(5));
        assert_eq!(config.pow_difficulty, 0);
        assert_eq!(config.surbs_per_request, 10);
        assert!((config.default_fec_ratio - 0.3).abs() < f64::EPSILON);
    }

    #[test]
    fn test_surb_id_generation() {
        let id1: [u8; 16] = rand::random();
        let id2: [u8; 16] = rand::random();
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_adaptive_budget_default_is_rpc() {
        let adaptive = AdaptiveSurbBudget::new();
        let budget = adaptive.budget_for("unknown_op");
        assert_eq!(budget.surb_count(), DEFAULT_RPC_SURBS);
    }

    #[test]
    fn test_estimate_log_budget_small_range() {
        let filter = Filter::new().from_block(100u64).to_block(110u64);
        let budget = MixnetClient::estimate_log_budget(&filter);
        assert_eq!(budget.surb_count(), DEFAULT_RPC_SURBS);
    }

    #[test]
    fn test_estimate_log_budget_large_range() {
        let filter = Filter::new().from_block(100u64).to_block(10_100u64);
        let budget = MixnetClient::estimate_log_budget(&filter);
        let count = budget.surb_count();
        assert!(
            count > DEFAULT_RPC_SURBS,
            "Expected > {} SURBs for 10k block range, got {}",
            DEFAULT_RPC_SURBS,
            count
        );
        assert!(budget.response_capacity() >= 10_000_000);
    }

    #[test]
    fn test_estimate_log_budget_unknown_range() {
        let filter = Filter::new();
        let budget = MixnetClient::estimate_log_budget(&filter);
        assert_eq!(budget.surb_count(), DEFAULT_RPC_SURBS);
    }

    #[test]
    fn test_default_has_no_transport() {
        let topology = Arc::new(RwLock::new(Vec::new()));
        let bus = Arc::new(NoopPublisher);
        let (_tx, rx) = mpsc::channel(1);
        let client = MixnetClient::new(topology, bus, rx, MixnetClientConfig::default());
        assert!(client.transport.is_none());
        assert!(client.entry_url.is_none());
    }

    #[test]
    fn test_with_transport_sets_fields() {
        let topology = Arc::new(RwLock::new(Vec::new()));
        let bus = Arc::new(NoopPublisher);
        let (_tx, rx) = mpsc::channel(1);
        let client = MixnetClient::new(topology, bus, rx, MixnetClientConfig::default())
            .with_transport(Arc::new(NoopTransport), "http://entry:8080".to_string());
        assert!(client.transport.is_some());
        assert_eq!(client.entry_url.as_deref(), Some("http://entry:8080"));
    }

    #[test]
    fn test_select_route_empty_topology_returns_no_route() {
        let topology = Arc::new(RwLock::new(Vec::new()));
        let bus = Arc::new(NoopPublisher);
        let (_tx, rx) = mpsc::channel(1);
        let client = MixnetClient::new(topology, bus, rx, MixnetClientConfig::default());

        let result = client.select_route();
        assert!(
            matches!(result, Err(MixnetClientError::NoRoute(_))),
            "expected NoRoute, got {result:?}"
        );
    }

    fn make_topo_node(pk: [u8; 32], url: &str, layer: u8, role: u8) -> TopologyNode {
        TopologyNode {
            id: hex::encode(pk),
            address: url.to_string(),
            public_key: pk,
            layer,
            eth_address: Address::ZERO,
            role,
        }
    }

    /// Carries `packet` through the hops that own `keys` and returns the delivered payload.
    fn deliver(mut packet: Vec<u8>, keys: &[StaticSecret]) -> Vec<u8> {
        for key in keys {
            let (header, body) = SphinxHeader::from_bytes(&packet).expect("parse");
            match into_result(header.process(key, body.to_vec()).expect("process")) {
                ProcessResult::Forward {
                    next_packet,
                    processed_body,
                    ..
                } => packet = next_packet.to_bytes(&processed_body),
                ProcessResult::Exit { payload } => return payload,
            }
        }
        panic!("packet was not delivered");
    }

    struct Capture(mpsc::UnboundedSender<Vec<u8>>);

    impl IEventPublisher for Capture {
        fn publish(&self, event: NoxEvent) -> Result<usize, EventBusError> {
            if let NoxEvent::PacketReceived { data, .. } = event {
                let _ = self.0.send(data);
            }
            Ok(1)
        }
    }

    const REQUEST: u64 = 7;
    /// Exits number requests themselves.
    const EXIT_REQUEST: u64 = 99;

    struct ReplyPath {
        client: MixnetClient,
        keys: Vec<StaticSecret>,
        path: Vec<PathHop>,
        sent: mpsc::UnboundedReceiver<Vec<u8>>,
    }

    impl ReplyPath {
        fn new(v2_replies: bool) -> Self {
            let keys: Vec<_> = (0..3)
                .map(|_| StaticSecret::random_from_rng(rand::rngs::OsRng))
                .collect();
            let path: Vec<_> = keys
                .iter()
                .enumerate()
                .map(|(i, key)| PathHop {
                    public_key: PublicKey::from(key),
                    address: format!("/dns4/node-{i}.example/tcp/9000"),
                })
                .collect();
            let (sent_tx, sent) = mpsc::unbounded_channel();
            let (_tx, rx) = mpsc::channel(1);
            let config = MixnetClientConfig {
                v2_replies,
                ..Default::default()
            };
            let topology = Arc::new(RwLock::new(Vec::new()));
            let client = MixnetClient::new(topology, Arc::new(Capture(sent_tx)), rx, config);
            client
                .replenishment_paths
                .write()
                .insert(REQUEST, path.clone());
            let (response_tx, _response_rx) = oneshot::channel();
            client.pending_requests.write().insert(
                REQUEST,
                PendingRequest {
                    response_tx,
                    reassembler: Reassembler::new(ReassemblerConfig::default()),
                    created_at: Instant::now(),
                    last_progress_at: Instant::now(),
                    replenishment_rounds: 0,
                    exit_request_id: None,
                    replenishment: None,
                },
            );
            Self {
                client,
                keys,
                path,
                sent,
            }
        }

        /// A reply from the exit as the client's entry node hands it over.
        fn reply(&self, payload: &RelayerPayload) -> (String, Vec<u8>) {
            let known: Vec<_> = self.client.surb_registry.read().keys().copied().collect();
            let surbs = self.client.create_surbs(&self.path, REQUEST, 1);
            let surb = surbs.expect("SURB").remove(0);
            let registry = self.client.surb_registry.read();
            let id = registry.keys().find(|id| !known.contains(*id));
            let payload = encode_payload(payload).expect("encode");
            let packet = if surb.is_v2() {
                surb.encapsulate_v2(&payload)
            } else {
                surb.encapsulate(&payload)
            };
            let return_keys = [self.keys[1].clone(), self.keys[0].clone()];
            (
                format!("reply-0-{}", hex::encode(id.expect("new SURB"))),
                deliver(packet.expect("reply").into_bytes(), &return_keys),
            )
        }

        /// SURBs in each replenishment packet that reached the exit.
        async fn replenishment(&mut self) -> Vec<usize> {
            let mut batches = Vec::new();
            while let Ok(Some(packet)) =
                tokio::time::timeout(Duration::from_millis(400), self.sent.recv()).await
            {
                let payload = deliver(packet, &self.keys);
                let Ok(RelayerPayload::AnonymousRequest { inner, .. }) =
                    decode_padded_relayer_payload_limited(&payload, 1 << 20)
                else {
                    panic!("expected an anonymous request");
                };
                let Ok(ServiceRequest::ReplenishSurbs { request_id, surbs }) =
                    decode_payload(&inner)
                else {
                    panic!("expected SURBs");
                };
                assert_eq!(request_id, EXIT_REQUEST);
                batches.push(surbs.len());
            }
            let registry = self.client.surb_registry.read();
            assert!(registry.values().all(|(request, _)| *request == REQUEST));
            batches
        }

        async fn ask(&self, fragments_remaining: usize) {
            let (id, data) = self.reply(&need_more_surbs(fragments_remaining as u32));
            self.client.handle_response(&id, &data).await;
        }
    }

    /// Fragments an exit still has to send after using `batches`, asking after each.
    fn send_with(mut fragments: usize, batches: &[usize]) -> usize {
        for surbs in batches {
            if *surbs >= fragments {
                return 0;
            }
            fragments -= surbs - 1;
        }
        fragments
    }

    fn need_more_surbs(fragments_remaining: u32) -> RelayerPayload {
        RelayerPayload::NeedMoreSurbs {
            request_id: EXIT_REQUEST,
            fragments_remaining,
        }
    }

    #[tokio::test]
    async fn an_exit_that_runs_out_of_surbs_gets_enough_to_finish() {
        for v2_replies in [false, true] {
            let mut path = ReplyPath::new(v2_replies);
            path.ask(100).await;
            let batches = path.replenishment().await;
            assert_eq!(send_with(100, &batches), 0, "{batches:?}");
        }
    }

    #[tokio::test]
    async fn a_batch_of_replies_can_ask_for_more_surbs() {
        let mut path = ReplyPath::new(true);
        let reply = path.reply(&need_more_surbs(30));
        path.client.handle_responses_parallel(vec![reply]);
        let batches = path.replenishment().await;
        assert_eq!(send_with(30, &batches), 0, "{batches:?}");
    }

    #[tokio::test]
    async fn losing_one_replenishment_packet_does_not_hold_up_the_reply() {
        for fragments in [1, 30, 44, 100, 300] {
            let mut path = ReplyPath::new(true);
            path.ask(fragments).await;
            let batches = path.replenishment().await;
            for lost in 0..batches.len() {
                let mut arrived = batches.clone();
                arrived.remove(lost);
                assert_eq!(
                    send_with(fragments, &arrived),
                    0,
                    "{fragments}: {batches:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn surbs_on_their_way_are_not_sent_again() {
        let mut path = ReplyPath::new(true);
        path.ask(120).await;
        let batches = path.replenishment().await;
        assert!((3..10).contains(&batches.len()), "{batches:?}");
        // The exit asks after every packet; the requests arrive out of order.
        let mut left: Vec<_> = (1..batches.len())
            .map(|used| send_with(120, &batches[..used]))
            .filter(|fragments| *fragments > 0)
            .collect();
        left.swap(0, 1);
        for fragments in left {
            path.ask(fragments).await;
        }
        assert!(path.replenishment().await.is_empty());
    }

    #[tokio::test]
    async fn a_reply_beyond_one_replenishment_is_sent_the_rest() {
        let mut path = ReplyPath::new(true);
        let mut fragments = 1000;
        path.ask(fragments).await;
        let mut on_the_way = std::collections::VecDeque::from(path.replenishment().await);
        assert_eq!(on_the_way.len(), MAX_REPLENISHMENT_PACKETS);
        for _ in 0..3 {
            let batch = on_the_way.pop_front().expect("SURBs on their way");
            fragments = send_with(fragments, &[batch]);
            path.ask(fragments).await;
            assert_eq!(path.replenishment().await, [batch]);
            on_the_way.push_back(batch);
        }
    }

    #[tokio::test]
    async fn a_finished_request_leaves_no_surbs_behind() {
        let mut path = ReplyPath::new(true);
        let (id, data) = path.reply(&need_more_surbs(30));
        path.client.pending_requests.write().remove(&REQUEST);
        path.client.handle_response(&id, &data).await;
        assert!(path.replenishment().await.is_empty());
        assert!(path.client.surb_registry.read().is_empty());
    }

    struct Recorder(mpsc::UnboundedSender<Vec<u8>>);

    #[async_trait::async_trait]
    impl PacketTransport for Recorder {
        async fn send_packet(&self, _url: &str, packet: &[u8]) -> Result<(), InfrastructureError> {
            let _ = self.0.send(packet.to_vec());
            Ok(())
        }

        async fn recv_response(
            &self,
            _url: &str,
            _request_id: &str,
            _timeout: Duration,
        ) -> Result<Vec<u8>, InfrastructureError> {
            std::future::pending().await
        }
    }

    /// A client in hidden mode, the keys on its only route, and the packets it sends.
    fn hidden_client() -> (ReplyPath, mpsc::UnboundedReceiver<Vec<u8>>) {
        let mut path = ReplyPath::new(true);
        let nodes = path.keys.iter().zip([(0, 1), (1, 1), (2, 2)]);
        let nodes = nodes.map(|(key, (layer, role))| {
            let url = format!("http://node-{layer}");
            make_topo_node(PublicKey::from(key).to_bytes(), &url, layer, role)
        });
        *path.client.topology.write() = nodes.collect();
        let (sent_tx, sent) = mpsc::unbounded_channel();
        path.client.transport = Some(Arc::new(Recorder(sent_tx)));
        path.client.entry_url = Some("http://node-0".into());
        path.client.config.entry_node_pubkey = Some(PublicKey::from(&path.keys[0]).to_bytes());
        path.client.config.traffic = TrafficMode::Hidden {
            interval: MIN_INTERVAL,
        };
        (path, sent)
    }

    #[tokio::test]
    async fn a_hidden_client_sends_the_same_with_and_without_a_request() {
        const TICKS: u32 = 12;
        let (path, mut sent) = hidden_client();
        path.client.steady.confirm();

        // The transaction does not fit in one packet.
        for transaction in [None, Some(Bytes::from(vec![1; 60_000]))] {
            let in_use = transaction.is_some();
            let request = async {
                if let Some(data) = transaction {
                    let _ = path.client.submit_transaction(Address::ZERO, data).await;
                }
                std::future::pending::<()>().await;
            };
            let run = async { tokio::join!(path.client.send_steadily(), request) };
            let stopped = tokio::time::timeout(MIN_INTERVAL * TICKS, run).await;
            stopped.expect_err("sending does not stop");

            let packets: Vec<_> = std::iter::from_fn(|| sent.try_recv().ok()).collect();
            assert!(packets.iter().all(|packet| packet.len() == PACKET_SIZE));
            let count = packets.len() as u32;
            assert!((TICKS - 3..=TICKS + 1).contains(&count), "{count} packets");
            let real = packets.into_iter().filter(|packet| {
                let payload = deliver(packet.clone(), &path.keys);
                let payload = decode_padded_relayer_payload_limited(&payload, 1 << 20);
                !matches!(payload.expect("payload"), RelayerPayload::Dummy { .. })
            });
            assert_eq!(real.count() > 1, in_use);
        }
    }

    #[tokio::test]
    async fn hidden_requests_wait_up_to_one_interval_at_the_exit() {
        let (path, _sent) = hidden_client();
        path.client.steady.confirm();
        let mut holds = Vec::new();
        for _ in 0..60 {
            let request = path.client.send_echo(vec![1]);
            let _ = tokio::time::timeout(Duration::from_millis(5), request).await;
            let packet = path.client.steady.next_packet().expect("a waiting packet");
            let payload = deliver(packet, &path.keys);
            let payload = decode_padded_relayer_payload_limited(&payload, 1 << 20);
            let Ok(RelayerPayload::HeldRequest {
                hold_ms,
                reply_surbs,
                ..
            }) = payload
            else {
                panic!("expected a held request");
            };
            assert!(reply_surbs.len() <= 4, "{} replies", reply_surbs.len());
            holds.push(hold_ms);
        }
        let interval = MIN_INTERVAL.as_millis() as u32;
        assert!(holds.iter().all(|hold| *hold < interval));
        // All in one half would be a chance of one in 2^59.
        assert!(holds.iter().any(|hold| *hold < interval / 2));
        assert!(holds.iter().any(|hold| *hold >= interval / 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_hidden_client_sends_no_request_without_a_steady_entry_node() {
        let (path, _sent) = hidden_client();
        let result = path.client.send_echo(vec![1]).await;
        assert!(matches!(result, Err(MixnetClientError::NotHidden(_))));
        assert!(!path.client.steady.has_packets());
    }

    #[tokio::test]
    async fn replies_still_arrive_after_the_entry_node_closes_the_websocket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut path = ReplyPath::new(true);
        let (_tx, rx) = mpsc::channel(1);
        *path.client.response_rx.write() = Some(rx);
        path.client.entry_url = Some(format!("http://{}", listener.local_addr().unwrap()));
        let (id, data) = path.reply(&RelayerPayload::ServiceResponse {
            request_id: EXIT_REQUEST,
            fragment: Fragment {
                message_id: EXIT_REQUEST,
                total_fragments: 1,
                sequence: 0,
                data: vec![1; 100],
                fec: None,
            },
        });

        let entry_node = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            ws.close(None).await.unwrap();

            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let subscribe = ws.next().await.unwrap().unwrap().into_text().unwrap();
            assert!(subscribe.contains(id.trim_start_matches("reply-0-")));
            assert!(subscribe.contains(r#""encoding":"base64""#));
            let reply = serde_json::json!({"type": "response", "id": id, "data": data});
            ws.send(WsMessage::Text(reply.to_string())).await.unwrap();
            while path.client.pending_requests.read().contains_key(&REQUEST) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            () = path.client.run_response_loop() => panic!("the response loop stopped"),
            result = tokio::time::timeout(Duration::from_secs(10), entry_node) => {
                result.expect("the reply after reconnecting");
            }
        }
    }

    /// An entry node without a free place for a steady stream would push replies at once, so it
    /// learns no reply ID on a connection before that connection carries a steady message.
    #[tokio::test]
    async fn a_hidden_client_names_no_reply_before_the_connection_is_steady() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut path, _sent) = hidden_client();
        let (_tx, rx) = mpsc::channel(1);
        *path.client.response_rx.write() = Some(rx);
        path.client.entry_url = Some(format!("http://{}", listener.local_addr().unwrap()));
        path.client.steady.confirm();
        let (id, _) = path.reply(&RelayerPayload::Heartbeat {
            id: 1,
            timestamp: 1,
        });
        let id = id.trim_start_matches("reply-0-").to_string();

        let entry_node = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            for _ in 0..3 {
                let message = ws.next().await.unwrap().unwrap().into_text().unwrap();
                assert!(!message.contains(&id), "{message}");
            }
            let padding = format!("{:<100}", r#"{"type":"padding"}"#);
            ws.send(WsMessage::Text(padding)).await.unwrap();
            while !ws
                .next()
                .await
                .unwrap()
                .unwrap()
                .into_text()
                .unwrap()
                .contains(&id)
            {}
        };
        tokio::select! {
            () = path.client.run_response_loop() => panic!("the response loop stopped"),
            result = tokio::time::timeout(Duration::from_secs(10), entry_node) => {
                result.expect("the ID on a steady connection");
            }
        }
    }

    #[tokio::test]
    async fn an_https_entry_node_is_asked_for_a_tls_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut path, _sent) = hidden_client();
        let (_tx, rx) = mpsc::channel(1);
        *path.client.response_rx.write() = Some(rx);
        path.client.entry_url = Some(format!("https://{}", listener.local_addr().unwrap()));
        let first_byte = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::io::AsyncReadExt::read_u8(&mut stream).await
        };
        tokio::select! {
            () = path.client.run_response_loop() => panic!("the response loop stopped"),
            byte = tokio::time::timeout(Duration::from_secs(10), first_byte) => {
                assert_eq!(byte.expect("a connection").ok(), Some(0x16), "a TLS handshake");
            }
        }
    }

    /// What an entry node does with the first connection a client opens.
    #[derive(Clone, Copy, Debug)]
    enum FirstTry {
        Refuses,
        NeverAnswers,
        GoesSilent,
    }

    #[tokio::test]
    async fn a_client_finds_its_way_back_to_an_entry_node_that_failed() {
        for first in [
            FirstTry::Refuses,
            FirstTry::NeverAnswers,
            FirstTry::GoesSilent,
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut path = ReplyPath::new(true);
            let (_tx, rx) = mpsc::channel(1);
            *path.client.response_rx.write() = Some(rx);
            path.client.entry_url = Some(format!("http://{}", listener.local_addr().unwrap()));
            path.client.socket_times = SocketTimes {
                connect: Duration::from_millis(200),
                silence: Duration::from_millis(200),
                check: Duration::from_millis(50),
                first_pause: Duration::from_millis(20),
                longest_pause: Duration::from_millis(100),
            };
            let entry_node = async {
                let (stream, _) = listener.accept().await.unwrap();
                let kept = match first {
                    FirstTry::Refuses => None,
                    FirstTry::NeverAnswers => Some((Some(stream), None)),
                    FirstTry::GoesSilent => {
                        Some((None, Some(tokio_tungstenite::accept_async(stream).await)))
                    }
                };
                let (stream, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_async(stream).await.unwrap();
                drop(kept);
            };
            tokio::select! {
                () = path.client.run_response_loop() => panic!("the response loop stopped"),
                result = tokio::time::timeout(Duration::from_secs(3), entry_node) => {
                    assert!(result.is_ok(), "{first:?}: the client did not come back");
                }
            }
        }
    }

    #[test]
    fn pushed_replies_are_read_in_both_encodings() {
        for (message, expected) in [
            (serde_json::json!({"data_b64": "B/8="}), Some(vec![7, 255])),
            (serde_json::json!({"data": [7, 255]}), Some(vec![7, 255])),
            (serde_json::json!({"data_b64": "B/8"}), None),
            (serde_json::json!({"data": [7, 256]}), None),
            (serde_json::json!({}), None),
        ] {
            assert_eq!(reply_bytes(&message), expected, "{message}");
        }
    }

    #[tokio::test]
    async fn a_stalled_reply_sends_surbs_the_exit_can_use() {
        let mut path = ReplyPath::new(true);
        let (id, data) = path.reply(&RelayerPayload::ServiceResponse {
            request_id: EXIT_REQUEST,
            fragment: Fragment {
                message_id: EXIT_REQUEST,
                total_fragments: 2,
                sequence: 0,
                data: vec![1; 100],
                fec: None,
            },
        });
        path.client.handle_response(&id, &data).await;
        path.client.check_stalled_requests();
        assert!(path.sent.try_recv().is_err(), "not stalled yet");

        if let Some(request) = path.client.pending_requests.write().get_mut(&REQUEST) {
            request.last_progress_at -= STALL_TIMEOUT + Duration::from_secs(1);
        }
        path.client.check_stalled_requests();
        let batches = path.replenishment().await;
        assert_eq!(send_with(DEFAULT_RPC_SURBS * 2, &batches), 0, "{batches:?}");
    }

    #[test]
    fn test_select_route_no_exit_nodes_returns_no_route() {
        let entry = make_topo_node([1u8; 32], "http://entry:8080", 0, 1);
        let mix = make_topo_node([2u8; 32], "http://mix:8081", 1, 1);

        let topology = Arc::new(RwLock::new(vec![entry, mix]));
        let bus = Arc::new(NoopPublisher);
        let (_tx, rx) = mpsc::channel(1);
        let client = MixnetClient::new(topology, bus, rx, MixnetClientConfig::default());

        let result = client.select_route();
        assert!(
            matches!(result, Err(MixnetClientError::NoRoute(_))),
            "expected NoRoute when no exit nodes, got {result:?}"
        );
    }

    #[test]
    fn test_select_route_succeeds_with_full_topology() {
        let entry = make_topo_node([1u8; 32], "http://e:8080", 0, 1);
        let mix = make_topo_node([2u8; 32], "http://m:8081", 1, 1);
        let exit = make_topo_node([3u8; 32], "http://x:8082", 2, 2);

        let topology = Arc::new(RwLock::new(vec![entry, mix, exit]));
        let bus = Arc::new(NoopPublisher);
        let (_tx, rx) = mpsc::channel(1);
        let client = MixnetClient::new(topology, bus, rx, MixnetClientConfig::default());

        let path = client.select_route().expect("route");
        let mut keys: Vec<_> = path.iter().map(|h| h.public_key.to_bytes()).collect();
        assert_eq!(keys.len(), 3, "expected 3 hops");
        assert_eq!(keys[2], [3u8; 32], "exit slot must hold the exit");
        keys.sort_unstable();
        assert_eq!(keys, vec![[1u8; 32], [2u8; 32], [3u8; 32]]);
    }

    #[test]
    fn test_select_route_short_path_needs_opt_in() {
        let entry = make_topo_node([1u8; 32], "http://e:8080", 0, 1);
        let exit = make_topo_node([3u8; 32], "http://x:8082", 2, 2);
        let topology = Arc::new(RwLock::new(vec![entry, exit]));

        let (_tx, rx) = mpsc::channel(1);
        let client = MixnetClient::new(
            topology.clone(),
            Arc::new(NoopPublisher),
            rx,
            MixnetClientConfig::default(),
        );
        assert!(matches!(
            client.select_route(),
            Err(MixnetClientError::NoRoute(_))
        ));

        let (_tx, rx) = mpsc::channel(1);
        let config = MixnetClientConfig {
            allow_short_paths: true,
            ..Default::default()
        };
        let client = MixnetClient::new(topology, Arc::new(NoopPublisher), rx, config);
        let path = client.select_route().expect("short route");
        assert_eq!(path.len(), 2);
    }

    #[test]
    fn test_extract_surb_id_valid_format() {
        let id = MixnetClient::extract_surb_id("reply-1234567890-abcdef0123456789abcdef0123456789");
        assert!(id.is_some());
        assert_eq!(id.unwrap()[0], 0xab);
        assert_eq!(id.unwrap()[15], 0x89);
    }

    #[test]
    fn test_extract_surb_id_wrong_prefix_returns_none() {
        let id = MixnetClient::extract_surb_id("send-1234-abcdef0123456789abcdef0123456789");
        assert!(id.is_none(), "non-reply prefix should return None");
    }

    #[test]
    fn test_extract_surb_id_too_short() {
        let id = MixnetClient::extract_surb_id("reply-1234-abcdef");
        assert!(id.is_none());
    }

    #[test]
    fn test_extract_surb_id_no_dashes() {
        let id = MixnetClient::extract_surb_id("nodashes");
        assert!(id.is_none());
    }

    #[test]
    fn test_extract_surb_id_invalid_hex() {
        let id = MixnetClient::extract_surb_id("reply-1234-ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ");
        assert!(id.is_none());
    }

    #[test]
    fn test_extract_surb_id_non_ascii_returns_none() {
        // 32 bytes of multi-byte UTF-8: slicing by byte offset would split a character.
        let suffix = "\u{e9}".repeat(16);
        assert_eq!(suffix.len(), 32);
        assert!(MixnetClient::extract_surb_id(&format!("reply-1-{suffix}")).is_none());
        let mixed = format!("a{}", "\u{20ac}".repeat(10)) + "b";
        assert_eq!(mixed.len(), 32);
        assert!(MixnetClient::extract_surb_id(&format!("reply-1-{mixed}")).is_none());
    }

    #[test]
    fn test_extract_surb_id_exact_32_chars() {
        let hex32 = "0123456789abcdef0123456789abcdef";
        assert_eq!(hex32.len(), 32);
        let id = MixnetClient::extract_surb_id(&format!("reply-999-{hex32}"));
        assert!(id.is_some());
    }

    #[test]
    fn test_forward_fragment_chunk_size_constant() {
        const { assert!(FORWARD_FRAGMENT_CHUNK_SIZE > 30_000) };
        const { assert!(FORWARD_FRAGMENT_CHUNK_SIZE < 35_000) };
    }

    #[test]
    fn test_config_timeout_is_300s() {
        let config = MixnetClientConfig::default();
        assert_eq!(config.timeout, Duration::from_mins(5));
    }

    #[test]
    fn test_config_poll_interval_is_25ms() {
        let config = MixnetClientConfig::default();
        assert_eq!(config.http_poll_interval_ms, 25);
    }
}

/// `eth_getLogs` params, log budgets and transaction-hash replies, pinned in
/// `tests/golden/client_chain_vectors.json` from the Ethereum library the client
/// used before the current one. Regenerate deliberately with `NOX_UPDATE_GOLDEN=1`.
#[cfg(test)]
mod golden_tests {
    use super::*;
    use serde_json::{json, Value};

    fn address(byte: u8) -> Address {
        Address::from([byte; 20])
    }

    fn topic(byte: u8) -> B256 {
        B256::from([byte; 32])
    }

    fn filters() -> Vec<(&'static str, Filter)> {
        vec![
            ("empty", Filter::new()),
            (
                "address_range",
                Filter::new()
                    .address(address(0xab))
                    .from_block(1)
                    .to_block(2_000),
            ),
            (
                "addresses_topics",
                Filter::new()
                    .address(vec![address(0x01), address(0xfe)])
                    .event_signature(topic(0x11))
                    .topic2(vec![topic(0x22), topic(0x33)])
                    .from_block(316_207_920)
                    .to_block(316_217_919),
            ),
            ("topic3_only", Filter::new().topic3(topic(0x44))),
            ("from_only", Filter::new().from_block(5)),
            (
                "wide_range",
                Filter::new().from_block(0).to_block(1_000_000),
            ),
        ]
    }

    #[test]
    fn get_logs_params_budgets_and_hash_replies() {
        let logs: Vec<Value> = filters()
            .into_iter()
            .map(|(name, filter)| {
                let budget = MixnetClient::estimate_log_budget(&filter);
                json!({
                    "name": name,
                    "params": MixnetClient::build_get_logs_params(&filter),
                    "budget": format!("{budget:?}"),
                })
            })
            .collect();
        let replies: Vec<Value> = [
            vec![0x5a; 32],
            vec![0x5a; 40],
            format!("0x{}", "ab".repeat(32)).into_bytes(),
            "ab".repeat(16).into_bytes(),
            b"tx_error:nonce too low".to_vec(),
            b"0x12".to_vec(),
            Vec::new(),
        ]
        .into_iter()
        .map(|reply| {
            let parsed = MixnetClient::parse_tx_hash_response(&reply);
            json!({
                "reply": hex::encode(&reply),
                "hash": parsed.as_ref().ok().map(|hash| format!("0x{}", hex::encode(hash.as_slice()))),
                "ok": parsed.is_ok(),
            })
        })
        .collect();
        let actual = json!({"get_logs": logs, "tx_hash_replies": replies});
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/client_chain_vectors.json");
        if std::env::var_os("NOX_UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(path.parent().expect("dir")).expect("dir");
            let mut text = serde_json::to_string_pretty(&actual).expect("encode");
            text.push('\n');
            std::fs::write(&path, text).expect("write golden");
            return;
        }
        let expected: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("golden file"))
                .expect("golden json");
        assert_eq!(
            actual,
            expected,
            "client vectors differ:\n{}",
            serde_json::to_string_pretty(&actual).expect("encode")
        );
    }
}
