use config::{Config, ConfigError, Environment, File};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use tracing::info;
use zeroize::Zeroize;

use nox_core::models::handshake::Capabilities;
use x25519_dalek::StaticSecret as X25519SecretKey;

pub const DEFAULT_ORACLE_CACHE_TTL_SECS: u64 = 10;
pub const DEFAULT_ORACLE_MAX_OBSERVATION_AGE_SECS: u64 = 300;
pub const DEFAULT_ORACLE_MAX_FUTURE_SKEW_SECS: u64 = 30;
pub const MAX_ORACLE_OBSERVATION_AGE_SECS: u64 = 3_600;
pub const MAX_ORACLE_FUTURE_SKEW_SECS: u64 = 300;
pub const DEFAULT_GAS_LIMIT_BUFFER_BPS: u32 = 2_000;
pub const DEFAULT_INITIAL_FEE_BUFFER_BPS: u32 = 2_000;
pub const DEFAULT_REPLACEMENT_STEP_BPS: u32 = 2_000;
pub const MAX_BUFFER_BPS: u32 = 10_000;
pub const MAX_MARGIN_PERCENT: u64 = 1_000;
pub const MAX_NATIVE_ASSET_DECIMALS: u8 = 36;
pub const BASIS_POINTS: u128 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainDataFeeMode {
    RpcGasEstimateIncludesDataFee,
}

/// Maps a token contract address to its symbol, decimals, and oracle price ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenConfig {
    pub address: String,
    pub symbol: String,
    pub decimals: u8,
    /// Must match a key returned by the price oracle at /prices
    pub price_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentAdapterConfig {
    pub address: String,
    pub fee_assets: Vec<String>,
    pub maximum_payment_gas: u64,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    Relay,
    Exit,
    #[default]
    Full,
}

impl NodeRole {
    #[must_use]
    pub fn is_exit_capable(&self) -> bool {
        matches!(self, NodeRole::Exit | NodeRole::Full)
    }

    /// Capabilities bitmask: RELAY=1, EXIT=2, FULL=3 (RELAY|EXIT).
    #[must_use]
    pub fn to_on_chain_role(&self) -> u8 {
        match self {
            NodeRole::Relay => 1,
            NodeRole::Exit => 2,
            NodeRole::Full => 3,
        }
    }

    #[must_use]
    pub fn from_on_chain_role(role: u8) -> Self {
        match role {
            1 => NodeRole::Relay,
            2 => NodeRole::Exit,
            _ => NodeRole::Full,
        }
    }

    #[must_use]
    pub fn to_capabilities(&self) -> Capabilities {
        match self {
            NodeRole::Relay => Capabilities::RELAY,
            NodeRole::Exit | NodeRole::Full => Capabilities::RELAY | Capabilities::EXIT_NODE,
        }
    }
}

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct RateLimitConfig {
    /// Packets a registered node may send in one burst. A large reply crosses a
    /// link as one burst: 6 MB are about 250 packets.
    #[serde(default = "default_burst_member")]
    pub burst_member: u32,
    /// Packets per second from a registered node after its burst. Packets above
    /// it are dropped; the link to a registered node stays open.
    #[serde(default = "default_rate_member")]
    pub rate_member: u32,
    pub burst_unknown: u32,
    pub rate_unknown: u32,
    pub burst_trusted: u32,
    pub rate_trusted: u32,
    pub burst_penalized: u32,
    pub rate_penalized: u32,
    pub violations_before_disconnect: u32,
    pub violation_window_secs: u64,
    pub trust_promotion_time_secs: u64,
    /// A peer's limiter state is dropped after this long without packets,
    /// unless it holds violations inside `violation_window_secs`.
    #[serde(default = "default_inactive_peer_ttl_secs")]
    pub inactive_peer_ttl_secs: u64,
}

const fn default_burst_member() -> u32 {
    1_000
}

const fn default_rate_member() -> u32 {
    1_000
}

fn default_inactive_peer_ttl_secs() -> u64 {
    600
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            burst_member: default_burst_member(),
            rate_member: default_rate_member(),
            burst_unknown: 50,
            rate_unknown: 100,
            burst_trusted: 100,
            rate_trusted: 200,
            burst_penalized: 10,
            rate_penalized: 25,
            violations_before_disconnect: 5,
            violation_window_secs: 60,
            trust_promotion_time_secs: 3600,
            inactive_peer_ttl_secs: default_inactive_peer_ttl_secs(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct ConnectionFilterConfig {
    pub max_per_subnet: u32,
    pub subnet_prefix_len: u8,
    /// /48 = standard allocation for a single site.
    pub ipv6_subnet_prefix_len: u8,
}

impl Default for ConnectionFilterConfig {
    fn default() -> Self {
        Self {
            max_per_subnet: 50,
            subnet_prefix_len: 24,
            ipv6_subnet_prefix_len: 48,
        }
    }
}

/// How the P2P layer treats peers whose libp2p identity is not in the registry.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerAdmissionMode {
    /// No registry check; IP bans and subnet caps are only logged.
    Off,
    /// Count and log what `enforce` would refuse, refuse nothing.
    Monitor,
    /// Refuse connections and packets from peers outside the registry once the
    /// node set has been verified against the chain and the startup grace
    /// period has passed. Existing links to a peer that left the registry are
    /// closed after the grace period.
    #[default]
    Enforce,
}

const fn default_peer_admission_grace_secs() -> u64 {
    120
}

const fn default_topology_liveness_window_secs() -> u64 {
    60
}

const fn default_cover_loop_timeout_secs() -> u64 {
    60
}

const fn default_topology_reconcile_interval_secs() -> u64 {
    300
}

const fn default_chain_cursor_persist_interval_secs() -> u64 {
    60
}

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct NetworkConfig {
    pub max_connections: u32,
    pub max_connections_per_peer: u32,
    pub ping_interval_secs: u64,
    pub ping_timeout_secs: u64,
    pub gossip_heartbeat_secs: u64,
    pub idle_connection_timeout_secs: u64,
    pub session_ttl_secs: u64,
    /// Inbound packet streams served at once per connection; streams above
    /// this are dropped by libp2p without telling the sender. Senders before
    /// v0.4.0-rc.9 do not limit their open requests, so this has to absorb a
    /// whole reply burst from them.
    pub max_concurrent_streams: usize,
    /// Packet requests this node keeps open to one peer; later packets wait
    /// in order until earlier ones are answered. Kept below the receive
    /// limit of older peers (100 streams per connection, shared with their
    /// own requests to this node).
    #[serde(default = "default_max_packets_in_flight_per_peer")]
    pub max_packets_in_flight_per_peer: usize,
    /// Packets held per peer while the in-flight limit is reached; more are
    /// dropped. 512 Sphinx packets are 16 MiB, an 8 MiB reply with FEC parity.
    #[serde(default = "default_max_queued_packets_per_peer")]
    pub max_queued_packets_per_peer: usize,
    pub rate_limit: RateLimitConfig,
    pub connection_filter: ConnectionFilterConfig,
    #[serde(default)]
    pub peer_admission: PeerAdmissionMode,
    /// Delay after startup before enforcement starts, and how long a link to a
    /// peer that left the registry is kept before it is closed.
    #[serde(default = "default_peer_admission_grace_secs")]
    pub peer_admission_grace_secs: u64,
    /// A member counts as online in `/topology` liveness if it answered on P2P
    /// (connection or ping) within this many seconds.
    #[serde(default = "default_topology_liveness_window_secs")]
    pub topology_liveness_window_secs: u64,
    /// Sets `TCP_NODELAY` on P2P connections, so each Sphinx packet leaves at
    /// once instead of waiting on Nagle's algorithm and the peer's delayed ACK.
    #[serde(default = "default_tcp_nodelay")]
    pub tcp_nodelay: bool,
}

fn default_tcp_nodelay() -> bool {
    true
}

const fn default_max_packets_in_flight_per_peer() -> usize {
    48
}

const fn default_max_queued_packets_per_peer() -> usize {
    512
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            max_connections: 1000,
            max_connections_per_peer: 2,
            ping_interval_secs: 15,
            ping_timeout_secs: 10,
            gossip_heartbeat_secs: 1,
            idle_connection_timeout_secs: 3600,
            session_ttl_secs: 86400,
            max_concurrent_streams: 256,
            rate_limit: RateLimitConfig::default(),
            connection_filter: ConnectionFilterConfig::default(),
            peer_admission: PeerAdmissionMode::default(),
            peer_admission_grace_secs: default_peer_admission_grace_secs(),
            topology_liveness_window_secs: default_topology_liveness_window_secs(),
            tcp_nodelay: default_tcp_nodelay(),
            max_packets_in_flight_per_peer: default_max_packets_in_flight_per_peer(),
            max_queued_packets_per_peer: default_max_queued_packets_per_peer(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct RelayerConfig {
    pub queue_size: usize,
    pub worker_count: usize,
    pub replay_window: u64,
    /// Right-size based on expected packets per `replay_window`.
    pub bloom_capacity: usize,
    /// How often (seconds) the replay filter is written to disk while it changes.
    /// It is also written on rotation and on graceful shutdown. 0 = only those.
    #[serde(default = "default_bloom_persist_interval_secs")]
    pub bloom_persist_interval_secs: u64,
    /// 0.0 = disable mixing (instant forwarding via `NoMixStrategy`).
    pub mix_delay_ms: f64,
    pub cover_traffic_rate: f64,
    pub drop_traffic_rate: f64,
    /// A loop cover packet not back within this many seconds counts as lost.
    #[serde(default = "default_cover_loop_timeout_secs")]
    pub cover_loop_timeout_secs: u64,
    pub fragmentation: FragmentationConfig,
    /// How packet identifiers are chosen for the next hop.
    #[serde(default)]
    pub wire_ids: WireIdMode,
    /// Which SURB reply formats this node handles.
    #[serde(default)]
    pub surb_formats: SurbFormats,
}

/// SURB reply formats a node handles.
#[derive(Debug, Deserialize, Clone, Copy, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SurbFormats {
    /// Format 1 and format 2 replies. Advertises `surb_v2`.
    #[default]
    Both,
    /// Format 1 only: format 2 flags are ignored and a format 2 SURB is
    /// answered like any other SURB. For turning format 2 off.
    V1,
}

impl SurbFormats {
    /// Whether format 2 replies are handled.
    #[must_use]
    pub fn v2_enabled(self) -> bool {
        self == Self::Both
    }
}

/// How a node picks the identifier it sends with each packet.
#[derive(Debug, Deserialize, Clone, Copy, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WireIdMode {
    /// A fresh random identifier for every hop. Replies keep only their
    /// `reply-0-{surb id}` handle on the way back to the entry node.
    #[default]
    PerHop,
    /// Identifiers travel unchanged from hop to hop. Lets benchmark harnesses
    /// follow one packet across nodes. Requires `benchmark_mode`.
    Passthrough,
}

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct FragmentationConfig {
    pub max_pending_bytes: usize,
    pub max_concurrent_messages: usize,
    pub timeout_seconds: u64,
    pub prune_interval_seconds: u64,
}

impl Default for FragmentationConfig {
    fn default() -> Self {
        Self {
            max_pending_bytes: nox_core::protocol::fragmentation::DEFAULT_MAX_BUFFER_BYTES,
            max_concurrent_messages:
                nox_core::protocol::fragmentation::DEFAULT_MAX_CONCURRENT_MESSAGES,
            timeout_seconds: 300,
            prune_interval_seconds: 60,
        }
    }
}

fn default_bloom_persist_interval_secs() -> u64 {
    60
}

/// Mean mixing delays accepted outside benchmarks, in milliseconds.
pub const MIX_DELAY_RANGE_MS: std::ops::RangeInclusive<f64> = 1.0..=10_000.0;
/// Highest rate of one cover stream, in packets a second. Each packet crosses three links.
pub const MAX_COVER_RATE: f64 = 50.0;

impl RelayerConfig {
    /// Errors in the mixing delay and the cover rates. Benchmarks may turn the delay off.
    fn mixing_errors(&self, bench: bool) -> Vec<String> {
        let mut errors = Vec::new();
        let delay = self.mix_delay_ms;
        let off_for_bench = bench && delay == 0.0;
        if !off_for_bench && !MIX_DELAY_RANGE_MS.contains(&delay) {
            errors.push(format!(
                "relayer.mix_delay_ms must be between {} and {} (got: {delay}); 0 needs benchmark_mode",
                MIX_DELAY_RANGE_MS.start(),
                MIX_DELAY_RANGE_MS.end()
            ));
        }
        for (name, rate) in [
            ("cover_traffic_rate", self.cover_traffic_rate),
            ("drop_traffic_rate", self.drop_traffic_rate),
        ] {
            // Below one packet a day the wait between two packets no longer makes sense.
            if rate != 0.0 && !(1e-5..=MAX_COVER_RATE).contains(&rate) {
                errors.push(format!(
                    "relayer.{name} must be 0 or between 0.00001 and {MAX_COVER_RATE} (got: {rate})"
                ));
            }
        }
        errors
    }
}

impl Default for RelayerConfig {
    fn default() -> Self {
        Self {
            queue_size: 10_000,
            worker_count: num_cpus::get(),
            replay_window: 3600,
            bloom_capacity: 100_000,
            bloom_persist_interval_secs: default_bloom_persist_interval_secs(),
            // Reference default. The Hisoka testnet fleet sets 40 in its config
            // (run-nox templates); the default stays at 500 for new deployments.
            mix_delay_ms: 500.0,
            cover_traffic_rate: 0.05,
            drop_traffic_rate: 0.05,
            cover_loop_timeout_secs: default_cover_loop_timeout_secs(),
            fragmentation: FragmentationConfig::default(),
            wire_ids: WireIdMode::default(),
            surb_formats: SurbFormats::default(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct HttpConfig {
    /// None = open web (SSRF still enforced), Some([]) = block all.
    pub allowed_domains: Option<Vec<String>>,
    pub allow_private_ips: bool,
    pub request_timeout_secs: u64,
    /// Longest silence of an upstream: until its response headers, and between two parts of
    /// the body.
    #[serde(default = "default_http_silence_timeout_secs")]
    pub silence_timeout_secs: u64,
    pub max_response_bytes: usize,
    /// Reply bytes held at once across all requests, beyond the first 256 KiB of each reply.
    /// Requests above it get a "busy" answer. At least `max_response_bytes` is allowed.
    #[serde(default = "default_http_max_buffered_bytes")]
    pub max_buffered_bytes: usize,
    /// How long an idle upstream connection stays pooled for reuse.
    #[serde(default = "default_http_pool_idle_timeout_secs")]
    pub pool_idle_timeout_secs: u64,
    /// HTTP/2 PING interval on upstream connections, also while idle, so
    /// they stay open through NATs and load balancers. 0 = no pings.
    #[serde(default = "default_http2_keep_alive_interval_secs")]
    pub http2_keep_alive_interval_secs: u64,
    /// How often upstream hosts used recently get a `HEAD /` to keep their
    /// pooled connection warm. 0 = no warm-up requests.
    #[serde(default = "default_http_warm_interval_secs")]
    pub warm_interval_secs: u64,
    /// A host counts as recently used for this long after its last request.
    #[serde(default = "default_http_warm_recent_secs")]
    pub warm_recent_secs: u64,
    /// Most upstream hosts that keep a pinned client (least recently used
    /// first out).
    #[serde(default = "default_http_max_cached_hosts")]
    pub max_cached_hosts: usize,
}

fn default_http_max_buffered_bytes() -> usize {
    128 * 1024 * 1024
}

fn default_http_silence_timeout_secs() -> u64 {
    10
}

fn default_http_pool_idle_timeout_secs() -> u64 {
    600
}

fn default_http2_keep_alive_interval_secs() -> u64 {
    30
}

fn default_http_warm_interval_secs() -> u64 {
    60
}

fn default_http_warm_recent_secs() -> u64 {
    600
}

fn default_http_max_cached_hosts() -> usize {
    256
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            allowed_domains: None,
            allow_private_ips: false,
            request_timeout_secs: 10,
            silence_timeout_secs: default_http_silence_timeout_secs(),
            max_response_bytes: 1024 * 1024,
            max_buffered_bytes: default_http_max_buffered_bytes(),
            pool_idle_timeout_secs: default_http_pool_idle_timeout_secs(),
            http2_keep_alive_interval_secs: default_http2_keep_alive_interval_secs(),
            warm_interval_secs: default_http_warm_interval_secs(),
            warm_recent_secs: default_http_warm_recent_secs(),
            max_cached_hosts: default_http_max_cached_hosts(),
        }
    }
}

/// Default largest reply read from a client-named RPC or broadcast URL (4 MiB).
pub const DEFAULT_CHAIN_RPC_CLIENT_URL_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Limits on the node's JSON-RPC clients: the operator's `eth_rpc_url` and the
/// RPC and broadcast URLs that clients name at an exit.
#[derive(Debug, Deserialize, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct ChainRpcConfig {
    /// Whole-request timeout of every chain RPC call, from connect until the
    /// last reply byte.
    pub request_timeout_secs: u64,
    /// Largest reply body read from `eth_rpc_url`.
    pub max_response_bytes: usize,
    /// Largest reply body read from an RPC or broadcast URL named by a client.
    pub client_url_max_response_bytes: usize,
}

impl Default for ChainRpcConfig {
    fn default() -> Self {
        Self {
            request_timeout_secs: nox_core::chain_rpc::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            max_response_bytes: nox_core::chain_rpc::DEFAULT_MAX_RESPONSE_BYTES,
            client_url_max_response_bytes: DEFAULT_CHAIN_RPC_CLIENT_URL_MAX_RESPONSE_BYTES,
        }
    }
}

impl ChainRpcConfig {
    /// Limits for the operator's `eth_rpc_url`.
    #[must_use]
    pub const fn operator_limits(&self) -> nox_core::chain_rpc::ChainRpcLimits {
        nox_core::chain_rpc::ChainRpcLimits {
            request_timeout: std::time::Duration::from_secs(self.request_timeout_secs),
            max_response_bytes: self.max_response_bytes,
        }
    }

    /// Limits for an RPC or broadcast URL named by a client.
    #[must_use]
    pub const fn client_url_limits(&self) -> nox_core::chain_rpc::ChainRpcLimits {
        nox_core::chain_rpc::ChainRpcLimits {
            request_timeout: std::time::Duration::from_secs(self.request_timeout_secs),
            max_response_bytes: self.client_url_max_response_bytes,
        }
    }

    #[must_use]
    pub fn validation_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.request_timeout_secs == 0 {
            errors.push("chain_rpc.request_timeout_secs must be at least 1 (got: 0)".to_string());
        }
        if self.max_response_bytes == 0 {
            errors.push("chain_rpc.max_response_bytes must be at least 1 (got: 0)".to_string());
        }
        if self.client_url_max_response_bytes == 0 {
            errors.push(
                "chain_rpc.client_url_max_response_bytes must be at least 1 (got: 0)".to_string(),
            );
        }
        errors
    }
}

/// Default sustained requests per second one client IP may send to the HTTP ingress.
pub const DEFAULT_INGRESS_RATE_LIMIT_PER_SEC: u32 = 100;
/// Default number of requests one client IP may send in a burst above the sustained rate.
pub const DEFAULT_INGRESS_RATE_LIMIT_BURST: u32 = 400;

/// Abuse controls for the public HTTP ingress (`ingress_port`) and API (`metrics_port`).
#[derive(Debug, Deserialize, Clone, Serialize)]
#[serde(default)]
pub struct IngressConfig {
    /// Sustained requests per second allowed per client IP. 0 disables the limit.
    pub rate_limit_per_sec: u32,
    /// Requests per client IP allowed in a burst above the sustained rate.
    pub rate_limit_burst: u32,
    /// Header that carries the client IP when the ingress sits behind a local reverse
    /// proxy (for example `x-forwarded-for` or `x-real-ip`). Only read for connections
    /// from a loopback address; the rightmost value is used. Empty means loopback
    /// connections are not limited here and the proxy is expected to limit them.
    pub client_ip_header: String,
    /// Browser origins allowed by CORS on the ingress and API ports, for example
    /// `https://demo.nox.hisoka.io`. Empty allows any origin.
    pub cors_allowed_origins: Vec<String>,
    /// How long a reply returned by a retaining claim (`"retain": true`) stays
    /// re-claimable, counted from its first claim and never extended. It still
    /// counts against the response buffer caps and is evicted first.
    pub claim_retain_grace_ms: u64,
    /// Longest long-poll (`wait_ms`) a retaining claim may ask for. 0 turns
    /// long-polling off (claims answer at once).
    pub claim_wait_max_ms: u64,
    /// Claims that may long-poll at once; beyond it a claim answers at once.
    pub claim_wait_max_concurrent: usize,
    /// Most reply IDs one WebSocket connection (`/api/v1/ws`) may subscribe
    /// to; further IDs are ignored.
    pub ws_max_subscriptions: usize,
    /// WebSocket and event stream connections open at once.
    pub push_max_connections: usize,
    /// WebSocket and event stream connections open at once from one client address.
    pub push_max_connections_per_client: usize,
    /// Clients in hidden mode served at once, each with one message per interval (about 88 KB/s
    /// at the default interval), used or not. 0 turns the steady stream off.
    pub max_steady_clients: usize,
}

/// Default for `ingress.claim_retain_grace_ms`.
pub const DEFAULT_CLAIM_RETAIN_GRACE_MS: u64 = 20_000;
/// Upper bound for `ingress.claim_retain_grace_ms` (the response TTL).
pub const MAX_CLAIM_RETAIN_GRACE_MS: u64 = 300_000;
/// Upper bound for `ingress.claim_wait_max_ms`.
pub const MAX_CLAIM_WAIT_MS: u64 = 60_000;

impl Default for IngressConfig {
    fn default() -> Self {
        Self {
            rate_limit_per_sec: DEFAULT_INGRESS_RATE_LIMIT_PER_SEC,
            rate_limit_burst: DEFAULT_INGRESS_RATE_LIMIT_BURST,
            client_ip_header: String::new(),
            cors_allowed_origins: Vec::new(),
            claim_retain_grace_ms: DEFAULT_CLAIM_RETAIN_GRACE_MS,
            claim_wait_max_ms: crate::ingress::claim::DEFAULT_CLAIM_WAIT_MAX_MS,
            claim_wait_max_concurrent: crate::ingress::claim::DEFAULT_CLAIM_WAIT_MAX_CONCURRENT,
            ws_max_subscriptions: crate::ingress::claim::DEFAULT_WS_MAX_SUBSCRIPTIONS,
            push_max_connections: crate::ingress::claim::DEFAULT_PUSH_MAX_CONNECTIONS,
            push_max_connections_per_client:
                crate::ingress::claim::DEFAULT_PUSH_MAX_CONNECTIONS_PER_CLIENT,
            max_steady_clients: crate::ingress::claim::DEFAULT_MAX_STEADY_CLIENTS,
        }
    }
}

impl IngressConfig {
    /// Configuration errors, one message per invalid field.
    #[must_use]
    pub fn validation_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.rate_limit_per_sec > 0 && self.rate_limit_burst == 0 {
            errors.push(
                "ingress.rate_limit_burst must be at least 1 when ingress.rate_limit_per_sec is set"
                    .to_string(),
            );
        }
        if !self.client_ip_header.is_empty()
            && axum::http::HeaderName::from_bytes(self.client_ip_header.as_bytes()).is_err()
        {
            errors.push(format!(
                "ingress.client_ip_header is not a valid header name (got: \"{}\")",
                self.client_ip_header
            ));
        }
        if self.claim_retain_grace_ms == 0 || self.claim_retain_grace_ms > MAX_CLAIM_RETAIN_GRACE_MS
        {
            errors.push(format!(
                "ingress.claim_retain_grace_ms must be between 1 and {MAX_CLAIM_RETAIN_GRACE_MS} (got: {})",
                self.claim_retain_grace_ms
            ));
        }
        if self.claim_wait_max_ms > MAX_CLAIM_WAIT_MS {
            errors.push(format!(
                "ingress.claim_wait_max_ms must be at most {MAX_CLAIM_WAIT_MS} (got: {})",
                self.claim_wait_max_ms
            ));
        }
        if self.claim_wait_max_ms > 0 && self.claim_wait_max_concurrent == 0 {
            errors.push(
                "ingress.claim_wait_max_concurrent must be at least 1 when ingress.claim_wait_max_ms is set"
                    .to_string(),
            );
        }
        for (name, value) in [
            ("ws_max_subscriptions", self.ws_max_subscriptions),
            ("push_max_connections", self.push_max_connections),
            (
                "push_max_connections_per_client",
                self.push_max_connections_per_client,
            ),
        ] {
            if value == 0 {
                errors.push(format!("ingress.{name} must be at least 1"));
            }
        }
        let most = crate::ingress::claim::MAX_STEADY_CLIENTS;
        if self.max_steady_clients > most {
            errors.push(format!(
                "ingress.max_steady_clients must be at most {most} (got: {})",
                self.max_steady_clients
            ));
        }
        for origin in &self.cors_allowed_origins {
            let is_http_origin = (origin.starts_with("https://") || origin.starts_with("http://"))
                && !origin.ends_with('/')
                && axum::http::HeaderValue::from_str(origin).is_ok();
            if !is_http_origin {
                errors.push(format!(
                    "ingress.cors_allowed_origins entry must be an origin such as \
                     https://app.example.org without a trailing slash (got: \"{origin}\")"
                ));
            }
        }
        errors
    }
}

/// Exit dispatch lanes. Each lane has its own queue and concurrency limit, so slow proxy
/// calls cannot hold up paid quotes and submissions, and a burst on one lane cannot starve
/// another.
#[derive(Debug, Deserialize, Clone, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct ExitWorkerConfig {
    /// Paid transaction submissions handled at once.
    pub paid_concurrency: usize,
    /// Paid quote requests handled at once.
    pub quote_concurrency: usize,
    /// HTTP and RPC proxy requests handled at once.
    pub proxy_concurrency: usize,
    /// Signed-transaction broadcasts handled at once.
    pub broadcast_concurrency: usize,
    /// Echo, cover and other cheap payloads handled at once.
    pub control_concurrency: usize,
    /// Tunnel requests checked and handed to their tunnel at once.
    pub tunnel_concurrency: usize,
    /// Payloads that may wait per lane; further payloads are dropped and counted.
    pub queue_capacity: usize,
    /// Requests of hidden mode clients that may wait for their start; further ones are dropped
    /// and counted. 0 turns them away.
    pub held_capacity: usize,
}

impl Default for ExitWorkerConfig {
    fn default() -> Self {
        Self {
            paid_concurrency: 4,
            quote_concurrency: 8,
            proxy_concurrency: 32,
            broadcast_concurrency: 8,
            control_concurrency: 16,
            tunnel_concurrency: 64,
            queue_capacity: 256,
            held_capacity: 512,
        }
    }
}

/// Retention and maintenance of the node database (`db_path`).
///
/// Mined and failed exit transactions and finished quotes are never read
/// again by the node, so they are slimmed and then deleted; records the node
/// may still act on are never touched. See `infra::retention`.
#[derive(Debug, Deserialize, Clone, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct StorageConfig {
    /// Seconds between maintenance passes (retention sweep, record counts,
    /// flush). The first pass runs at startup.
    pub maintenance_interval_secs: u64,
    /// Delete terminal records once their retention has passed. `false`
    /// keeps them forever (they are still slimmed) and the database then
    /// grows with paid traffic.
    pub prune_terminal_records: bool,
    /// Seconds after its last update at which a mined or failed transaction
    /// record drops its signed transaction bytes. The hash stays.
    pub slim_terminal_transactions_after_secs: u64,
    /// Seconds after its last update at which a mined or failed transaction
    /// record (outbox entry and per-nonce entry) is deleted.
    pub terminal_transaction_retention_secs: u64,
    /// Seconds after `valid_until` at which an expired, never used quote is
    /// deleted, which also frees its payment ID for a new quote.
    pub expired_quote_retention_secs: u64,
    /// Seconds after `valid_until` at which a confirmed, reverted or rejected
    /// quote is deleted.
    pub terminal_quote_retention_secs: u64,
    /// Most transaction records (`outbox:*`, `tx:*`) one maintenance pass
    /// changes; the rest wait for the next. Quotes have their own budget,
    /// derived from `quote_max_outstanding` and `quote_ttl_secs` and never
    /// below this value (`infra::retention::quote_batch_limit`).
    pub maintenance_batch_limit: usize,
    /// At startup, compact the database (as `nox db compact` does) when it
    /// holds more than this many free bytes that compaction would return to
    /// the filesystem. Free pages are reused by later writes either way, so
    /// this only bounds how much a large prune leaves allocated. 0 = always.
    pub compact_on_start_fragmented_bytes: u64,
    /// The sled-era startup compaction threshold. Read only so that a config
    /// that still sets it fails validation with the replacement to use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_on_start_blob_bytes: Option<u64>,
}

/// Default seconds between storage maintenance passes.
pub const DEFAULT_STORAGE_MAINTENANCE_INTERVAL_SECS: u64 = 600;
/// Default age at which terminal transaction records are slimmed: at the
/// next maintenance pass. Their signed bytes are never used again.
pub const DEFAULT_SLIM_TERMINAL_TRANSACTIONS_AFTER_SECS: u64 = 0;
/// Default retention of terminal transaction records (7 days).
pub const DEFAULT_TERMINAL_TRANSACTION_RETENTION_SECS: u64 = 7 * 24 * 3_600;
/// Default retention of expired quotes after `valid_until` (10 minutes).
pub const DEFAULT_EXPIRED_QUOTE_RETENTION_SECS: u64 = 600;
/// Default retention of finished quotes after `valid_until` (7 days).
pub const DEFAULT_TERMINAL_QUOTE_RETENTION_SECS: u64 = 7 * 24 * 3_600;
/// Default most records changed by one maintenance pass.
pub const DEFAULT_STORAGE_MAINTENANCE_BATCH_LIMIT: usize = 2_000;
/// Default free space that triggers compaction at startup (64 MiB).
pub const DEFAULT_COMPACT_ON_START_FRAGMENTED_BYTES: u64 = 64 * 1024 * 1024;

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            maintenance_interval_secs: DEFAULT_STORAGE_MAINTENANCE_INTERVAL_SECS,
            prune_terminal_records: true,
            slim_terminal_transactions_after_secs: DEFAULT_SLIM_TERMINAL_TRANSACTIONS_AFTER_SECS,
            terminal_transaction_retention_secs: DEFAULT_TERMINAL_TRANSACTION_RETENTION_SECS,
            expired_quote_retention_secs: DEFAULT_EXPIRED_QUOTE_RETENTION_SECS,
            terminal_quote_retention_secs: DEFAULT_TERMINAL_QUOTE_RETENTION_SECS,
            maintenance_batch_limit: DEFAULT_STORAGE_MAINTENANCE_BATCH_LIMIT,
            compact_on_start_fragmented_bytes: DEFAULT_COMPACT_ON_START_FRAGMENTED_BYTES,
            compact_on_start_blob_bytes: None,
        }
    }
}

impl StorageConfig {
    #[must_use]
    pub fn validation_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.maintenance_interval_secs == 0 {
            errors.push("storage.maintenance_interval_secs is 0 (maintenance would spin)".into());
        }
        if self.maintenance_batch_limit == 0 {
            errors.push(
                "storage.maintenance_batch_limit is 0 (terminal records would never be removed)"
                    .into(),
            );
        }
        if self.compact_on_start_blob_bytes.is_some() {
            errors.push(format!(
                "storage.compact_on_start_blob_bytes applied to the sled database and is no longer read; \
                 delete it and set storage.compact_on_start_fragmented_bytes instead (free bytes in \
                 nox.redb that trigger startup compaction, default {DEFAULT_COMPACT_ON_START_FRAGMENTED_BYTES})"
            ));
        }
        errors
    }
}

/// Bounds on exit-side state for responses that wait for more SURBs
/// (`ReplenishSurbs`). Both maps are filled by anonymous clients, so every
/// dimension is capped and entries expire.
#[derive(Debug, Deserialize, Clone, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct ReplenishmentConfig {
    /// Partial responses kept while waiting for SURBs.
    pub max_pending_responses: usize,
    /// Total undelivered response bytes kept across all partial responses.
    pub max_pending_bytes: usize,
    /// Requests for which SURBs that arrived early are kept.
    pub max_surb_requests: usize,
    /// SURBs kept per request; further SURBs for it are dropped.
    pub max_surbs_per_request: usize,
    /// Seconds an entry is kept without being used.
    pub entry_ttl_secs: u64,
}

impl Default for ReplenishmentConfig {
    fn default() -> Self {
        Self {
            max_pending_responses: 1_000,
            max_pending_bytes: 128 * 1024 * 1024,
            max_surb_requests: 100,
            max_surbs_per_request: 512,
            entry_ttl_secs: 300,
        }
    }
}

impl ReplenishmentConfig {
    #[must_use]
    pub fn validation_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (name, value) in [
            ("max_pending_responses", self.max_pending_responses),
            ("max_pending_bytes", self.max_pending_bytes),
            ("max_surb_requests", self.max_surb_requests),
            ("max_surbs_per_request", self.max_surbs_per_request),
        ] {
            if value == 0 {
                errors.push(format!(
                    "exit_replenishment.{name} is 0 (partial responses could never resume)"
                ));
            }
        }
        if self.entry_ttl_secs == 0 {
            errors.push("exit_replenishment.entry_ttl_secs is 0".into());
        }
        errors
    }
}

/// Upper bound for `tunnel.session_max_secs` (one day).
pub const MAX_TUNNEL_SESSION_SECS: u64 = 86_400;

/// End-to-end TLS tunnels (`ServiceRequest::TunnelV1`). The exit relays TLS records between
/// a client and one upstream host and never sees the plaintext. Destinations follow
/// `http.allowed_domains` and `http.allow_private_ips`.
#[derive(Debug, Deserialize, Clone, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct TunnelConfig {
    /// Accept tunnels and advertise the `tunnel_v1` capability (exit-capable roles only).
    pub enabled: bool,
    /// Upstream ports a tunnel may connect to.
    pub allowed_ports: Vec<u16>,
    /// Open tunnels across the exit. When full, the longest-idle tunnel with no exchange in
    /// flight is closed to make room, or else the tunnel whose upstream has been silent longest,
    /// past `stall_evict_ms`. Each tunnel holds one socket.
    pub max_sessions: usize,
    /// Sustained tunnel opens per second across the exit.
    pub opens_per_sec: u32,
    /// Tunnel opens allowed in a burst above the sustained rate.
    pub opens_burst: u32,
    /// Time for the DNS lookup and the connect together, across all resolved addresses.
    pub connect_timeout_ms: u64,
    /// Lower bound for the client's `hold_ms`.
    pub min_hold_ms: u32,
    /// Upper bound for the client's `hold_ms`.
    pub max_hold_ms: u32,
    /// A part that is not full is sent after this much upstream silence.
    pub flush_idle_ms: u64,
    /// A part that is not full is sent at most this long after its first byte.
    pub flush_max_ms: u64,
    /// A tunnel with no client request for this long is closed.
    pub session_idle_secs: u64,
    /// A tunnel whose upstream closed is closed after this long without a client request,
    /// which leaves time for copies that fetch the last parts or resend lost ones.
    pub closed_linger_ms: u64,
    /// When the exit needs room, a tunnel holding SURBs may be closed once its upstream has sent
    /// nothing for this long.
    pub stall_evict_ms: u64,
    /// A tunnel is closed this long after it opened. Closed tunnel IDs are refused for
    /// the same time.
    pub session_max_secs: u64,
    /// Bytes a tunnel may carry in both directions together.
    pub max_session_bytes: u64,
    /// Downstream bytes a tunnel keeps from the client's acknowledged offset on.
    pub max_window_bytes: usize,
    /// Downstream bytes kept across all tunnels. When reached, idle tunnels holding bytes are
    /// closed, and each tunnel with an exchange in flight may still hold a fair share.
    pub max_total_buffered_bytes: usize,
    /// Largest `data` in one request.
    pub max_write_bytes: usize,
    /// SURBs used from one request; extra SURBs are ignored.
    pub max_surbs_per_exchange: usize,
    /// Requests waiting per tunnel; further requests are dropped.
    pub session_queue: usize,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_ports: vec![443],
            max_sessions: 4_096,
            opens_per_sec: 50,
            opens_burst: 200,
            connect_timeout_ms: 5_000,
            min_hold_ms: 1_000,
            max_hold_ms: 30_000,
            flush_idle_ms: 3,
            flush_max_ms: 25,
            session_idle_secs: 60,
            closed_linger_ms: 15_000,
            stall_evict_ms: 10_000,
            session_max_secs: 600,
            max_session_bytes: 64 * 1024 * 1024,
            max_window_bytes: 1024 * 1024,
            max_total_buffered_bytes: 128 * 1024 * 1024,
            max_write_bytes: 4 * 1024 * 1024 + 64 * 1024,
            max_surbs_per_exchange: 32,
            session_queue: 8,
        }
    }
}

impl TunnelConfig {
    #[must_use]
    pub fn validation_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (name, value) in [
            ("max_sessions", self.max_sessions as u64),
            ("opens_per_sec", u64::from(self.opens_per_sec)),
            ("opens_burst", u64::from(self.opens_burst)),
            ("connect_timeout_ms", self.connect_timeout_ms),
            ("min_hold_ms", u64::from(self.min_hold_ms)),
            ("flush_idle_ms", self.flush_idle_ms),
            ("session_idle_secs", self.session_idle_secs),
            ("closed_linger_ms", self.closed_linger_ms),
            ("stall_evict_ms", self.stall_evict_ms),
            ("max_session_bytes", self.max_session_bytes),
            ("max_write_bytes", self.max_write_bytes as u64),
            ("max_surbs_per_exchange", self.max_surbs_per_exchange as u64),
            ("session_queue", self.session_queue as u64),
        ] {
            if value == 0 {
                errors.push(format!("tunnel.{name} is 0"));
            }
        }
        for (min_name, min, max_name, max) in [
            (
                "min_hold_ms",
                u64::from(self.min_hold_ms),
                "max_hold_ms",
                u64::from(self.max_hold_ms),
            ),
            (
                "flush_idle_ms",
                self.flush_idle_ms,
                "flush_max_ms",
                self.flush_max_ms,
            ),
            (
                "session_idle_secs",
                self.session_idle_secs,
                "session_max_secs",
                self.session_max_secs,
            ),
        ] {
            if min > max {
                errors.push(format!(
                    "tunnel.{min_name} ({min}) is above tunnel.{max_name} ({max})"
                ));
            }
        }
        let window_floor = self
            .max_surbs_per_exchange
            .saturating_mul(nox_core::TUNNEL_PART_MAX_DATA);
        if self.max_window_bytes < window_floor {
            errors.push(format!(
                "tunnel.max_window_bytes ({}) is below tunnel.max_surbs_per_exchange x {} ({window_floor}); \
                 an exchange could not fill its SURBs",
                self.max_window_bytes,
                nox_core::TUNNEL_PART_MAX_DATA
            ));
        }
        if self.max_total_buffered_bytes < self.max_window_bytes {
            errors.push(format!(
                "tunnel.max_total_buffered_bytes ({}) is below tunnel.max_window_bytes ({})",
                self.max_total_buffered_bytes, self.max_window_bytes
            ));
        }
        if self.session_max_secs > MAX_TUNNEL_SESSION_SECS {
            errors.push(format!(
                "tunnel.session_max_secs ({}) is above {MAX_TUNNEL_SESSION_SECS}",
                self.session_max_secs
            ));
        }
        if self.flush_max_ms > u64::from(self.max_hold_ms) {
            errors.push(format!(
                "tunnel.flush_max_ms ({}) is above tunnel.max_hold_ms ({})",
                self.flush_max_ms, self.max_hold_ms
            ));
        }
        if self.allowed_ports.is_empty() {
            errors.push("tunnel.allowed_ports is empty".into());
        }
        if self.allowed_ports.contains(&0) {
            errors.push("tunnel.allowed_ports contains port 0".into());
        }
        errors
    }
}

/// Default for `exit_limits.destination_per_sec`.
pub const DEFAULT_EXIT_DESTINATION_PER_SEC: u32 = 20;
/// Default for `exit_limits.destination_burst`.
pub const DEFAULT_EXIT_DESTINATION_BURST: u32 = 200;
/// Default for `exit_limits.destination_concurrency`.
pub const DEFAULT_EXIT_DESTINATION_CONCURRENCY: usize = 8;
/// Default for `exit_limits.credential_per_min`.
pub const DEFAULT_EXIT_CREDENTIAL_PER_MIN: u32 = 12;
/// Default for `exit_limits.credential_burst`.
pub const DEFAULT_EXIT_CREDENTIAL_BURST: u32 = 12;
/// Default for `exit_limits.max_tracked`.
pub const DEFAULT_EXIT_LIMITS_MAX_TRACKED: usize = 65_536;

/// Rate limits an exit applies per destination host and per payment credential, on top of
/// the exit-wide lane and tunnel limits. Refusals are counted in
/// `nox_exit_rate_limited_total{scope, service}`; destinations and credentials are never
/// logged or used as labels.
#[derive(Debug, Deserialize, Clone, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct ExitLimitsConfig {
    /// Sustained requests per second to one destination host, HTTP proxy requests and
    /// tunnel opens together. 0 disables the per-destination limit.
    pub destination_per_sec: u32,
    /// Requests to one destination host allowed in a burst above the sustained rate.
    pub destination_burst: u32,
    /// HTTP and RPC proxy requests in flight to one destination host at once; twice as many
    /// to one address. More wait in line for up to 10 s, then get a "busy" answer. 0 disables
    /// the limit.
    pub destination_concurrency: usize,
    /// Sustained paid quote requests per minute for one payment credential (payment adapter
    /// and payment id). 0 disables the per-credential limit.
    pub credential_per_min: u32,
    /// Paid quote requests for one payment credential allowed in a burst.
    pub credential_burst: u32,
    /// Most destinations, and separately most credentials, tracked at once. A key whose
    /// bucket has refilled is dropped, so this bounds memory under many distinct keys.
    pub max_tracked: usize,
}

impl Default for ExitLimitsConfig {
    fn default() -> Self {
        Self {
            destination_per_sec: DEFAULT_EXIT_DESTINATION_PER_SEC,
            destination_burst: DEFAULT_EXIT_DESTINATION_BURST,
            destination_concurrency: DEFAULT_EXIT_DESTINATION_CONCURRENCY,
            credential_per_min: DEFAULT_EXIT_CREDENTIAL_PER_MIN,
            credential_burst: DEFAULT_EXIT_CREDENTIAL_BURST,
            max_tracked: DEFAULT_EXIT_LIMITS_MAX_TRACKED,
        }
    }
}

impl ExitLimitsConfig {
    #[must_use]
    pub fn validation_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (rate_name, rate, burst_name, burst) in [
            (
                "destination_per_sec",
                self.destination_per_sec,
                "destination_burst",
                self.destination_burst,
            ),
            (
                "credential_per_min",
                self.credential_per_min,
                "credential_burst",
                self.credential_burst,
            ),
        ] {
            if rate > 0 && burst == 0 {
                errors.push(format!(
                    "exit_limits.{burst_name} must be at least 1 when exit_limits.{rate_name} is set (got: 0)"
                ));
            }
        }
        let enabled = self.destination_per_sec > 0 || self.credential_per_min > 0;
        if enabled && self.max_tracked == 0 {
            errors.push(
                "exit_limits.max_tracked must be at least 1 when a per-destination or per-credential limit is set (got: 0)"
                    .to_string(),
            );
        }
        errors
    }
}

#[derive(Deserialize, Clone, Serialize)]
pub struct NoxConfig {
    pub eth_rpc_url: String,
    pub oracle_url: String,
    pub registry_contract_address: String,
    pub p2p_port: u16,
    pub p2p_listen_addr: String,
    pub db_path: String,
    #[serde(skip_serializing, default)]
    pub routing_private_key: String,
    #[serde(skip_serializing, default)]
    pub p2p_private_key: String,
    pub p2p_identity_path: String,
    pub min_pow_difficulty: u32,
    pub metrics_port: u16,

    #[serde(skip_serializing, default)]
    pub eth_wallet_private_key: String,

    pub min_gas_balance: String,
    pub min_profit_margin_percent: u64,
    pub oracle_cache_ttl_secs: u64,
    pub oracle_max_observation_age_secs: u64,
    pub oracle_max_future_skew_secs: u64,
    pub native_asset_price_id: String,
    pub native_asset_decimals: u8,
    pub gas_limit_buffer_bps: u32,
    pub initial_fee_buffer_bps: u32,
    pub replacement_step_bps: u32,
    pub chain_data_fee_mode: ChainDataFeeMode,

    pub chain_id: u64,

    pub network: NetworkConfig,
    pub relayer: RelayerConfig,
    /// Simulation and benchmark harnesses only: relaxes production validation and enables
    /// the benchmark admin endpoint. Honoured only by builds with the `dev-node` feature;
    /// production builds refuse a config that sets it.
    pub benchmark_mode: bool,

    pub node_role: NodeRole,
    pub http: HttpConfig,
    /// Timeout and reply size limits of every chain RPC client.
    #[serde(default)]
    pub chain_rpc: ChainRpcConfig,
    #[serde(default)]
    pub exit_workers: ExitWorkerConfig,
    /// Caps on partial responses waiting for more SURBs at an exit.
    #[serde(default)]
    pub exit_replenishment: ReplenishmentConfig,
    #[serde(default)]
    pub tunnel: TunnelConfig,
    /// Per-destination and per-credential rate limits at an exit.
    #[serde(default)]
    pub exit_limits: ExitLimitsConfig,
    /// Retention and maintenance of the node database.
    #[serde(default)]
    pub storage: StorageConfig,
    pub block_poll_interval_secs: u64,
    /// Minimum time between writes of the chain observer's scan cursor. The
    /// cursor is also written on graceful shutdown. After a crash the observer
    /// re-scans at most this much chain history, and replaying registry events
    /// is idempotent. 0 = write after every scanned range.
    #[serde(default = "default_chain_cursor_persist_interval_secs")]
    pub chain_cursor_persist_interval_secs: u64,
    /// Block where `NoxRegistry` was deployed; scanned inclusively on first boot.
    /// 0 = start from latest.
    #[serde(default)]
    pub chain_start_block: u64,
    /// How often the node set is re-read from the registry and checked against
    /// `topologyFingerprint()` and `relayerCount()`. 0 = disabled.
    #[serde(default = "default_topology_reconcile_interval_secs")]
    pub topology_reconcile_interval_secs: u64,
    /// Falls back to `ChainObserver` replay if all seed URLs fail.
    #[serde(default)]
    pub bootstrap_topology_urls: Vec<String>,
    /// 0 = disabled. Binds to 0.0.0.0 when enabled.
    pub topology_api_port: u16,
    pub max_broadcast_tx_size: usize,
    /// 0 = disabled.
    pub ingress_port: u16,
    /// Rate limit and CORS policy for the ingress and API ports.
    #[serde(default)]
    pub ingress: IngressConfig,
    pub response_prune_interval_secs: u64,
    pub nox_reward_pool_address: String,
    pub nox_entry_point_address: String,
    pub quote_ttl_secs: u64,
    pub quote_network_fee_bps: u32,
    pub quote_maximum_transaction_gas: u64,
    pub quote_max_outstanding: u32,
    pub quote_max_pending_sponsored_gas: u64,
    pub quote_rolling_loss_limit_native: String,
    pub quote_rolling_loss_window_secs: u64,
    #[serde(default)]
    pub payment_adapters: Vec<PaymentAdapterConfig>,
    /// Non-empty replaces hardcoded mainnet defaults.
    #[serde(default)]
    pub tokens: Vec<TokenConfig>,
}

impl Drop for NoxConfig {
    fn drop(&mut self) {
        self.routing_private_key.zeroize();
        self.p2p_private_key.zeroize();
        self.eth_wallet_private_key.zeroize();
    }
}

impl std::fmt::Debug for NoxConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoxConfig")
            .field("eth_rpc_url", &self.eth_rpc_url)
            .field("oracle_url", &self.oracle_url)
            .field("registry_contract_address", &self.registry_contract_address)
            .field("p2p_port", &self.p2p_port)
            .field("p2p_listen_addr", &self.p2p_listen_addr)
            .field("db_path", &self.db_path)
            .field("routing_private_key", &"[REDACTED]")
            .field("p2p_private_key", &"[REDACTED]")
            .field("p2p_identity_path", &self.p2p_identity_path)
            .field("min_pow_difficulty", &self.min_pow_difficulty)
            .field("metrics_port", &self.metrics_port)
            .field("eth_wallet_private_key", &"[REDACTED]")
            .field("min_gas_balance", &self.min_gas_balance)
            .field("min_profit_margin_percent", &self.min_profit_margin_percent)
            .field("oracle_cache_ttl_secs", &self.oracle_cache_ttl_secs)
            .field(
                "oracle_max_observation_age_secs",
                &self.oracle_max_observation_age_secs,
            )
            .field(
                "oracle_max_future_skew_secs",
                &self.oracle_max_future_skew_secs,
            )
            .field("native_asset_price_id", &self.native_asset_price_id)
            .field("native_asset_decimals", &self.native_asset_decimals)
            .field("gas_limit_buffer_bps", &self.gas_limit_buffer_bps)
            .field("initial_fee_buffer_bps", &self.initial_fee_buffer_bps)
            .field("replacement_step_bps", &self.replacement_step_bps)
            .field("chain_data_fee_mode", &self.chain_data_fee_mode)
            .field("chain_id", &self.chain_id)
            .field("network", &self.network)
            .field("relayer", &self.relayer)
            .field("benchmark_mode", &self.benchmark_mode)
            .field("node_role", &self.node_role)
            .field("http", &self.http)
            .field("chain_rpc", &self.chain_rpc)
            .field("exit_workers", &self.exit_workers)
            .field("exit_replenishment", &self.exit_replenishment)
            .field("tunnel", &self.tunnel)
            .field("exit_limits", &self.exit_limits)
            .field("storage", &self.storage)
            .field("block_poll_interval_secs", &self.block_poll_interval_secs)
            .field(
                "chain_cursor_persist_interval_secs",
                &self.chain_cursor_persist_interval_secs,
            )
            .field("chain_start_block", &self.chain_start_block)
            .field(
                "topology_reconcile_interval_secs",
                &self.topology_reconcile_interval_secs,
            )
            .field("bootstrap_topology_urls", &self.bootstrap_topology_urls)
            .field("topology_api_port", &self.topology_api_port)
            .field("max_broadcast_tx_size", &self.max_broadcast_tx_size)
            .field("ingress_port", &self.ingress_port)
            .field("ingress", &self.ingress)
            .field(
                "response_prune_interval_secs",
                &self.response_prune_interval_secs,
            )
            .field("nox_reward_pool_address", &self.nox_reward_pool_address)
            .field("nox_entry_point_address", &self.nox_entry_point_address)
            .field("quote_ttl_secs", &self.quote_ttl_secs)
            .field("quote_network_fee_bps", &self.quote_network_fee_bps)
            .field(
                "quote_maximum_transaction_gas",
                &self.quote_maximum_transaction_gas,
            )
            .field("quote_max_outstanding", &self.quote_max_outstanding)
            .field(
                "quote_max_pending_sponsored_gas",
                &self.quote_max_pending_sponsored_gas,
            )
            .field(
                "quote_rolling_loss_limit_native",
                &self.quote_rolling_loss_limit_native,
            )
            .field(
                "quote_rolling_loss_window_secs",
                &self.quote_rolling_loss_window_secs,
            )
            .field(
                "payment_adapters",
                &format!("{} configured", self.payment_adapters.len()),
            )
            .field("tokens", &format!("{} registered", self.tokens.len()))
            .finish()
    }
}

impl Default for NoxConfig {
    fn default() -> Self {
        Self {
            eth_rpc_url: "http://127.0.0.1:8545".to_string(),
            oracle_url: "http://127.0.0.1:3000".to_string(),
            registry_contract_address: "0x0000000000000000000000000000000000000000".to_string(),
            p2p_port: 9000,
            p2p_listen_addr: "0.0.0.0".to_string(),
            db_path: "./data/nox_db".to_string(),
            routing_private_key: String::new(),
            p2p_private_key: String::new(),
            p2p_identity_path: "./data/p2p_id.key".to_string(),
            min_pow_difficulty: 3,
            metrics_port: 9090,

            eth_wallet_private_key: String::new(),
            min_gas_balance: "10000000000000000".to_string(),
            min_profit_margin_percent: 10,
            oracle_cache_ttl_secs: DEFAULT_ORACLE_CACHE_TTL_SECS,
            oracle_max_observation_age_secs: DEFAULT_ORACLE_MAX_OBSERVATION_AGE_SECS,
            oracle_max_future_skew_secs: DEFAULT_ORACLE_MAX_FUTURE_SKEW_SECS,
            native_asset_price_id: String::new(),
            native_asset_decimals: 18,
            gas_limit_buffer_bps: DEFAULT_GAS_LIMIT_BUFFER_BPS,
            initial_fee_buffer_bps: DEFAULT_INITIAL_FEE_BUFFER_BPS,
            replacement_step_bps: DEFAULT_REPLACEMENT_STEP_BPS,
            chain_data_fee_mode: ChainDataFeeMode::RpcGasEstimateIncludesDataFee,
            chain_id: 0,

            network: NetworkConfig::default(),
            relayer: RelayerConfig::default(),
            benchmark_mode: false,
            node_role: NodeRole::default(),
            http: HttpConfig::default(),
            chain_rpc: ChainRpcConfig::default(),
            exit_workers: ExitWorkerConfig::default(),
            exit_replenishment: ReplenishmentConfig::default(),
            tunnel: TunnelConfig::default(),
            exit_limits: ExitLimitsConfig::default(),
            storage: StorageConfig::default(),

            block_poll_interval_secs: 12,
            chain_cursor_persist_interval_secs: default_chain_cursor_persist_interval_secs(),
            chain_start_block: 0,
            topology_reconcile_interval_secs: default_topology_reconcile_interval_secs(),

            bootstrap_topology_urls: Vec::new(),
            topology_api_port: 0,

            max_broadcast_tx_size: 128 * 1024,

            ingress_port: 0,
            ingress: IngressConfig::default(),
            response_prune_interval_secs: 60,

            nox_reward_pool_address: "0x0000000000000000000000000000000000000000".to_string(),
            nox_entry_point_address: "0x0000000000000000000000000000000000000000".to_string(),
            quote_ttl_secs: 0,
            quote_network_fee_bps: 0,
            quote_maximum_transaction_gas: 0,
            quote_max_outstanding: 0,
            quote_max_pending_sponsored_gas: 0,
            quote_rolling_loss_limit_native: "0".to_string(),
            quote_rolling_loss_window_secs: 0,
            payment_adapters: Vec::new(),

            tokens: Vec::new(),
        }
    }
}

/// Validation error for `benchmark_mode = true` in a build without the `dev-node` feature.
pub const BENCHMARK_MODE_REQUIRES_DEV_NODE: &str = "benchmark_mode = true is honoured only by \
builds with the dev-node feature (simulation and benchmark harnesses), and this binary is a \
production build: set benchmark_mode = false (or unset NOX__BENCHMARK_MODE), or build with \
`cargo build --features dev-node` for a local benchmark node";

impl NoxConfig {
    pub fn load(config_path: &str) -> Result<Self, ConfigError> {
        info!("Loading configuration from: {}", config_path);

        let builder = Config::builder()
            .add_source(Config::try_from(&NoxConfig::default())?)
            .add_source(File::from(Path::new(config_path)).required(false))
            .add_source(Environment::with_prefix("NOX").separator("__"));

        let config = builder.build().map_err(|error| match error {
            // The cause quotes the damaged line, which may hold a private key.
            ConfigError::FileParse { cause, .. } => {
                let cause = cause.to_string();
                let place = cause.lines().next().unwrap_or_default();
                ConfigError::Message(format!("{config_path}: {place} (line not shown)"))
            }
            other => other,
        })?;
        config.try_deserialize()
    }

    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        let bench = self.benchmark_mode_active();

        if self.benchmark_mode && !bench {
            errors.push(BENCHMARK_MODE_REQUIRES_DEV_NODE.into());
        }

        if self.relayer.wire_ids == WireIdMode::Passthrough && !bench {
            errors.push("relayer.wire_ids = \"passthrough\" requires benchmark_mode = true".into());
        }

        if !bench {
            if self.routing_private_key.is_empty() {
                errors.push("routing_private_key is empty (required in production)".into());
            }
            if self.node_role.is_exit_capable() && self.eth_wallet_private_key.is_empty() {
                errors.push("eth_wallet_private_key is empty (required for exit/full role)".into());
            }
        }

        let zero_addr = "0x0000000000000000000000000000000000000000";
        for (name, addr) in [
            ("registry_contract_address", &self.registry_contract_address),
            ("nox_reward_pool_address", &self.nox_reward_pool_address),
            ("nox_entry_point_address", &self.nox_entry_point_address),
        ] {
            if !addr.starts_with("0x") || addr.len() != 42 || hex::decode(&addr[2..]).is_err() {
                errors.push(format!(
                    "{name} is not a valid Ethereum address (got: \"{}\")",
                    &addr[..addr.len().min(20)]
                ));
            }
        }
        if !bench {
            if self.registry_contract_address == zero_addr {
                errors.push("registry_contract_address is zero address".into());
            }
            if self.node_role.is_exit_capable() && self.nox_reward_pool_address == zero_addr {
                errors.push(
                    "nox_reward_pool_address is zero address (required for exit/full role)".into(),
                );
            }
            if self.node_role.is_exit_capable() && self.nox_entry_point_address == zero_addr {
                errors.push(
                    "nox_entry_point_address is zero address (required for exit/full role)".into(),
                );
            }
        }

        if self.p2p_port == 0 {
            errors.push("p2p_port is 0".into());
        }

        errors.extend(self.relayer.mixing_errors(bench));
        errors.extend(self.ingress.validation_errors());
        errors.extend(self.storage.validation_errors());
        errors.extend(self.exit_replenishment.validation_errors());
        errors.extend(self.tunnel.validation_errors());
        errors.extend(self.exit_limits.validation_errors());
        errors.extend(self.chain_rpc.validation_errors());

        if self.chain_id == 0 && !bench {
            errors.push("chain_id is 0 (must be set for production)".into());
        }

        if self.eth_rpc_url.is_empty() {
            errors.push("eth_rpc_url is empty".into());
        }

        if self.oracle_url.is_empty() && self.node_role.is_exit_capable() && !bench {
            errors.push("oracle_url is empty (required for exit/full role)".into());
        }

        if self.node_role.is_exit_capable() && !bench {
            if self.oracle_max_observation_age_secs == 0
                || self.oracle_max_observation_age_secs > MAX_ORACLE_OBSERVATION_AGE_SECS
            {
                errors.push(format!(
                    "oracle_max_observation_age_secs must be in 1..={MAX_ORACLE_OBSERVATION_AGE_SECS}"
                ));
            }
            if self.oracle_cache_ttl_secs == 0
                || self.oracle_cache_ttl_secs > self.oracle_max_observation_age_secs
            {
                errors.push(
                    "oracle_cache_ttl_secs must be in 1..=oracle_max_observation_age_secs".into(),
                );
            }
            if self.oracle_max_future_skew_secs > MAX_ORACLE_FUTURE_SKEW_SECS {
                errors.push(format!(
                    "oracle_max_future_skew_secs must be in 0..={MAX_ORACLE_FUTURE_SKEW_SECS}"
                ));
            }
            if self.native_asset_price_id.trim().is_empty() {
                errors.push("native_asset_price_id is empty (required for exit/full role)".into());
            }
            if self.native_asset_decimals == 0
                || self.native_asset_decimals > MAX_NATIVE_ASSET_DECIMALS
            {
                errors.push(format!(
                    "native_asset_decimals must be in 1..={MAX_NATIVE_ASSET_DECIMALS}"
                ));
            }
            if self.gas_limit_buffer_bps > MAX_BUFFER_BPS {
                errors.push(format!("gas_limit_buffer_bps must be <= {MAX_BUFFER_BPS}"));
            }
            if self.initial_fee_buffer_bps > MAX_BUFFER_BPS {
                errors.push(format!(
                    "initial_fee_buffer_bps must be <= {MAX_BUFFER_BPS}"
                ));
            }
            if self.replacement_step_bps == 0 || self.replacement_step_bps > MAX_BUFFER_BPS {
                errors.push(format!(
                    "replacement_step_bps must be in 1..={MAX_BUFFER_BPS}"
                ));
            }
            if self.min_profit_margin_percent > MAX_MARGIN_PERCENT {
                errors.push(format!(
                    "min_profit_margin_percent must be <= {MAX_MARGIN_PERCENT}"
                ));
            }
            if self.quote_ttl_secs == 0 || self.quote_ttl_secs > 300 {
                errors.push("quote_ttl_secs must be in 1..=300".to_string());
            }
            if self.quote_network_fee_bps > MAX_BUFFER_BPS {
                errors.push(format!("quote_network_fee_bps must be <= {MAX_BUFFER_BPS}"));
            }
            if self.quote_maximum_transaction_gas == 0 {
                errors.push("quote_maximum_transaction_gas must be positive".to_string());
            }
            if self.quote_max_outstanding == 0 {
                errors.push("quote_max_outstanding must be positive".to_string());
            }
            if self.quote_max_pending_sponsored_gas == 0 {
                errors.push("quote_max_pending_sponsored_gas must be positive".to_string());
            }
            if nox_core::eth::parse_decimal_u256(&self.quote_rolling_loss_limit_native)
                .map_or(true, |limit| limit.is_zero())
            {
                errors
                    .push("quote_rolling_loss_limit_native must be a positive integer".to_string());
            }
            if self.quote_rolling_loss_window_secs == 0 {
                errors.push("quote_rolling_loss_window_secs must be positive".to_string());
            }
            if self.payment_adapters.is_empty() {
                errors.push("payment_adapters must contain at least one exit adapter".to_string());
            }
            if self.tokens.is_empty() {
                errors.push("tokens must contain explicit exit fee-asset metadata".to_string());
            }
            let mut token_addresses = HashSet::new();
            for token in &self.tokens {
                match nox_core::eth::parse_address(&token.address) {
                    Ok(address) if !address.is_zero() => {
                        if !token_addresses.insert(address) {
                            errors.push("token addresses must be unique".to_string());
                        }
                    }
                    Ok(_) | Err(_) => errors.push("token address is invalid".to_string()),
                }
                if token.symbol.trim().is_empty() {
                    errors.push("token symbol must not be empty".to_string());
                }
                if token.price_id.trim().is_empty() {
                    errors.push("token price_id must not be empty".to_string());
                }
                if token.decimals > MAX_NATIVE_ASSET_DECIMALS {
                    errors.push(format!(
                        "token decimals must be <= {MAX_NATIVE_ASSET_DECIMALS}"
                    ));
                }
            }
            let mut adapter_addresses = HashSet::new();
            for adapter in &self.payment_adapters {
                if adapter.maximum_payment_gas == 0 {
                    errors.push("payment adapter maximum_payment_gas must be positive".to_string());
                }
                if adapter.fee_assets.is_empty() {
                    errors.push("payment adapter must allow at least one fee asset".to_string());
                }
                if let Ok(address) = nox_core::eth::parse_address(&adapter.address) {
                    if !adapter_addresses.insert(address) {
                        errors.push("payment adapter addresses must be unique".to_string());
                    }
                }
                let mut fee_assets = HashSet::new();
                for asset in &adapter.fee_assets {
                    if let Ok(address) = nox_core::eth::parse_address(asset) {
                        if !fee_assets.insert(address) {
                            errors.push("payment adapter fee assets must be unique".to_string());
                        }
                        if !token_addresses.contains(&address) {
                            errors.push(format!(
                                "payment adapter fee asset {address:?} is missing token metadata"
                            ));
                        }
                    }
                }
                for (field, address) in std::iter::once(("payment adapter", &adapter.address))
                    .chain(
                        adapter
                            .fee_assets
                            .iter()
                            .map(|asset| ("payment adapter fee asset", asset)),
                    )
                {
                    if !address.starts_with("0x")
                        || address.len() != 42
                        || hex::decode(&address[2..]).is_err()
                        || address == zero_addr
                    {
                        errors.push(format!("{field} address is invalid"));
                    }
                }
            }
        }

        if self.network.max_connections == 0 {
            errors.push("network.max_connections is 0".into());
        }
        if self.network.max_packets_in_flight_per_peer == 0 {
            errors.push(
                "network.max_packets_in_flight_per_peer is 0 (no packet could be sent)".into(),
            );
        }
        if self.relayer.queue_size == 0 {
            errors.push("relayer.queue_size is 0".into());
        }
        if self.relayer.worker_count == 0 {
            errors.push("relayer.worker_count is 0 (relay pipeline would stall)".into());
        }
        for (name, value) in [
            (
                "exit_workers.paid_concurrency",
                self.exit_workers.paid_concurrency,
            ),
            (
                "exit_workers.quote_concurrency",
                self.exit_workers.quote_concurrency,
            ),
            (
                "exit_workers.proxy_concurrency",
                self.exit_workers.proxy_concurrency,
            ),
            (
                "exit_workers.broadcast_concurrency",
                self.exit_workers.broadcast_concurrency,
            ),
            (
                "exit_workers.control_concurrency",
                self.exit_workers.control_concurrency,
            ),
            (
                "exit_workers.tunnel_concurrency",
                self.exit_workers.tunnel_concurrency,
            ),
            (
                "exit_workers.queue_capacity",
                self.exit_workers.queue_capacity,
            ),
        ] {
            if value == 0 {
                errors.push(format!("{name} is 0 (exit lane would stall)"));
            }
        }

        if self.http.silence_timeout_secs == 0 {
            errors.push("http.silence_timeout_secs is 0 (no request could be answered)".into());
        }

        if self.block_poll_interval_secs == 0 && !bench {
            errors.push("block_poll_interval_secs is 0 (would cause 100% CPU spin)".into());
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Whether benchmark behaviour is on: `benchmark_mode = true` in a build with the
    /// `dev-node` feature. Production builds never honour it, and `validate` rejects it there.
    #[must_use]
    pub fn benchmark_mode_active(&self) -> bool {
        cfg!(feature = "dev-node") && self.benchmark_mode
    }

    pub fn min_profit_margin_bps(&self) -> Result<u128, String> {
        u128::from(self.min_profit_margin_percent)
            .checked_mul(100)
            .ok_or_else(|| "min_profit_margin_percent conversion overflow".to_string())
    }

    /// Ephemeral keys only available with `dev-node` feature + `benchmark_mode`.
    pub fn get_routing_key(&self) -> Result<X25519SecretKey, anyhow::Error> {
        if self.routing_private_key.is_empty() {
            #[cfg(feature = "dev-node")]
            if self.benchmark_mode {
                tracing::warn!(
                    "Using ephemeral routing key (benchmark mode). \
                     Identity will be lost on restart."
                );
                return Ok(X25519SecretKey::random_from_rng(rand::rngs::OsRng));
            }

            anyhow::bail!(
                "routing_private_key is empty. \
                 Set it in config.toml or via NOX__ROUTING_PRIVATE_KEY env var."
            );
        }

        let bytes = hex::decode(&self.routing_private_key)
            .map_err(|e| anyhow::anyhow!("Hex decode failed: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid key length (expected 32 bytes)"))?;
        Ok(X25519SecretKey::from(arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configure_quote_policy(config: &mut NoxConfig) {
        config.quote_ttl_secs = 30;
        config.quote_network_fee_bps = 500;
        config.quote_maximum_transaction_gas = 10_000_000;
        config.quote_max_outstanding = 256;
        config.quote_max_pending_sponsored_gas = 500_000_000;
        config.quote_rolling_loss_limit_native = "100000000000000000".to_string();
        config.quote_rolling_loss_window_secs = 3_600;
        config.payment_adapters = vec![PaymentAdapterConfig {
            address: "0x2222222222222222222222222222222222222222".to_string(),
            fee_assets: vec!["0x3333333333333333333333333333333333333333".to_string()],
            maximum_payment_gas: 4_000_000,
        }];
        config.tokens = vec![TokenConfig {
            address: "0x3333333333333333333333333333333333333333".to_string(),
            symbol: "TEST".to_string(),
            decimals: 18,
            price_id: "test-token".to_string(),
        }];
    }

    #[test]
    fn test_fragmentation_config_matches_core_defaults() {
        let config = FragmentationConfig::default();
        assert_eq!(
            config.max_pending_bytes,
            nox_core::protocol::fragmentation::DEFAULT_MAX_BUFFER_BYTES,
        );
        assert_eq!(
            config.max_concurrent_messages,
            nox_core::protocol::fragmentation::DEFAULT_MAX_CONCURRENT_MESSAGES,
        );
    }

    #[test]
    fn test_response_prune_interval_default() {
        let config = NoxConfig::default();
        assert_eq!(config.response_prune_interval_secs, 60);
    }

    #[test]
    fn test_config_validate_rejects_invalid_address() {
        let mut config = NoxConfig::default();
        config.benchmark_mode = true;
        config.registry_contract_address = "not-an-address".to_string();

        let result = config.validate();
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors
            .iter()
            .any(|e| e.contains("registry_contract_address")
                && e.contains("not a valid Ethereum address")));
    }

    #[test]
    fn ingress_policy_defaults_are_valid_and_keep_any_origin() {
        let ingress = IngressConfig::default();
        assert!(ingress.validation_errors().is_empty());
        assert!(ingress.cors_allowed_origins.is_empty());
        assert_eq!(
            ingress.rate_limit_per_sec,
            DEFAULT_INGRESS_RATE_LIMIT_PER_SEC
        );
    }

    #[test]
    fn ingress_claim_limits_are_validated() {
        assert!(IngressConfig::default().validation_errors().is_empty());
        let ingress = IngressConfig {
            claim_retain_grace_ms: 0,
            claim_wait_max_ms: MAX_CLAIM_WAIT_MS + 1,
            claim_wait_max_concurrent: 0,
            ..IngressConfig::default()
        };
        let errors = ingress.validation_errors();
        assert_eq!(errors.len(), 3, "{errors:?}");
        let off = IngressConfig {
            claim_wait_max_ms: 0,
            claim_wait_max_concurrent: 0,
            ..IngressConfig::default()
        };
        assert!(off.validation_errors().is_empty());
    }

    #[test]
    fn ingress_policy_rejects_malformed_values() {
        let ingress = IngressConfig {
            rate_limit_per_sec: 10,
            rate_limit_burst: 0,
            client_ip_header: "bad header".to_string(),
            cors_allowed_origins: vec![
                "https://demo.example".to_string(),
                "https://demo.example/".to_string(),
                "demo.example".to_string(),
            ],
            ..IngressConfig::default()
        };
        let errors = ingress.validation_errors();
        assert_eq!(errors.len(), 4, "{errors:?}");
        assert!(errors.iter().any(|e| e.contains("rate_limit_burst")));
        assert!(errors.iter().any(|e| e.contains("client_ip_header")));
        assert!(errors
            .iter()
            .any(|e| e.contains("\"https://demo.example/\"")));
        assert!(errors.iter().any(|e| e.contains("\"demo.example\"")));
    }

    #[test]
    fn a_syntax_error_does_not_show_the_line() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nox.toml");
        std::fs::write(&path, "p2p_port = 1\nrouting_private_key = \"5ec2e7\n").expect("write");
        let error = NoxConfig::load(path.to_str().expect("utf-8 path"))
            .expect_err("syntax error")
            .to_string();
        assert!(!error.contains("5ec2e7"), "{error}");
        assert!(error.contains("line 2"), "{error}");
    }

    #[test]
    fn ingress_policy_is_optional_in_config_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nox.toml");
        std::fs::write(&path, "benchmark_mode = true\n").expect("write config");
        let config = NoxConfig::load(path.to_str().expect("utf-8 path")).expect("load");
        assert_eq!(
            config.ingress.rate_limit_burst,
            DEFAULT_INGRESS_RATE_LIMIT_BURST
        );

        std::fs::write(
            &path,
            "benchmark_mode = true\n[ingress]\ncors_allowed_origins = [\"https://demo.example\"]\n",
        )
        .expect("write config");
        let config = NoxConfig::load(path.to_str().expect("utf-8 path")).expect("load");
        assert_eq!(
            config.ingress.cors_allowed_origins,
            vec!["https://demo.example".to_string()]
        );
        assert_eq!(
            config.ingress.rate_limit_per_sec,
            DEFAULT_INGRESS_RATE_LIMIT_PER_SEC
        );
    }

    #[test]
    fn test_config_validate_accepts_valid_addresses() {
        let mut config = NoxConfig::default();
        config.benchmark_mode = true;
        let errors = config.validate().err().unwrap_or_default();
        assert!(!errors
            .iter()
            .any(|e| e.contains("not a valid Ethereum address")));
        if cfg!(feature = "dev-node") {
            assert!(errors.is_empty(), "{errors:?}");
        }
    }

    #[test]
    fn benchmark_mode_is_honoured_only_with_dev_node() {
        let mut config = NoxConfig::default();
        assert!(!config.benchmark_mode_active());
        config.benchmark_mode = true;
        let errors = config.validate().err().unwrap_or_default();
        let refused = errors.iter().any(|e| e == BENCHMARK_MODE_REQUIRES_DEV_NODE);
        if cfg!(feature = "dev-node") {
            assert!(config.benchmark_mode_active());
            assert!(!refused, "{errors:?}");
        } else {
            assert!(!config.benchmark_mode_active());
            assert!(refused, "{errors:?}");
            // Production checks still run, so the operator sees every problem at once.
            assert!(errors.iter().any(|e| e.contains("routing_private_key")));
            assert!(errors.iter().any(|e| e.contains("chain_id")));
        }
        assert!(BENCHMARK_MODE_REQUIRES_DEV_NODE.contains("benchmark_mode = false"));
        assert!(BENCHMARK_MODE_REQUIRES_DEV_NODE.contains("--features dev-node"));
    }

    #[test]
    fn test_config_validate_production_rejects_defaults() {
        let config = NoxConfig::default();
        let result = config.validate();
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains("routing_private_key")),
            "Should reject empty routing_private_key in production"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("registry_contract_address") && e.contains("zero")),
            "Should reject zero registry address in production"
        );
        assert!(
            errors.iter().any(|e| e.contains("chain_id")),
            "Should reject zero chain_id in production"
        );
    }

    #[test]
    fn test_config_validate_production_accepts_valid_config() {
        let mut config = NoxConfig::default();
        config.routing_private_key = "aa".repeat(32);
        config.eth_wallet_private_key = "bb".repeat(32);
        config.registry_contract_address = "0x1234567890abcdef1234567890abcdef12345678".to_string();
        config.nox_reward_pool_address = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();
        config.nox_entry_point_address = "0x1111111111111111111111111111111111111111".to_string();
        config.native_asset_price_id = "avalanche-2".to_string();
        config.chain_id = 1;
        configure_quote_policy(&mut config);
        let result = config.validate();
        assert!(
            result.is_ok(),
            "Valid production config should pass: {:?}",
            result
        );
    }

    #[test]
    fn mixing_delay_and_cover_rates_have_safe_limits() {
        let errors = |delay: f64, loops: f64, drops: f64, bench: bool| {
            let relayer = RelayerConfig {
                mix_delay_ms: delay,
                cover_traffic_rate: loops,
                drop_traffic_rate: drops,
                ..RelayerConfig::default()
            };
            relayer.mixing_errors(bench).len()
        };
        for delay in [1.0, 25.0, 40.0, 500.0, 10_000.0] {
            assert_eq!(errors(delay, 0.1, 0.1, false), 0, "{delay} ms");
        }
        for delay in [0.0, -1.0, 0.5, 10_001.0, f64::NAN, f64::INFINITY] {
            assert_eq!(errors(delay, 0.1, 0.1, false), 1, "{delay} ms");
        }
        assert_eq!(
            errors(0.0, 0.0, 0.0, true),
            0,
            "benchmarks may turn mixing off"
        );
        assert_eq!(errors(f64::NAN, 0.0, 0.0, true), 1);
        for rate in [-0.1, 1e-300, 50.1, f64::NAN, f64::INFINITY] {
            assert_eq!(errors(25.0, rate, rate, false), 2, "{rate} a second");
        }
        assert_eq!(errors(25.0, 0.0, 50.0, false), 0);

        let mut config = NoxConfig::default();
        config.relayer.mix_delay_ms = 0.0;
        let refused = config.validate().unwrap_err();
        assert!(refused.iter().any(|e| e.contains("relayer.mix_delay_ms")));
    }

    #[test]
    fn passthrough_wire_ids_require_benchmark_mode() {
        let mut config = NoxConfig::default();
        assert_eq!(config.relayer.wire_ids, WireIdMode::PerHop);
        config.relayer.wire_ids = WireIdMode::Passthrough;
        config.benchmark_mode = false;
        let errors = config.validate().unwrap_err();
        assert!(errors.iter().any(|e| e.contains("wire_ids")));

        config.benchmark_mode = true;
        let errors = config.validate().err().unwrap_or_default();
        assert_eq!(
            errors.iter().any(|e| e.contains("wire_ids")),
            !cfg!(feature = "dev-node"),
            "passthrough needs benchmark_mode in a dev-node build: {errors:?}"
        );
    }

    #[test]
    fn surb_formats_default_and_parse() {
        assert_eq!(RelayerConfig::default().surb_formats, SurbFormats::Both);
        assert!(SurbFormats::Both.v2_enabled());
        assert!(!SurbFormats::V1.v2_enabled());
        let parsed: SurbFormats = serde_json::from_str("\"v1\"").expect("parse");
        assert_eq!(parsed, SurbFormats::V1);
    }

    #[test]
    fn wire_ids_parse_from_toml() {
        let relayer: RelayerConfig = config::Config::builder()
            .add_source(config::File::from_str(
                "queue_size = 1\nworker_count = 1\nreplay_window = 1\nbloom_capacity = 1\n\
             mix_delay_ms = 0.0\ncover_traffic_rate = 0.0\ndrop_traffic_rate = 0.0\n\
             wire_ids = \"passthrough\"\n[fragmentation]\nmax_pending_bytes = 1\n\
             max_concurrent_messages = 1\ntimeout_seconds = 1\nprune_interval_seconds = 1\n",
                config::FileFormat::Toml,
            ))
            .build()
            .and_then(config::Config::try_deserialize)
            .expect("parse");
        assert_eq!(relayer.wire_ids, WireIdMode::Passthrough);
    }

    #[test]
    fn test_config_validate_rejects_zero_worker_count() {
        let mut config = NoxConfig::default();
        config.benchmark_mode = true;
        config.relayer.worker_count = 0;
        let result = config.validate();
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.contains("worker_count")));
    }

    #[test]
    fn test_config_validate_rejects_zero_block_poll_interval() {
        let mut config = NoxConfig::default();
        config.benchmark_mode = false;
        config.block_poll_interval_secs = 0;
        let result = config.validate();
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors
            .iter()
            .any(|e| e.contains("block_poll_interval_secs")));
    }

    #[test]
    fn test_config_validate_relay_role_skips_wallet_check() {
        let mut config = NoxConfig::default();
        config.routing_private_key = "aa".repeat(32);
        config.registry_contract_address = "0x1234567890abcdef1234567890abcdef12345678".to_string();
        config.chain_id = 1;
        config.node_role = NodeRole::Relay;
        let result = config.validate();
        assert!(
            result.is_ok(),
            "Relay role should not require exit-only fields: {:?}",
            result
        );
    }

    #[test]
    fn oracle_freshness_and_economics_boundaries_are_enforced() {
        let mut config = NoxConfig::default();
        config.benchmark_mode = false;
        config.node_role = NodeRole::Exit;
        config.routing_private_key = "aa".repeat(32);
        config.eth_wallet_private_key = "bb".repeat(32);
        config.registry_contract_address = "0x1234567890abcdef1234567890abcdef12345678".to_string();
        config.nox_reward_pool_address = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();
        config.nox_entry_point_address = "0x1111111111111111111111111111111111111111".to_string();
        config.chain_id = 1;
        config.native_asset_price_id = "avalanche-2".to_string();
        configure_quote_policy(&mut config);
        assert!(config.validate().is_ok());

        config.oracle_cache_ttl_secs = config.oracle_max_observation_age_secs + 1;
        assert!(config
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| error.contains("oracle_cache_ttl_secs")));
        config.oracle_cache_ttl_secs = DEFAULT_ORACLE_CACHE_TTL_SECS;
        config.oracle_max_future_skew_secs = MAX_ORACLE_FUTURE_SKEW_SECS + 1;
        assert!(config
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| error.contains("oracle_max_future_skew_secs")));
        config.oracle_max_future_skew_secs = DEFAULT_ORACLE_MAX_FUTURE_SKEW_SECS;
        config.gas_limit_buffer_bps = MAX_BUFFER_BPS + 1;
        assert!(config
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| error.contains("gas_limit_buffer_bps")));
    }

    #[test]
    fn percent_to_basis_points_is_exact() {
        let mut config = NoxConfig::default();
        config.min_profit_margin_percent = 10;
        assert_eq!(config.min_profit_margin_bps().unwrap(), 1_000);
    }

    #[test]
    fn rpc_total_gas_cost_mode_is_the_only_accepted_spelling() {
        assert_eq!(
            serde_json::from_str::<ChainDataFeeMode>(r#""rpc_gas_estimate_includes_data_fee""#,)
                .unwrap(),
            ChainDataFeeMode::RpcGasEstimateIncludesDataFee,
        );
        assert!(serde_json::from_str::<ChainDataFeeMode>(r#""zero""#).is_err());
    }

    #[test]
    fn exit_requires_a_nonzero_entry_point() {
        let mut config = NoxConfig::default();
        config.node_role = NodeRole::Exit;
        config.nox_entry_point_address = "0x0000000000000000000000000000000000000000".to_string();
        assert!(config
            .validate()
            .unwrap_err()
            .iter()
            .any(|error| error.contains("nox_entry_point_address")));
    }

    #[test]
    fn quote_policy_rejects_duplicate_adapters_and_fee_assets() {
        let mut config = NoxConfig::default();
        config.node_role = NodeRole::Exit;
        configure_quote_policy(&mut config);
        let duplicate_asset = config.payment_adapters[0].fee_assets[0].clone();
        config.payment_adapters[0].fee_assets.push(duplicate_asset);
        let duplicate_adapter = config.payment_adapters[0].clone();
        config.payment_adapters.push(duplicate_adapter);
        let errors = config.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.contains("addresses must be unique")));
        assert!(errors
            .iter()
            .any(|error| error.contains("fee assets must be unique")));
    }

    #[test]
    fn exit_quote_assets_require_explicit_unambiguous_token_metadata() {
        let mut config = NoxConfig::default();
        config.node_role = NodeRole::Exit;
        configure_quote_policy(&mut config);

        config.tokens.clear();
        let errors = config.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.contains("tokens must contain")));

        configure_quote_policy(&mut config);
        config.tokens.push(config.tokens[0].clone());
        let errors = config.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.contains("token addresses must be unique")));

        configure_quote_policy(&mut config);
        config.tokens[0].price_id.clear();
        config.tokens[0].symbol.clear();
        config.tokens[0].decimals = MAX_NATIVE_ASSET_DECIMALS + 1;
        let errors = config.validate().unwrap_err();
        assert!(errors.iter().any(|error| error.contains("token symbol")));
        assert!(errors.iter().any(|error| error.contains("token price_id")));
        assert!(errors.iter().any(|error| error.contains("token decimals")));

        configure_quote_policy(&mut config);
        config.payment_adapters[0].fee_assets[0] =
            "0x4444444444444444444444444444444444444444".to_string();
        let errors = config.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.contains("missing token metadata")));
    }

    #[test]
    fn storage_and_replenishment_defaults_validate() {
        assert!(StorageConfig::default().validation_errors().is_empty());
        assert!(ReplenishmentConfig::default()
            .validation_errors()
            .is_empty());
    }

    #[test]
    fn storage_and_replenishment_zero_limits_are_rejected() {
        let storage = StorageConfig {
            maintenance_interval_secs: 0,
            maintenance_batch_limit: 0,
            ..StorageConfig::default()
        };
        assert_eq!(storage.validation_errors().len(), 2);
        let replenishment = ReplenishmentConfig {
            max_pending_responses: 0,
            max_surbs_per_request: 0,
            entry_ttl_secs: 0,
            ..ReplenishmentConfig::default()
        };
        assert_eq!(replenishment.validation_errors().len(), 3);

        let mut config = NoxConfig::default();
        config.storage.maintenance_interval_secs = 0;
        let errors = config.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.contains("storage.maintenance_interval_secs")));
    }

    #[test]
    fn sled_compaction_key_is_rejected_with_its_replacement() {
        let parsed: StorageConfig = Config::builder()
            .add_source(config::File::from_str(
                "compact_on_start_blob_bytes = 268435456",
                config::FileFormat::Toml,
            ))
            .build()
            .and_then(Config::try_deserialize)
            .expect("storage section");
        let errors = parsed.validation_errors();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("compact_on_start_fragmented_bytes"));
    }

    #[test]
    fn storage_section_is_optional_and_overridable_from_toml() {
        let parsed: StorageConfig = Config::builder()
            .add_source(config::File::from_str(
                "terminal_transaction_retention_secs = 60",
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(parsed.terminal_transaction_retention_secs, 60);
        assert_eq!(
            parsed.maintenance_interval_secs,
            DEFAULT_STORAGE_MAINTENANCE_INTERVAL_SECS
        );
    }

    #[test]
    fn chain_rpc_defaults_overrides_and_zero_values() {
        let defaults = ChainRpcConfig::default();
        assert!(defaults.validation_errors().is_empty());
        assert_eq!(
            defaults.operator_limits(),
            nox_core::chain_rpc::ChainRpcLimits::default()
        );
        assert_eq!(
            defaults.client_url_limits().max_response_bytes,
            DEFAULT_CHAIN_RPC_CLIENT_URL_MAX_RESPONSE_BYTES
        );

        let parsed: ChainRpcConfig = Config::builder()
            .add_source(config::File::from_str(
                "request_timeout_secs = 5\nclient_url_max_response_bytes = 65536",
                config::FileFormat::Toml,
            ))
            .build()
            .and_then(Config::try_deserialize)
            .expect("chain_rpc section");
        assert_eq!(
            parsed.client_url_limits().request_timeout,
            std::time::Duration::from_secs(5)
        );
        assert_eq!(parsed.client_url_limits().max_response_bytes, 65536);
        assert_eq!(
            parsed.max_response_bytes,
            nox_core::chain_rpc::DEFAULT_MAX_RESPONSE_BYTES
        );

        let zero = ChainRpcConfig {
            request_timeout_secs: 0,
            max_response_bytes: 0,
            client_url_max_response_bytes: 0,
        };
        assert_eq!(zero.validation_errors().len(), 3);
        let mut config = NoxConfig::default();
        config.chain_rpc.request_timeout_secs = 0;
        let errors = config.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.contains("chain_rpc.request_timeout_secs")));
    }

    #[test]
    fn tunnel_config_validation() {
        assert!(TunnelConfig::default().validation_errors().is_empty());
        let cases: [(TunnelConfig, &str); 9] = [
            (
                TunnelConfig {
                    session_max_secs: MAX_TUNNEL_SESSION_SECS + 1,
                    ..TunnelConfig::default()
                },
                "tunnel.session_max_secs (86401) is above 86400",
            ),
            (
                TunnelConfig {
                    flush_max_ms: 40_000,
                    ..TunnelConfig::default()
                },
                "tunnel.flush_max_ms (40000) is above tunnel.max_hold_ms",
            ),
            (
                TunnelConfig {
                    max_sessions: 0,
                    ..TunnelConfig::default()
                },
                "tunnel.max_sessions is 0",
            ),
            (
                TunnelConfig {
                    min_hold_ms: 40_000,
                    ..TunnelConfig::default()
                },
                "tunnel.min_hold_ms (40000) is above tunnel.max_hold_ms",
            ),
            (
                TunnelConfig {
                    flush_idle_ms: 30,
                    ..TunnelConfig::default()
                },
                "tunnel.flush_idle_ms (30) is above tunnel.flush_max_ms",
            ),
            (
                TunnelConfig {
                    max_window_bytes: 256 * 1024,
                    ..TunnelConfig::default()
                },
                "tunnel.max_window_bytes (262144) is below",
            ),
            (
                TunnelConfig {
                    max_total_buffered_bytes: 1024,
                    ..TunnelConfig::default()
                },
                "tunnel.max_total_buffered_bytes (1024) is below",
            ),
            (
                TunnelConfig {
                    allowed_ports: Vec::new(),
                    ..TunnelConfig::default()
                },
                "tunnel.allowed_ports is empty",
            ),
            (
                TunnelConfig {
                    allowed_ports: vec![443, 0],
                    ..TunnelConfig::default()
                },
                "tunnel.allowed_ports contains port 0",
            ),
        ];
        for (tunnel, expected) in cases {
            let errors = tunnel.validation_errors();
            assert!(
                errors.iter().any(|error| error.starts_with(expected)),
                "{expected}: {errors:?}"
            );
        }

        let mut config = NoxConfig::default();
        config.exit_workers.tunnel_concurrency = 0;
        config.tunnel.session_queue = 0;
        let errors = config.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.contains("exit_workers.tunnel_concurrency")));
        assert!(errors
            .iter()
            .any(|error| error.contains("tunnel.session_queue")));
    }

    #[test]
    fn exit_limits_defaults_and_validation() {
        let defaults = ExitLimitsConfig::default();
        assert!(defaults.validation_errors().is_empty());
        let parsed: ExitLimitsConfig =
            serde_json::from_str(r#"{"destination_per_sec": 5}"#).expect("parses");
        assert_eq!(parsed.destination_per_sec, 5);
        assert_eq!(parsed.destination_burst, DEFAULT_EXIT_DESTINATION_BURST);

        let disabled = ExitLimitsConfig {
            destination_per_sec: 0,
            destination_burst: 0,
            destination_concurrency: 0,
            credential_per_min: 0,
            credential_burst: 0,
            max_tracked: 0,
        };
        assert!(disabled.validation_errors().is_empty());

        let errors = ExitLimitsConfig {
            destination_burst: 0,
            credential_burst: 0,
            max_tracked: 0,
            ..ExitLimitsConfig::default()
        }
        .validation_errors();
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors[0].starts_with("exit_limits.destination_burst must be at least 1"));
        assert!(errors[1].starts_with("exit_limits.credential_burst must be at least 1"));
        assert!(errors[2].starts_with("exit_limits.max_tracked must be at least 1"));

        let mut config = NoxConfig::default();
        config.exit_limits.destination_burst = 0;
        let errors = config.validate().unwrap_err();
        assert!(errors
            .iter()
            .any(|error| error.contains("exit_limits.destination_burst")));
    }
}
