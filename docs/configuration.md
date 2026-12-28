# Configuration

Config loads in order: struct defaults → TOML file → environment variables. Later values win.

```bash
cargo run --release -- --config config.toml
```

## Top-level fields

| Field | Type | Default | Description |
|---|---|---|---|
| `eth_rpc_url` | `String` | `"http://127.0.0.1:8545"` | Ethereum JSON-RPC endpoint |
| `oracle_url` | `String` | `"http://127.0.0.1:3000"` | Price oracle HTTP URL |
| `chain_id` | `u64` | `0` | Ethereum chain ID (non-zero in production) |
| `node_role` | `"relay"` / `"exit"` / `"full"` | `"full"` | Node operating mode |
| `p2p_port` | `u16` | `9000` | libp2p listening port |
| `p2p_listen_addr` | `String` | `"0.0.0.0"` | P2P bind address |
| `db_path` | `String` | `"./data/nox_db"` | Sled database directory |
| `metrics_port` | `u16` | `9090` | Prometheus metrics port |
| `ingress_port` | `u16` | `0` (disabled) | HTTP packet injection port |
| `topology_api_port` | `u16` | `0` (disabled) | Public topology API port |
| `min_pow_difficulty` | `u32` | `3` | PoW difficulty for incoming packets (0-63) |
| `min_profit_margin_percent` | `u64` | `10` | TX profitability threshold (%) |
| `min_gas_balance` | `String` | `"10000000000000000"` | Min ETH balance in wei (0.01 ETH) |
| `native_asset_price_id` | `String` | empty | Oracle asset ID for the chain gas token |
| `native_asset_decimals` | `u8` | `18` | Chain gas-token decimals |
| `chain_data_fee_mode` | enum | `rpc_gas_estimate_includes_data_fee` | Treat RPC gas estimate as total chain gas |
| `gas_limit_buffer_bps` | `u32` | `2000` | Gas-limit reservation buffer |
| `initial_fee_buffer_bps` | `u32` | `2000` | Initial gas-price buffer |
| `replacement_step_bps` | `u32` | `2000` | Capped replacement increase |
| `quote_ttl_secs` | `u64` | `0` | Signed quote lifetime; required for Exit/Full |
| `quote_network_fee_bps` | `u32` | `0` | Network reward share of exit fee |
| `quote_maximum_transaction_gas` | `u64` | `0` | Operator ceiling for caller gas reservations |
| `quote_max_outstanding` | `u32` | `0` | Durable outstanding quote capacity |
| `quote_max_pending_sponsored_gas` | `u64` | `0` | Aggregate sponsored-gas reservation limit |
| `quote_rolling_loss_limit_native` | `String` | `"0"` | Rolling unreimbursed gas-loss ceiling |
| `quote_rolling_loss_window_secs` | `u64` | `0` | Rolling loss window |
| `benchmark_mode` | `bool` | `false` | Simulation and benchmark harnesses: skips production validations and enables the benchmark admin endpoint. Accepted by builds with the `dev-node` feature; production builds require `false` |
| `bootstrap_topology_urls` | `Vec<String>` | `[]` | Seed node URLs |

### Contract addresses

| Field | Required for |
|---|---|
| `registry_contract_address` | All roles (production) |
| `nox_entry_point_address` | Exit/Full |
| `nox_reward_pool_address` | Exit/Full |

### Sensitive fields

Excluded from logs and serialization, zeroized on drop:

| Field | Type | Required for |
|---|---|---|
| `routing_private_key` | X25519 hex | All roles (production) |
| `p2p_private_key` | Ed25519 hex | Optional (auto-generated if empty) |
| `eth_wallet_private_key` | Secp256k1 hex | Exit/Full |

### `[[payment_adapters]]` and `[[tokens]]`

Exit and Full nodes require an explicit adapter allowlist and token metadata. Each adapter declares its address,
allowed fee assets, and maximum payment gas. Every allowed fee asset must have exactly one `[[tokens]]` entry
with a nonzero address, symbol, decimals, and oracle price ID. Production nodes do not inherit mainnet token
addresses. Measure each enabled adapter's complete transaction under production-equivalent conditions, apply the
configured gas buffer, and set quote and aggregate pending-gas ceilings above that measured bound.

## Nested configuration

### Registry reconciliation

| Field | Default | Description |
|---|---|---|
| `topology_reconcile_interval_secs` | `300` | How often every member is re-read from the registry and the node set is checked against `topologyFingerprint()` and `relayerCount()`. 0 disables it, which also keeps P2P admission permissive |
| `chain_cursor_persist_interval_secs` | `60` | Minimum time between writes of the chain observer's scan cursor; the cursor is also written on graceful shutdown. After a crash the observer re-scans up to this much history, and registry events are safe to replay. 0 writes it after every scanned range |

### `[network]`

| Field | Default | Description |
|---|---|---|
| `max_connections` | `1000` | Max total connections |
| `max_connections_per_peer` | `2` | Max per peer |
| `ping_interval_secs` | `15` | Heartbeat interval |
| `session_ttl_secs` | `86400` | Session ticket lifetime |
| `peer_admission` | `"enforce"` | `enforce`, `monitor` or `off`. Enforce refuses peers outside the registry, and banned or over-limit addresses, once membership is verified on-chain and the grace period has passed |
| `peer_admission_grace_secs` | `120` | Delay after startup before enforcement, and how long a link to a peer that left the registry is kept |
| `topology_liveness_window_secs` | `60` | A member is reported online in `/topology` if it answered on P2P within this window |
| `tcp_nodelay` | `true` | Sets `TCP_NODELAY` on P2P connections, so each Sphinx packet is sent at once instead of waiting on Nagle's algorithm and the peer's delayed ACK |
| `max_concurrent_streams` | `256` | Inbound packet streams served at once per connection. libp2p drops streams above this without telling the sender; nodes before v0.4.0-rc.9 send a whole reply at once, so this absorbs one reply burst from them |
| `max_packets_in_flight_per_peer` | `48` | Packet requests kept open to one peer. Later packets wait in order until earlier ones are answered, so a many-fragment reply never exceeds the next hop's stream limit (100 on rc.8 and earlier) |
| `max_queued_packets_per_peer` | `512` | Packets held per peer while the in-flight limit is reached (16 MiB of Sphinx packets); more are dropped and counted in `nox_p2p_outbound_dropped{reason="queue_full"}` |

### `[network.rate_limit]`

Registered nodes have a limit of their own. Packets above it are dropped one by one, and the link stays open. Every
other peer is in one of three reputation tiers: Unknown, Trusted, Penalized.

| Field | Default | Description |
|---|---|---|
| `burst_member` / `rate_member` | 1000 / 1000 | Registered nodes. A 6 MB reply crosses a link as a burst of about 250 packets |
| `burst_unknown` / `rate_unknown` | 50 / 100 | Unknown peers |
| `burst_trusted` / `rate_trusted` | 100 / 200 | Trusted peers |
| `burst_penalized` / `rate_penalized` | 10 / 25 | Penalized peers |
| `violations_before_disconnect` | `5` | Strikes before disconnect |
| `trust_promotion_time_secs` | `3600` | Time to promote to trusted |
| `inactive_peer_ttl_secs` | `600` | Idle time before a peer's limiter state is dropped; peers with recent violations keep it |

### `[network.connection_filter]`

| Field | Default | Description |
|---|---|---|
| `max_per_subnet` | `50` | Max connections per /24 subnet |

### `[relayer]`

| Field | Default | Description |
|---|---|---|
| `queue_size` | `10000` | Pipeline channel capacity |
| `worker_count` | `num_cpus` | Sphinx peeling workers |
| `replay_window` | `3600` | Replay filter rotation window (seconds) |
| `bloom_capacity` | `100000` | Sets the size the replay filter starts with, enough for half this many packets per window. It grows by itself on a busier node, by about 4 to 10 bytes per packet |
| `bloom_persist_interval_secs` | `60` | How often the replay filter is written to disk while it changes (also written on rotation and graceful shutdown; `0` = only those) |
| `mix_delay_ms` | `500.0` | Average Poisson delay per hop (ms), 1 to 10000; 0 needs `benchmark_mode`. The Hisoka testnet fleet runs `40.0`, the value in the run-nox templates; benchmarks and the paper also use evaluation settings such as 100 |
| `cover_traffic_rate` | `0.05` | Loop cover packets/sec: 0, or up to 50 |
| `drop_traffic_rate` | `0.05` | Drop cover packets/sec: 0, or up to 50 |
| `cover_loop_timeout_secs` | `60` | A loop cover packet not back within this time counts as lost |
| `wire_ids` | `"per_hop"` | Packet identifiers sent to the next hop: `"per_hop"` (fresh at every hop, replies keep only their `reply-0-{surb_id}` handle) or `"passthrough"` (unchanged across hops, benchmark harnesses only; requires `benchmark_mode = true`). Env: `NOX__RELAYER__WIRE_IDS` |
| `surb_formats` | `"both"` | SURB reply formats handled: `"both"` (format 1 and format 2, advertises `surb_v2`) or `"v1"` (format 2 off; flags ignored, format 2 SURBs answered in format 1). Env: `NOX__RELAYER__SURB_FORMATS` |

### `[relayer.fragmentation]`

| Field | Default | Description |
|---|---|---|
| `max_pending_bytes` | `314572800` | Max reassembly buffer (300 MiB). When it is full, idle messages make room first, then those with the fewest bytes |
| `max_concurrent_messages` | `1000` | Simultaneous reassemblies |
| `timeout_seconds` | `300` | Incomplete message timeout |

### `[http]` (exit node)

| Field | Default | Description |
|---|---|---|
| `allowed_domains` | `null` (open) | Domain allowlist |
| `allow_private_ips` | `false` | **Never enable in production** |
| `request_timeout_secs` | `10` | Proxy timeout |
| `silence_timeout_secs` | `10` | Longest silence of an upstream: until its response headers, and between two parts of the body |
| `max_response_bytes` | `1048576` | Max response (1 MB) |
| `max_buffered_bytes` | `134217728` | Reply bytes held at once across all requests, beyond the first 256 KiB of each (128 MiB). Requests above it get a "busy" answer. At least `max_response_bytes` is allowed |
| `pool_idle_timeout_secs` | `600` | How long an idle upstream connection stays pooled |
| `http2_keep_alive_interval_secs` | `30` | HTTP/2 PING interval on upstream connections, also while idle (0 = off) |
| `warm_interval_secs` | `60` | How often recently used upstream origins get a `HEAD /` to keep their connection warm (0 = off) |
| `warm_recent_secs` | `600` | An origin counts as recently used this long after its last request |
| `max_cached_hosts` | `256` | Upstream origins that keep a pinned client (least recently used out first) |

Each upstream origin gets a client pinned to the addresses its host resolves
to. Every address must pass the SSRF check; the client is reused while the
host keeps resolving to addresses it was pinned to.

### `[chain_rpc]`

Limits for every JSON-RPC client the node opens: the operator's `eth_rpc_url` (chain observer, registry sync,
paid execution, the exit's RPC proxy) and the RPC and broadcast URLs that clients name at an exit.

| Field | Default | Description |
|---|---|---|
| `request_timeout_secs` | `30` | Whole-request timeout of a chain RPC call, from connect until the last reply byte. A call over it fails as a timeout |
| `max_response_bytes` | `16777216` | Largest reply read from `eth_rpc_url` (16 MiB) |
| `client_url_max_response_bytes` | `4194304` | Largest reply read from an RPC or broadcast URL named by a client (4 MiB) |

Reply bodies are read in chunks and reading stops at the limit. A client whose URL hits a limit gets
`upstream RPC reply exceeds the exit's size limit` or `upstream RPC request timed out`. All three values must be at
least 1. The 15 s proxy timeouts of the exit's RPC and broadcast services still apply on top.

### `[ingress]`

| Field | Default | Description |
|---|---|---|
| `rate_limit_per_sec` / `rate_limit_burst` | 100 / 400 | Token bucket per client IP on `ingress_port` (0 turns the limit off) |
| `client_ip_header` | `""` | Header naming the client IP for loopback connections (nox-kps sends `x-real-ip`) |
| `cors_allowed_origins` | `[]` | Browser origins allowed by CORS; empty allows any |
| `claim_retain_grace_ms` | `20000` | How long a reply returned by a retaining claim stays re-claimable after its first claim (claim protocol v2, [claim-api.md](claim-api.md)) |
| `claim_wait_max_ms` | `20000` | Longest claim long-poll honoured; 0 answers claims at once |
| `claim_wait_max_concurrent` | `256` | Claims that may long-poll at once |
| `ws_max_subscriptions` | `65536` | Reply IDs one WebSocket connection may subscribe to; further IDs are ignored. One message may have 512 KiB, about 15,000 IDs |
| `push_max_connections` | `1024` | WebSocket and event stream connections open at once. A new one gets the place of the longest idle; when all wait for replies it gets 503 |
| `push_max_connections_per_client` | `32` | The same, from one client address |
| `max_steady_clients` | `64` | Clients in hidden mode served at once, a quarter of them for one address, at about 88 KB/s each, used or not. 0 turns it off; at most 10000 |

### `[exit_workers]` (exit node)

Decoded exit payloads go to one of six lanes, each with its own bounded queue and
concurrency limit. A full lane turns new payloads away and counts them in
`nox_exit_payloads_dropped_total{lane,reason}`; the other lanes keep running. HTTP, RPC and broadcast
requests that are turned away, or that waited more than 10 s in the queue, get a "busy" answer.

| Field | Default | Lane |
|---|---|---|
| `paid_concurrency` | `4` | Paid transaction submissions |
| `quote_concurrency` | `8` | Paid quote requests |
| `proxy_concurrency` | `32` | HTTP and RPC |
| `broadcast_concurrency` | `8` | Signed-transaction broadcasts; at most half of them to one destination |
| `control_concurrency` | `16` | Echo and cover traffic |
| `tunnel_concurrency` | `64` | TLS tunnel requests (checked, then handed to the tunnel's own task) |
| `queue_capacity` | `256` | Payloads waiting per lane |
| `held_capacity` | `512` | Requests of hidden mode clients waiting for their start, 64 MB in all at most. 0 turns them away |

### `[exit_replenishment]` (exit node)

A large response that runs out of SURBs waits at the exit until the client sends more
(`ReplenishSurbs`), and SURBs that arrive first are kept for it. Both stores are filled by
anonymous clients, so each is capped; at a cap the oldest entry is dropped, responses with only
parity left first.

| Field | Default | Description |
|---|---|---|
| `max_pending_responses` | `1000` | Partial responses waiting for SURBs |
| `max_pending_bytes` | `134217728` | Undelivered response bytes across them (128 MiB) |
| `max_surb_requests` | `100` | Requests with early SURBs kept |
| `max_surbs_per_request` | `512` | SURBs kept per request |
| `entry_ttl_secs` | `300` | Seconds an unused entry is kept |

### `[tunnel]` (exit node)

End-to-end TLS tunnels (`ServiceRequest::TunnelV1`): the client runs TLS and the
exit relays TLS records between it and one upstream host. Destinations follow
`[http].allowed_domains` (matched against the TLS server name) and
`allow_private_ips`. With `enabled = true` the exit lists `tunnel_v1` in its
`/metrics/json` capabilities. See [tunnel.md](tunnel.md).

| Field | Default | Description |
|---|---|---|
| `enabled` | `false` | Accept tunnels and advertise `tunnel_v1` |
| `allowed_ports` | `[443]` | Upstream ports a tunnel may reach |
| `max_sessions` | `4096` | Open tunnels; when full, the longest-idle tunnel with nothing in flight makes room, or else the one whose upstream has been silent longest past `stall_evict_ms`. Each holds one socket |
| `opens_per_sec` / `opens_burst` | 50 / 200 | Token bucket for tunnel opens across the exit |
| `connect_timeout_ms` | `5000` | DNS lookup and connect together, across the resolved addresses |
| `min_hold_ms` / `max_hold_ms` | 1000 / 30000 | Clamp for how long the exit holds an exchange's SURBs |
| `flush_idle_ms` / `flush_max_ms` | 3 / 25 | A part that is not full goes out after this much upstream silence, or this long after its first byte (`flush_max_ms` at most `max_hold_ms`) |
| `session_idle_secs` | `60` | A tunnel with no client request for this long closes |
| `closed_linger_ms` | `15000` | Once the upstream closed, a tunnel with no client request for this long closes (time for copies that fetch the last parts or resend lost ones) |
| `stall_evict_ms` | `10000` | When the exit needs room, a tunnel holding SURBs may close once its upstream has sent nothing for this long |
| `session_max_secs` | `600` | A tunnel closes this long after it opened; its ID is refused for the same time (at most 86400) |
| `max_session_bytes` | `67108864` | Bytes per tunnel, both directions (64 MiB) |
| `max_window_bytes` | `1048576` | Downstream bytes kept per tunnel until acknowledged; at least `max_surbs_per_exchange` × 30656 |
| `max_total_buffered_bytes` | `134217728` | Downstream bytes kept across all tunnels (128 MiB); at least `max_window_bytes`. When reached, idle tunnels holding bytes close, and each tunnel with an exchange in flight may still hold a fair share |
| `max_write_bytes` | `4259840` | Largest write in one request. A tunnel takes its next write once the upstream has read the previous one |
| `max_surbs_per_exchange` | `32` | SURBs used from one request |
| `session_queue` | `8` | Requests waiting per tunnel |

### `[exit_limits]` (exit node)

Rate limits per destination host and per payment credential, on top of the exit-wide limits above. One
per-destination limit covers HTTP proxy requests, tunnel opens, and RPC and broadcast requests to a URL the
client names (the exit's own provider is limited by its own rate). A request counts against it only after it
passes the destination checks (the domain list and the address check after DNS), so a refused request spends no
token. The per-credential limit covers paid quote requests and keys on the payment adapter and payment id,
before any RPC, price or signing work. Keys are held only as a keyed hash; refusals are counted in
`nox_exit_rate_limited_total{scope,service}`, and neither hosts nor credentials appear in logs or labels. A
refused request gets an error reply with the limit and a retry time (`429` on the HTTP proxy, `RateLimited` on
tunnels, `QuoteCapacityExceeded` marked retryable on quotes).

| Field | Default | Description |
|---|---|---|
| `destination_per_sec` / `destination_burst` | 20 / 200 | Token bucket per destination host. 0 disables it |
| `destination_concurrency` | `8` | HTTP and RPC proxy requests in flight to one destination host, twice as many to one address. Up to eight times as many wait in line for a host, 128 in all, without taking a place from other hosts. A request that finds the line full, or no place within 10 s, gets a "busy" answer. 0 disables the limit |
| `credential_per_min` / `credential_burst` | 12 / 12 | Token bucket per payment credential for paid quotes. 0 disables it |
| `max_tracked` | `65536` | Keys held per limit. A key whose bucket has refilled is dropped (`nox_exit_rate_limit_tracked{scope}`); when the table is full of keys still refilling, a new key passes untracked and is counted in `nox_exit_rate_limit_untracked_total{scope}` |

### `[storage]`

The node database is one redb file, `<db_path>/nox.redb`. A `db_path` that still holds a
sled database (rc.12 and earlier) is refused at startup with the next step: start rc.13 or rc.14
once on that `db_path` to import it. Those releases keep the sled files in
`<db_path>/sled-backup-<unix>/`; delete that directory once the node runs well.

A maintenance pass runs at startup and then every `maintenance_interval_secs`. It slims and
deletes records the node never reads again and updates `nox_storage_records{tree,kind}`,
`nox_storage_stored_bytes` and `nox_storage_fragmented_bytes`. Records the node may still act
on are kept: transactions that are not mined or failed, quotes that are outstanding, inflight or
submitted, `nonce:local` and the quote counters. Removed records are counted in
`nox_storage_retention_total{record,action}`.

| Field | Default | Description |
|---|---|---|
| `maintenance_interval_secs` | `600` | Seconds between passes |
| `prune_terminal_records` | `true` | Delete terminal records after their retention; `false` keeps them (slimmed) |
| `slim_terminal_transactions_after_secs` | `0` | Age at which a mined or failed transaction drops its signed bytes (hash kept) |
| `terminal_transaction_retention_secs` | `604800` | Age at which a mined or failed transaction record is deleted (7 days) |
| `expired_quote_retention_secs` | `600` | Seconds after `valid_until` before an unused expired quote is deleted |
| `terminal_quote_retention_secs` | `604800` | Seconds after `valid_until` before a confirmed, reverted or rejected quote is deleted |
| `maintenance_batch_limit` | `2000` | Most transaction records one pass changes. Quotes have their own budget: twice the most quotes the cap admits per interval (`2 * quote_max_outstanding * ceil(maintenance_interval_secs / quote_ttl_secs)`, 10240 for the example exit), and at least this value |
| `compact_on_start_fragmented_bytes` | `67108864` | Compact at startup when the file holds more free bytes than this (64 MiB) |

Free pages inside `nox.redb` are reused by later writes, so the file does not grow with
churn. Compaction returns them to the filesystem; it runs at startup above the threshold, or
offline with the node stopped:

```bash
nox db stats   --config /etc/nox/config.toml      # file size, page usage, records per kind
nox db compact --config /etc/nox/config.toml
```

`--db-path <dir>` overrides the config.

## Node roles

| Role | Wallet | Chain execution | Exit service |
|---|---|---|---|
| `relay` | No | No | No |
| `exit` | Yes | Yes | Yes |
| `full` | Yes | Yes | Yes |

## Environment variables

Environment variables override the TOML file. The prefix is `NOX__` (two underscores), and `__` also separates
nested fields. A variable with a single underscore, such as `NOX_CHAIN_ID`, is ignored.

```bash
# Secrets (`nox keygen` prints these lines)
NOX__ROUTING_PRIVATE_KEY=<32-byte hex>
NOX__P2P_PRIVATE_KEY=<32-byte hex>
NOX__ETH_WALLET_PRIVATE_KEY=<32-byte hex>      # exit and full nodes

# Flat fields (public testnet values; see hisoka-io/run-nox for the full deployment)
NOX__ETH_RPC_URL=https://arbitrum-sepolia-rpc.publicnode.com
NOX__CHAIN_ID=421614
NOX__NODE_ROLE=relay
NOX__P2P_PORT=15000
NOX__METRICS_PORT=15001                        # must be p2p_port + 1 on the public network

# Nested fields
NOX__NETWORK__MAX_CONNECTIONS=2000
NOX__NETWORK__RATE_LIMIT__RATE_UNKNOWN=150
NOX__RELAYER__QUEUE_SIZE=20000
NOX__RELAYER__MIX_DELAY_MS=250.0
NOX__HTTP__ALLOW_PRIVATE_IPS=false
```

List fields such as `bootstrap_topology_urls`, `tokens` and `payment_adapters` cannot be set from the environment;
set them in the TOML file. Run `nox --config config.toml check-config` to see the role, chain, registry and public
identity that result from the file and the environment together.

### Non-config environment variables

| Variable | Default | Description |
|---|---|---|
| `RUST_LOG` | `info` | Tracing filter (e.g., `debug`, `nox_node=trace`) |
| `PRICE_SERVER_PORT` | `3000` | Oracle HTTP server port |
| `PRICE_SERVER_BIND` | `127.0.0.1` | Oracle bind address. Keep it on loopback: only the local exit reads it |
| `PRICE_MIN_SOURCES` | `2` | Providers that must agree on an asset before its price is published. Below this, the last price ages out and exits refuse quotes instead of trusting one feed |
| `PRICE_HTTP_TIMEOUT_SECS` | `10` | Total timeout for one upstream price request |
| `PRICE_BINANCE_BASE_URL` | `https://api.binance.us/api/v3` | Binance-compatible ticker API (`api.binance.com` refuses US hosts) |
| `PRICE_COINGECKO_API_KEY` | unset | Optional CoinGecko demo key. The keyless API works without it |
| `PRICE_CRYPTOCOMPARE_API_KEY` | unset | CryptoCompare is used only when this key is set |
| `PRICE_KRAKEN_BASE_URL`, `PRICE_COINGECKO_BASE_URL`, `PRICE_CRYPTOCOMPARE_BASE_URL` | public endpoints | Upstream overrides, for mirrors and tests |

## Examples

See [docs/examples/](examples/) for complete configs: [relay](examples/relay.toml), [exit](examples/exit.toml), [dev](examples/dev.toml), and [full](examples/full.toml).
