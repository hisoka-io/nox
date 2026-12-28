# Changelog

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow the git tags
(`v<version>`). The release process is in [docs/releasing.md](docs/releasing.md).

## [Unreleased]

### Upgrade notes

- Upgrade one node at a time; configuration files from rc.16 load as they are. The Sphinx wire, fragment, FEC and
  SURB formats stay as in rc.16. A node with `/nox/packet/2` and one without link over `/nox/packet/1`.
- The replay filter keeps the `bloom.bin` of rc.16, and rc.16 reads the file this version writes until the filter has
  grown.
- New settings have defaults, so a config file needs no change: `network.rate_limit.burst_member` and `rate_member`,
  `exit_workers.broadcast_concurrency`, `exit_limits.destination_concurrency`, `http.silence_timeout_secs`,
  `http.max_buffered_bytes`, `ingress.push_max_connections` and `push_max_connections_per_client`.
- New P2P identity files get mode 0600. To match on an existing node, give the file to the user that the node runs as
  first (`10001:10001` in the container), then run `chmod 600` on it.
- `relayer.mix_delay_ms` has to be between 1 and 10000 outside `benchmark_mode`, and each cover rate 0 or up to 50.
- Hidden mode needs an entry node and all exits on this release.

### Added

- nox-client: `MixnetClientConfig::v2_replies` and `min_surbs`, both off by default.
- Hidden mode for clients (`MixnetClientConfig::traffic`, off by default): one packet in each direction per interval,
  used or not. Entry nodes serve it as a steady stream (`ingress.max_steady_clients`, a quarter of them for one
  address), and exits start its requests at a random moment within one interval (`HeldRequest`,
  `exit_workers.held_capacity`).
- nox-client: `CoverTrafficController::with_entry_node` sets the entry node that every cover route starts with.

### Changed

- The replay filter grows with traffic. `bloom_capacity` sets the size it starts with, and its rate of false positives
  is about one in a million.
- The exit adds parity to web replies that take several rounds of reply blocks. Spare blocks carry it, and the rest
  waits for a client that asks again.
- The exit numbers web requests with 64 random bits.
- Node cover routes follow the client's rule: relays first, an exit last, never the sending node.
- Nodes send packets to each other as a byte string (`/nox/packet/2`), about half the bytes of `/nox/packet/1`.
- A node stops as soon as its services have ended. It releases waiting clients and refuses new packets first, sends on
  those it has accepted, and closes its links last.
- Registered nodes have a packet limit of their own, 1000 in a burst and 1000 a second, and their links stay open.
- An exit gives one destination at most 8 proxy requests at a time and one address 16. Further requests wait for up to
  10 s and leave the places of other destinations free. Broadcasts have a lane of their own. An upstream may stay silent
  for 10 s and a DNS lookup may take 5 s. A request that gets no place in that time gets a busy answer.
- An exit holds at most 128 MiB of web replies at once, beyond the first 256 KiB of each.
- RPC replies that need more reply blocks than the request brought arrive in several rounds.
- JSON-RPC reads carry address lists, topic lists, block numbers and the `to`, `data` and `value` of a call to the
  exit's provider. `from`, the gas and fee fields, `nonce`, `chainId` and `type` stay at the exit, as in rc.16. A field
  or a filled access list the exit does not support gets an error.
- A reply that fits into one round carries one parity packet per four data packets and one more.
- An entry node keeps up to 2000 format 2 replies. A neighbour at its share gives up its own oldest reply.
- The reassembly buffer holds 1000 messages. When it is full, idle messages make room first, then the shortest.
- Nodes accept packets of the exact size only, and messages of up to 72 KiB from each other.
- WebSocket messages may have 512 KiB. A node holds 1024 WebSocket and event stream connections, 32 per client. When no
  place is free, a new connection gets the one that has been idle longest. The node closes a WebSocket whose client
  takes longer than 30 s to read a message.
- The replay filter file is on disk before it takes the place of the old one.
- A paid transaction gets a higher bid after 10 s while its quote holds. Afterwards an empty transfer takes its nonce,
  and new quotes pause while the oldest transaction waits.
- A syntax error in the config file is reported with the file name and the place.
- nox-client answers an exit that asks for more reply blocks, and counts those already on their way before it sends
  more.
- nox-client asks its entry node for base64 replies. It opens a new WebSocket when the old one closes or stays
  silent, and polls over HTTP in between. The WebSocket of an `https` entry node runs over TLS.

## [0.4.0-rc.16] - 2026-12-11

### Upgrade notes

- Upgrade one node at a time; configuration files from rc.15 load as they are. The Sphinx wire, fragment, FEC and
  SURB formats and the stored record encodings stay as in rc.15, and nodes on this build, rc.14 and rc.15 nodes,
  nox-kps relays and published clients interoperate across the libp2p 0.57 move.
- The node reads only `nox.redb`. A `db_path` that still holds sled files (rc.12 and earlier) or an unfinished sled
  compaction is refused at startup and by `nox db`, with the step to take: start rc.13 or rc.14 once on it. Nodes on
  rc.13, rc.14 or rc.15 need no data step, in either direction.

### Changed

- sled leaves the dependency graph, and with it RUSTSEC-2025-0057 (`fxhash`) and its exception.
- libp2p 0.57.1 (libp2p-gossipsub 0.50.1, libp2p-noise 0.47 with snow 0.10.3 and curve25519-dalek 5.1.0, yamux
  0.14.1) clears RUSTSEC-2026-0534 to 0537 and their exceptions.
- reed-solomon-erasure builds with default features off. With sled gone and libp2p 0.57, `parking_lot` 0.11 and
  `instant` leave the dependency graph, which clears RUSTSEC-2024-0384 and its exception.
- The per-destination exit limit counts a request only after it passes the destination checks (the domain list
  and the address check after DNS), so a refused request spends no token.

## [0.4.0-rc.15] - 2026-12-08

### Upgrade notes

- Security release on top of rc.14: dependency updates only. Upgrade one node at a time; configuration files, the
  Sphinx wire, fragment, FEC and SURB formats and the stored record encodings stay as in rc.14, and rc.14 nodes,
  nox-kps relays and published clients interoperate.

### Security

- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650), snow 0.9.7 (RUSTSEC-2026-0626) and pin-project-lite 0.2.19 (yanked 0.2.16).
- curve25519-dalek RUSTSEC-2026-0620 carries a dated exception to 2027-03-31 ([SECURITY.md](SECURITY.md)).
- The paste exception (RUSTSEC-2024-0436) runs to 2027-06-30 and the crypto-bigint exception (RUSTSEC-2026-0387) to 2027-03-31 ([SECURITY.md](SECURITY.md)).

## [0.4.0-rc.14] - 2026-11-22

### Upgrade notes

- Upgrade one node at a time; configuration files from rc.13 load as they are. The Sphinx wire, fragment, FEC and
  SURB formats and the stored record encodings stay as in rc.13; nodes on this build and rc.6 to rc.13 nodes,
  nox-kps relays and published clients interoperate. rc.13 and rc.14 read the same `nox.redb`.
- New optional sections with defaults: `[exit_limits]` and `[chain_rpc]` (see docs/configuration.md).
- `nox_peers_connected_total{type="established"}` now counts each peer once, not each connection, and
  `nox_peers_disconnected_total` carries a `reason` label. Panels comparing these counters across the upgrade show
  a step.

### Security

- quinn-udp 0.5.16 in nox-kps (RUSTSEC-2026-0538) and url 2.5.9 (RUSTSEC-2026-0592).
- The libp2p-gossipsub advisories RUSTSEC-2026-0534 to 0537 carry dated exceptions to 2026-12-19 until the libp2p 0.57 upgrade ([SECURITY.md](SECURITY.md)).
- The pin-utils exception (RUSTSEC-2026-0441) runs to 2027-03-31 and clears when `if-watch` or `webrtc-util` moves to nix 0.29.

### Changed

- Sphinx packet and SURB builders fill the final hop's unused routing bytes with random bytes instead of zeros, so
  the final hop cannot read the path length from where the filler starts. Nodes read the same bytes as before, so the
  wire format is unchanged and packets from older and newer clients interoperate.
- Every chain RPC client has a whole-request timeout and reads reply bodies up to a byte limit, set in the new
  `[chain_rpc]` section (`request_timeout_secs` 30, `max_response_bytes` 16 MiB for `eth_rpc_url`,
  `client_url_max_response_bytes` 4 MiB for RPC and broadcast URLs named by a client). Clients get
  `upstream RPC request timed out` or `upstream RPC reply exceeds the exit's size limit` when one applies.
  `nox_core::chain_rpc` provider builders take a `ChainRpcLimits`.
- Peer link counters count each peer once and label why this node closed a link.
- Node startup checks `benchmark_mode_active()`, so builds without `dev-node` always take the chain exit path.

### Added

- `build_multi_hop_packet_with_rng`, `Surb::new_with_rng` and `Surb::new_v2_with_rng` take the RNG to draw from.
  The `zero-fill-builder` feature of nox-crypto keeps the zero-padding builders for compatibility tests. Golden
  vectors for both fills are in `crates/nox-crypto/tests/vectors/`.
- Exit rate limits per destination host (HTTP proxy, tunnel opens, client-named RPC and broadcast URLs) and per
  payment credential of a paid quote (repeated quotes for one payment), in `[exit_limits]`, with
  `nox_exit_rate_limited_total{scope,service}`, `nox_exit_rate_limit_tracked{scope}` and
  `nox_exit_rate_limit_untracked_total{scope}`. Defaults sit well above testnet traffic.
- [docs/exit-policy.md](docs/exit-policy.md): what an exit relays and refuses, its limits and how to report abuse.

## [0.4.0-rc.13] - 2026-11-11

### Upgrade notes

- Upgrade one node at a time. The Sphinx wire, fragment, FEC and SURB formats stay as in rc.12; nodes on this build
  and rc.6 to rc.12 nodes, nox-kps relays and published clients interoperate.
- The node database moves from sled to redb (`<db_path>/nox.redb`). The first start imports the sled database,
  verifies every record, and moves the sled files to `<db_path>/sled-backup-<unix>/`. Rolling back to an older
  release needs `nox.redb` moved out of `db_path` and those files moved back (records written after the upgrade
  are then lost). A start that finds sled files next to `nox.redb` with different records stops and names both ways out,
  instead of keeping the older copy. Keep the pre-upgrade data snapshot until the node has run cleanly.
- `[storage] compact_on_start_blob_bytes` is replaced by `compact_on_start_fragmented_bytes`; a config that still
  sets the old key fails validation and names the replacement. The `nox_storage_blob_*` gauges are replaced by
  `nox_storage_stored_bytes` and `nox_storage_fragmented_bytes`.
- New optional keys with defaults: `network.rate_limit.inactive_peer_ttl_secs` (600) and
  `ingress.ws_max_subscriptions` (65536). Other configuration files load as they are.
- Stored record encodings are unchanged; the golden stored-outbox vector decodes as before.

### Added

- `/metrics/json` reports `latencyP50`, `latencyP95` and `latencyP99`: loop cover round-trip time in milliseconds,
  estimated from the `nox_cover_loop_rtt_seconds` buckets (present once a loop has returned).
- `nox_replay_bloom_fill_ratio` gauge, and `nox_replay_bloom_rotations_total` now counts rotations.
- `nox_crypto::sphinx::MAX_PATH_HOPS` (4): the packet and reply-block builders return an error for longer paths.
- Rust client: `MixnetClientConfig::allow_short_paths` (off by default).

### Changed

- Node store on redb, with the one-time sled import described above.
- Mix delays keep sub-millisecond precision; the mix queue releases them on its millisecond timer tick.
- Rust client route selection returns `NoRoute` unless it finds three distinct keys (entry, mix, exit), and uses
  relays for the entry and mix slots whenever relays are available. Cover traffic uses the same selection.
- P2P rate-limiter state expires after the configured idle time and keeps peers with recent violations.
- WebSocket reply subscriptions are capped per connection (`ingress.ws_max_subscriptions`).
- Exit destination checks also refuse IPv6 site-local addresses (fec0::/10).
- Dependency update: rustix 1.1.6 (RUSTSEC-2026-0486).

## [0.4.0-rc.12] - 2026-11-10

### Upgrade notes

- Upgrade one node at a time; configuration files from rc.11 load as they are. Wire formats, configuration keys and
  stored records are unchanged; nodes on this build and rc.6 to rc.11 nodes interoperate.

### Security

- yamux 0.13.10 (remote panic on malformed frames; GHSA-vxx9-2994-q338, GHSA-4w32-2493-32g7).
- Lockfile update moves futures and hyper off pin-utils, replaces the yanked keccak 0.1.5 and spin 0.9.8, and
  picks up the openssl fixes (RUSTSEC-2026-0463, 0473 to 0479).

## [0.4.0-rc.11] - 2026-10-26

### Upgrade notes

- Upgrade one node at a time; configuration files from rc.10 load as they are.
- Configurations that set `benchmark_mode = true` now load only in builds with the
  `dev-node` feature; production nodes keep the default `false`.
  The process mesh (`nox_mesh_server`, the multi-process benchmarks and the compat-mesh job) runs its nodes in
  `benchmark_mode`, so it needs a `nox` binary built with `--features dev-node`.
- Exits with tunnels enabled check `max_sessions` against the open-file limit at startup
  ([docs/tunnel.md](docs/tunnel.md#operating-an-exit)); the fleet setting (`max_sessions = 512`) fits.
- Wire formats, configuration keys and stored records are unchanged; nodes on this build and rc.6 to rc.10 nodes
  interoperate.

### Changed

- Graceful shutdown now drains the metrics server and its event adapter, every relayer pipeline stage and the
  exit lanes (requests already running finish); open `/events` streams end on shutdown. A relayer that cannot
  start (for example an unreadable routing key) stops node startup with the error.
- `benchmark_mode` is honoured only by `dev-node` builds and is refused at config validation otherwise, with the
  setting to change in the error.
- At startup the node raises its open-file soft limit to the hard limit and refuses to start when
  `tunnel.max_sessions` plus a 256-descriptor reserve does not fit; a P2P connection budget above the limit is
  logged as a warning.
- Size constants describe the real wire format: `nox_crypto` `packet::HEADER_SIZE` is the 472-byte Sphinx header,
  the new `BODY_SIZE` is the 32,296-byte body, and `MAX_PAYLOAD_SIZE` stays 31,716 as the documented forward
  payload budget. `FRAGMENT_OVERHEAD` is the measured 25 bytes (new `FEC_FRAGMENT_OVERHEAD`: 37), and reply
  fragments keep their 30,699-byte data size through the new `RESPONSE_FRAGMENT_DATA_SIZE`.
- `decode_payload_limited` rejects bytes after the encoded value, like `decode_payload`; payloads read from a
  padded Sphinx body keep using `decode_padded_relayer_payload_limited`.
- nox-kps sizes claim responses for full 32,296-byte replies (`128 x 129,248 + 2` bytes with the defaults).
- Chain access (registry observer and reconciler, exit executor and transaction outbox, paid quotes, the RPC proxy
  and client topology verification) runs on Alloy 2.5. EIP-712 quote digests and exit signatures, signed
  transactions, peer identity signatures, profitability decisions and stored records are byte-identical to rc.10,
  and upstream JSON-RPC requests carry the same methods and parameters, pinned by golden vectors recorded before
  the change
  (`tests/chain_golden_vectors.rs`, RPC proxy and client vectors under `tests/golden/`). Upstream RPC requests keep
  HTTP/1 with native TLS.
- The RPC proxy returns blocks, transactions, receipts and logs exactly as the upstream sent them, without the
  empty `sealFields` array the previous library added to blocks.
- `check-config` reads `quote_rolling_loss_limit_native` as a decimal integer, the same way the exit reads it at
  startup.
- RUSTSEC-2025-0009, RUSTSEC-2025-0010, RUSTSEC-2025-0134 and RUSTSEC-2026-0258 left the dependency graph with the
  previous Ethereum library, and their exceptions are removed. The bincode v1 wire stays as it is, with its
  RUSTSEC-2025-0141 exception dated 2027-03-31 ([SECURITY.md](SECURITY.md)).

### Removed

- `nox_crypto` `POLY1305_TAG_SIZE`, `PAYLOAD_OVERHEAD` and `PACKET_NONCE_SIZE`, superseded by the real header and
  body sizes above.
- `ChainExecutor::submit_transaction` and `ChainExecutor::send_raw`, which had no callers; exits broadcast through
  the transaction outbox.

## [0.4.0-rc.10] - 2026-10-13

### Upgrade notes

- Upgrade one node at a time; rc.6 to rc.10 nodes, nox-kps relays and all published clients interoperate. Wire
  formats and configuration are unchanged from rc.9.

### Changed

- nox-kps builds with `quinn-proto` 0.11.19, which carries the upstream fixes for RUSTSEC-2026-0338, 0339, 0340
  and 0341 in the QUIC listener.

## [0.4.0-rc.9] - 2026-10-10

### Upgrade notes

- Upgrade one node at a time; rc.6 to rc.9 nodes, nox-kps relays and all published clients interoperate.
  The Sphinx wire, fragment, FEC and SURB formats are unchanged.
- Exits that turn tunnels on set `max_sessions` within the container's open-files limit
  ([docs/tunnel.md](docs/tunnel.md)).
- Tunnels are off by default. rc.6-rc.8 nodes and current clients interoperate unchanged; clients send
  `TunnelV1` only to exits that list `tunnel_v1`.

### Added

- End-to-end TLS tunnels for exits (`ServiceRequest::TunnelV1`, bincode tag 8): the client runs TLS and
  the exit relays TLS records to the named host on an allowed port, with a `ClientHello` check (server
  name equals the host, ALPN `http/1.1` only, no early data, pre-shared key or session ticket), TLS record
  framing checks, per-tunnel flow control with acknowledgements, one unread write per tunnel, and
  exit-wide session, open-rate and buffer limits with fair shares and eviction of idle or stalled tunnels.
  Configured in `[tunnel]`, advertised as `tunnel_v1`, run on a fifth exit lane
  (`exit_workers.tunnel_concurrency`, 64). See [docs/tunnel.md](docs/tunnel.md).
- `nox_tunnel_*` metrics; `/metrics/json` gains `tunnelSessionsActive`, `tunnelOpened`,
  `tunnelOpenRejected` and `tunnelClosed`.

### Changed

- The exit SSRF check also blocks 0.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4, 192.0.0.0/24, 198.18.0.0/15,
  ::/96, 2001::/32, 2001:db8::/32, 100::/64 and the local-use NAT64 prefix 64:ff9b:1::/48, and checks
  the IPv4 address inside well-known NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses, on the HTTP,
  RPC and broadcast proxy paths and for tunnels.

### Fixed

- Large replies arrive whole at the next hop (NOX-180). A node keeps at most
  `network.max_packets_in_flight_per_peer` (48) packet requests open to each peer and holds the rest in order
  (`max_queued_packets_per_peer`, 512), where it used to open one stream per fragment at once while a receiver
  serves at most `max_concurrent_streams` of them. That default rises from 100 to 256 for bursts from older
  nodes. New metrics: `nox_p2p_outbound_queued`, `nox_p2p_outbound_queue_depth`,
  `nox_p2p_outbound_dropped{reason}` (packet requests only).
- nox-kps times SCTP chunks with a monotonic clock (vendored webrtc-sctp). A step back of the system clock while
  data was in flight made the association reject every later SACK, and the connection stalled until its idle
  timeout.
- nox-kps answers a stream reset with a single reset when the browser and the server close a stream at the same
  time (vendored webrtc-sctp). Chrome reuses the stream identifier for the next call, and a late second reset
  closed that new call's channel: in the `scripts/bench/kps-latency` bench at 1.5% loss, 5 to 9 of every 48
  connections died within 20 calls before the fix and 0 of 96 with it.
- nox-kps parses SCTP INIT parameters, SHUTDOWN chunks and ABORT and ERROR causes within each chunk's own length
  (vendored webrtc-sctp).

## [0.4.0-rc.8] - 2026-10-06

### Upgrade notes

- Upgrade one node at a time; rc.6, rc.7 and rc.8 nodes, nox-kps relays and all published clients interoperate.
  The Sphinx wire, fragment, FEC and SURB formats are unchanged; the claim additions are optional fields and a
  response header.
- Exits enable HTTP/2 to upstream RPC endpoints (reqwest `http2`), which the new keep-alive pings use.

### Fixed

- nox-kps parses a FORWARD-TSN chunk within its own length, so a packet that bundles it with other chunks is no
  longer dropped (vendored webrtc-sctp).

### Added

- Claims accept `max_replies` (return only the replies that arrived first) and treat an ack for a reply that has
  not arrived yet as ack-ahead: the reply is dropped on arrival. Entries list both in `x-nox-claim-features`,
  which nox-kps relays and the ingress CORS policy exposes ([docs/claim-api.md](docs/claim-api.md)).
- `[http]` upstream warmth settings for exits: `pool_idle_timeout_secs` (600), `http2_keep_alive_interval_secs`
  (30), `warm_interval_secs` (60), `warm_recent_secs` (600), `max_cached_hosts` (256).
- `scripts/bench/kps-latency`: headless-Chromium bench for nox-kps over an emulated long path with loss and a
  bottleneck link.

### Changed

- nox-kps SCTP sender (vendored webrtc-sctp): 56-MTU initial window, token-bucket pacing at the measured delivery
  rate, the initial window as the floor after an isolated loss, tail loss probes, and a SACK for every packet at
  the start of each burst ([vendor/README.md](vendor/README.md)).
- A stored reply wakes only the long-poll claims and streams waiting for its ID.
- Exits pin each upstream origin's client to every address its host resolves to (each one SSRF-checked), keep
  idle connections for 10 minutes, send HTTP/2 keep-alive pings and warm recently used origins every minute.

## [0.4.0-rc.7] - 2026-10-06

### Upgrade notes

- Upgrade one node at a time; rc.6 and rc.7 nodes, nox-kps relays and all published clients interoperate. The
  Sphinx wire, fragment, FEC and SURB formats are unchanged. Claim protocol v2 is additive: a v1 claim gets the
  same JSON answer as before, and clients turn v2 on per entry once `/metadata.json` lists `claim-v2`.
- Upgrade each entry's node and nox-kps together (they ship in the same image), so the advertised `claim-v2`
  capability and the node behind it always match.

### Added

- Claim protocol v2 on `POST /api/v1/responses/claim` (`docs/claim-api.md`): binary
  (`application/vnd.nox.claim-batch`) and base64 reply encodings, retain-until-ack re-claims within
  `[ingress] claim_retain_grace_ms` (20 s), explicit acks, and long-poll claims (`wait_ms`, capped by
  `claim_wait_max_ms` with `claim_wait_max_concurrent` slots). Responses carry `x-nox-claim-version` and
  `x-nox-claim-wait-max-ms`, readable from browsers through CORS.
- nox-kps relays v2 claims, including long-polls in their own slots (`[limits] claim_wait_max_ms`,
  `max_concurrent_claim_waits`), and lists `claim-v2` and `limits.claimWaitMaxMs` in `/metadata.json`.
- Metrics `nox_ingress_claim_events_total{event}` and `nox_kps_claim_waits_total{result}`.
- `[network] tcp_nodelay` (default on) for node-to-node P2P connections.

### Changed

- Browser connections to nox-kps complete faster: the ICE-lite agent selects the candidate pair on the first
  authenticated connectivity check, so the DTLS handshake no longer waits for the browser's nomination.
- The SCTP sender in nox-kps starts with a 10-packet window (12,280 B instead of 4,380 B) and a 1 s initial
  retransmission timeout (was 3 s). The 1 s minimum timeout is unchanged.
- `webrtc-sctp` (kps fork rev a73a0a8) and `webrtc-ice` 0.14.0 are vendored under `vendor/` and patched there;
  each crate was committed verbatim first, so `git log vendor/` shows every change made on top.

## [0.4.0-rc.6] - 2026-10-06

### Upgrade notes

- Upgrade one node at a time; rc.5 and rc.6 nodes interoperate and the wire, fragment, FEC and SURB formats are
  unchanged. The changes in this release stay inside each node: storage, SURB replenishment limits and metrics.
- Exit transaction records are written in a smaller encoding (signed bytes as hex instead of a JSON number
  array). This release reads both encodings. Rollback to rc.5 uses the data snapshot taken before the upgrade, so
  snapshot `db_path` before the first start of each exit.
- The first maintenance pass after the upgrade slims and removes finished records, and a node whose sled blob
  files exceed 256 MiB compacts its database once at startup (`[storage] compact_on_start_blob_bytes`).

### Added

- `[storage]` maintenance on every node: mined and failed exit transactions drop their signed bytes and are
  deleted after 7 days, expired quotes after 10 minutes, finished quotes after 7 days. Transactions that may still
  be rebroadcast or reconciled, open quotes, the nonce floor and the quote counters are always kept.
- `nox db compact` (offline, verified copy into a fresh database) and `nox db stats`. Compaction also runs at
  startup when blob files pass `compact_on_start_blob_bytes`; an interrupted swap blocks startup until the command
  finishes it.
- Metrics `nox_storage_records{tree,kind}`, `nox_storage_blob_files`, `nox_storage_blob_bytes`,
  `nox_storage_retention_total{record,action}` and `nox_storage_maintenance_errors_total`.
- `[exit_replenishment]` caps for partial responses that wait for SURBs.

### Fixed

- The exit's SURB replenishment stores now enforce entry, byte, per-request SURB and age limits on every
  insert (previously an entry count checked once a minute).
- `nox_rpc_requests_total` labels methods outside the allow-list as `other`, keeping the metric series set
  fixed regardless of client-supplied method names.
- Replay tags written through the sled repository live in their own tree, so pruning them leaves other
  eight-byte values such as the chain observer cursor and the nonce floor intact.

## [0.4.0-rc.5] - 2026-10-04

### Upgrade notes

- Upgrade one node at a time; rc.4 and rc.5 nodes interoperate and the wire, fragment, FEC and SURB formats are
  unchanged. The P2P fix below takes effect on each node as it moves to the rc.5 image.
- `nox-kps` is opt-in. A node that does not run it behaves exactly as before. Operators enabling it follow
  [crates/nox-kps/README.md](crates/nox-kps/README.md): open UDP 15005, run `nox-kps init` once to create the
  identity, set `expected_certhash`, and set the node's `[ingress] client_ip_header = "x-real-ip"`.

### Added

- `nox-kps` (`crates/nox-kps`), the KPS entry sidecar: browsers (WebRTC) and native clients (QUIC) reach a node
  directly on UDP 15005, authenticated by the certificate hash in the node's KPS address, and nox-kps forwards a
  fixed route allowlist to the node's loopback ingress. The node image carries the `nox-kps` binary; it runs as its
  own container from that image as uid 10002. The one node setting nox-kps uses is `[ingress] client_ip_header`.
  Operator guide: [crates/nox-kps/README.md](crates/nox-kps/README.md); wire profile:
  [crates/nox-kps/PROTOCOL.md](crates/nox-kps/PROTOCOL.md).

### Fixed

- Nodes keep delivering P2P packets when the per-peer or total connection limit refuses an extra connection, for
  example when a registry replay re-dials a peer that is already connected. The connection limit now decides
  before request-response registers a connection, so request-response sends only over connections that opened
  (in rc.4 it could pick the refused connection, and packets sent to it were dropped). Nodes get the fix by
  running the new node image. Regression test: `packets_survive_refused_duplicate_connections` in
  `tests/p2p_connectivity.rs`.

### Changes

- The Dockerfile pins its base images by digest.
- `cargo deny` in CI covers every workspace crate and checks dependency sources too: crates.io, plus the
  `ethereum/kps` and `zkpassport/noir_rs` git repositories.

## [0.4.0-rc.4] - 2026-10-03

### Upgrade notes

- Upgrade one node at a time; rc.3 and rc.4 nodes and all published clients interoperate. The wire, fragment,
  FEC and SURB formats are unchanged.
- On its first start, each node moves its `outbox:*` and `tx:*` records from sled's default tree into a dedicated
  `exit_outbox` tree. Each record moves in its own transaction, so the move is crash-safe, and later starts find
  nothing to move. One INFO line reports the counts. Nonce, quote, peer, session and chain observer state stay in
  the default tree.
- Downgrading to rc.3: rc.3 reads transaction records from the default tree only, so after a downgrade it sees
  none of the moved records, including those written before the upgrade. Nonce and quote replay state carry over
  unchanged. Before downgrading an exit, wait until `nox_eth_tx_pending` is 0 so every paid transaction is
  mined or failed; a transaction still in flight would leave a nonce gap that holds back later paid
  transactions until the node runs rc.4 again. Re-upgrading restores every record, and where rc.3 wrote the
  same key its newer copy is kept.

### Changes

- FEC and fragment decoding on exits and clients checks shard counts, shard lengths and the declared message
  length against the shards received before allocating, and rejects inconsistent input with
  `FecError::OriginalLengthOutOfRange`, `EmptyShardData`, `NonUniformShards` or `TooManyShards`. Valid messages
  decode to the same bytes as before. The shard limit is exported as `nox_core::protocol::fec::MAX_TOTAL_SHARDS`.
- `SurbRecovery::decrypt` rejects reply bodies shorter than 33 bytes with `SurbError::BodyTooShort`, and the
  client's SURB ID parsing returns `None` for malformed IDs.
- Reassembly discards a message's buffer when a fragment arrives for an already buffered sequence with
  different contents, and returns `FragmentationError::DuplicateDataMismatch`. Exact duplicates (retransmits)
  remain a no-op. When two clients send concurrently with the same message ID to the same exit, both messages
  are dropped (previously their data could mix). New metric: `nox_reassembly_conflict_total`.
- Exits accept FEC only on responses they pack themselves; a forward fragment carrying FEC metadata is dropped
  and counted as `nox_exit_reassembly_total{result="forward_fec"}`. Published clients send forward fragments
  without FEC.
- Exit transaction records live in the dedicated `exit_outbox` sled tree (see upgrade notes), which keeps
  them apart from frequently rewritten default-tree keys.
- The chain observer writes its scan position at most once per `chain_cursor_persist_interval_secs` (new
  top-level config key, default 60; 0 writes after every scanned range) and on graceful shutdown. After a
  crash it re-scans up to that much history, and registry events replay safely.
- New metric `nox_storage_size_on_disk_bytes`, refreshed every 30 seconds. The six-hourly storage log line is
  named "Periodic sled flush", which matches what it does.
- Per-request and per-packet details (hosts, URLs, RPC methods, packet, request and message IDs, transaction
  hashes) are logged at debug level, and relay error lines carry no packet ID. The default `info` level keeps
  lifecycle and aggregate lines.

## [0.4.0-rc.3] - 2026-10-03

### Upgrade notes

- Upgrade one node at a time; rc.2 and rc.3 nodes interoperate. Format 1 replies (all current clients) work unchanged, and clients only use format 2 when every hop on the route advertises `surb_v2`.

### Changes

- SURB reply format 2. `Surb::new_v2` marks every hop of a return path with a flag covered by the header MAC.
  Entries file format 2 replies under a delivery ID derived from the final hop's shared secret, exits add a
  16-byte reply tag that `SurbRecovery::decrypt` checks, and relays send these replies on with fresh
  identifiers. Format 2 replies are kept in a separate bounded store (1,000 entries, 64 MiB, 25% per
  previous-hop peer) and only replies that arrive over P2P are stored. Format 1 SURBs work as before.
  `relayer.surb_formats = "v1"` turns format 2 off.
- `SurbRecovery` has a `version` field (default 1 when absent).
- `/metrics/json` lists node `capabilities` (`surb_v2`; `paid_v2` on exits with paid execution).
- New metrics: `nox_reply_v2_packets_total{hop}`, `nox_reply_format_total{format}`,
  `nox_response_store_total{key}`, `nox_response_evicted_total{key,reason}` and
  `nox_response_buffer_bytes{key}`.

## [0.4.0-rc.2] - 2026-10-03

### Upgrade notes

- Upgrade one node at a time. Replay tags are derived differently from rc.1, so a node forgets the previous
  replay window on its first start; mixed rc.1/rc.2 meshes interoperate.
- `GET /api/v1/responses/pending` returns 410 Gone. Clients claim replies on `/api/v1/responses/claim` (all
  published client releases already do).
- `network.peer_admission` defaults to `enforce`: only registered nodes may connect over P2P once the node set is
  verified on-chain. Use `monitor` first if you want to observe admission decisions.
- The price server needs `PRICE_MIN_SOURCES` providers to agree (default 2). Set it to 1 only if a single provider
  is reachable from your host.

### Changes

- Packet identifiers are assigned independently at each hop. Replies carry only `reply-0-{surb_id}` towards
  the entry node, and the claim, WebSocket and SSE endpoints return that identifier. Earlier identifier
  formats are still accepted from peers, so mixed-version meshes keep working. Benchmark harnesses can keep
  identifiers unchanged across hops with `relayer.wire_ids = "passthrough"` (requires `benchmark_mode`).
  New metrics: `nox_wire_ids_total{kind}` and `nox_wire_handle_dropped_total{reason}`.
- `nox_mesh_server` takes `--wire-ids`, `--roles`, `--legacy-binary` and `--legacy-nodes`, and
  `scripts/compat-mesh/run.sh` runs a published client release against mixed-version local meshes.
- Every crate and binary now reports the workspace version (`0.4.0-rc.2`) instead of `0.1.0`. This shows in
  `nox --version`, the `x-nox-version` response header and the `nox_build_info` metric.
- Bumped anyhow and rand past their unsoundness advisories, and multihash to 0.19.5, which drops the yanked
  `core2` dependency.
- Dropped libp2p's unused `dns` feature. The P2P transport never resolved DNS multiaddrs (peers are dialed by
  `/ip4` address from the registry), so behaviour is unchanged and `hickory-proto` leaves the build.
- Release images are built only after the full CI suite passes on the tagged commit, and only for tags whose
  version matches the crates and has a changelog section. Each tag gets a GitHub release with these notes and
  the image digest.
- Replay tags are derived from the per-hop shared secret and checked in the workers after header
  verification. The replay filter is persisted every `relayer.bloom_persist_interval_secs` (default 60)
  and on graceful shutdown.
- The ingress response buffer is restricted to SURB replies. Responses are claimed by 32-hex-character
  SURB ID on `/api/v1/responses/claim`, `/api/v1/ws` and `/api/v1/responses/stream`. The legacy batch
  endpoint `GET /api/v1/responses/pending` is retired (410 Gone) in favour of `/claim`.
- `PacketTransport::recv_responses_batch` takes the SURB IDs to claim, and `HttpPacketTransport` uses
  `/api/v1/responses/claim`.
- Hardened exit requests to user-supplied RPC, broadcast and HTTP URLs. RPC error text returned to clients no
  longer includes upstream transport details.
- `/events` no longer streams `packet_processed`. Packet counts and latency remain available as aggregates on
  `/metrics` and `/metrics/json`.
- Added an `[ingress]` config section: a per-client-IP rate limit on the HTTP ingress (default 100 req/s, burst
  400) and an optional CORS origin allowlist for the ingress and API ports (default: any origin).
- Exit nodes reject the legacy `SubmitTransaction` payload and request; paid execution uses
  `PaidTransactionV2`. A request with reply SURBs receives a `SUBMISSION` rejection.
- Removed the unused AEAD encapsulation from `nox_crypto::SphinxPacket`; the type is now a fixed-size buffer.
  Packet sizes are unchanged.
- P2P admission follows the registry: peers are matched to registered nodes by the libp2p identity in their
  P2P URL. `network.peer_admission` (`enforce` by default, `monitor`, `off`) refuses non-members once the node
  set is verified on-chain and `network.peer_admission_grace_secs` has passed, and closes links to peers that
  left the registry. Once enforcement is live, banned or over-limit
  addresses are refused before the handshake; member addresses are exempt.
- Registry profile events (ingress/metadata URL, stake, freeze, slash, key, role, URL) re-read the node's full
  profile. Frozen nodes stay in the served membership but are not routed through. A periodic reconcile
  (`topology_reconcile_interval_secs`, default 300) repairs updates lost on the event bus.
- The topology manager is the only writer of persisted peers, and layers are derived from address and role
  on load, so `/topology` no longer serves stale layers after a restart.
- `/topology` serves schema 2 with per-member liveness from the node's P2P links when the observer has a
  chain position.
- Loop cover returns to the sending node; `nox_cover_loop_{sent,returned,lost}_total` and
  `nox_cover_loop_rtt_seconds` report per-path delivery.
- Exit payloads are dispatched through four bounded per-type lanes (`[exit_workers]`: paid, quote, proxy,
  control). Dropped payloads and bus lag are counted per lane and subscriber.
- A transaction sent from the exit wallet outside the node no longer pauses paid submission: the node
  re-reads the chain nonce before signing, classifies "nonce too low" and "replacement transaction
  underpriced", retires an outbox record whose nonce was mined by another transaction and releases its quote.
- Paid quotes are refused while submission is paused. Quote admission checks reservation limits earlier, and
  expired reservations are released on demand.
- New metrics: `nox_paid_outcomes_total{kind,result,code}`, `nox_eth_submission_blocked`,
  `nox_eth_wallet_balance_gwei`, `nox_eth_wallet_balance_low`, `nox_quote_outstanding`,
  `nox_quote_pending_sponsored_gas`, `nox_quote_rolling_loss_gwei`, `nox_storage_degraded`,
  `nox_exit_payloads_dropped_total`, `nox_exit_lane_inflight`, `nox_event_bus_subscriber_lagged_total`.
  Paid v2 submissions now count in `nox_eth_transactions_submitted_total{type="paid_v2"}`, and
  `nox_health_status` reports 1 (degraded) while storage writes fail or paid submission is paused.
- Price server: one HTTP client with a descriptive User-Agent and a 10 s timeout, providers polled
  concurrently, Binance via `api.binance.us`, CryptoCompare only with `PRICE_CRYPTOCOMPARE_API_KEY`, and a
  price is published only when `PRICE_MIN_SOURCES` (default 2) providers agree.

## [0.4.0-rc.1] - 2026-09-25

Image: `ghcr.io/hisoka-io/nox:0.4.0-rc.1`.

### Upgrade notes

- The container now runs as the unprivileged user `nox` with UID:GID `10001:10001` (it ran as root before).
  Writable volumes (`/var/lib/nox` and any log or state mounts) must be owned by `10001:10001` before the new
  image starts, for example
  `docker run --rm --user 0:0 --entrypoint /bin/chown <image> -R 10001:10001 <mount>`. Config files only need to
  be readable.
- Persisted chain state is scoped to `(chain_id, registry)`. Pointing a data volume at another registry, or
  starting on an unscoped volume from an earlier release, drops the cursor, peers and sessions and replays the
  registry from `chain_start_block`.
- Seed topology snapshots are rejected unless they match the registry's on-chain `topologyFingerprint()`.

### Changes

- Replaced the embedded Howl wallet, prover, `gas_payment`, and RelayerMulticall stack with protocol-neutral
  paid quote and EntryPoint execution types.
- Added fixed-point profitability, committed settlement evidence, durable signed transaction recovery, and
  bounded quote reservations.
- Removed the retired DarkPool crypto/client/prover crates and divergent deployment kit.
- Persisted observer cursor, peers and sessions are now scoped to `(chain_id, registry)`; pointing an existing
  data volume at another registry (or starting on an unscoped pre-release volume) drops them and replays from
  `chain_start_block`. Seed snapshots must also match the registry's on-chain `topologyFingerprint()`.
- The node-local topology fingerprint is recomputed from the served node set, so replayed or duplicate
  registry events no longer drift it away from the chain.
- Added `nox check-config` to validate a config (file + `NOX__*` env) and print its public identity.
- `chain_start_block` is now scanned inclusively. The observer previously started at the block after it, so
  registrations mined in the registry's deployment block were never seen.
- `/topology` no longer makes an RPC call per request. Its `block_number` is now the block the chain observer
  has applied, held 16 blocks behind the scanned head but never before the latest registry log. That block
  matches the served node set, and client RPCs that trail the node's RPC can serve it. The endpoint no longer
  returns 503 when the RPC is down.
- Bumped rustls to 0.23.45 (RUSTSEC-2026-0285).
- The builder image moved to Rust 1.95.0.

## [0.2.5] - 2026-08-01

Image: `ghcr.io/hisoka-io/nox:0.2.5`.

- The chain observer scans registry logs in bounded block ranges, so a node that was offline for a long time
  catches up instead of failing on an oversized `eth_getLogs` request.
- Storage failures that persist across retries mark the node's sled store as degraded and log once at ERROR,
  instead of failing silently.
- The fallback profitability path now records `cumulative_revenue_usd` and `cumulative_cost_usd` in micro-USD,
  like the primary path. It under-reported by 10,000x before.
- The root crate is published as `nox-mixnet` (the `nox` name is taken on crates.io). The binary is still `nox`.
- The Docker image carries OCI source and license labels.

## [0.1.0] - 2026-04-10

Initial release. 11-crate workspace implementing a Loopix-model Sphinx mixnet for private DeFi on Ethereum.

- Sphinx onion routing (X25519, ChaCha20, HMAC-SHA256, 32 KB fixed packets)
- SURB anonymous responses with Reed-Solomon FEC
- 4-stage relay pipeline (ingest → workers → mix → egress)
- Loopix cover traffic (server-side loop + drop)
- P2P via libp2p (TCP/Noise/Yamux, GossipSub, rate limiting)
- ZK gas payment integration, profitability engine, price oracle
- Privacy client SDK (deposit, withdraw, transfer)
- 575 tests, 47 benchmarks, 61 Prometheus metrics

Known limitations documented in [SECURITY.md](SECURITY.md).
