# Security Policy

## Reporting Vulnerabilities

Found a vulnerability? Don't open a public issue. Email us instead:

**Email:** [security@hisoka.io](mailto:security@hisoka.io)

Include:

- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Suggested fix (if any)

### Response Timeline

| Action                 | Timeline                                                 |
| ---------------------- | -------------------------------------------------------- |
| Acknowledgment         | Within 48 hours                                          |
| Initial assessment     | Within 7 days                                            |
| Fix development        | Depends on severity (critical: 72 hours, high: 2 weeks)  |
| Coordinated disclosure | After fix is released, or 90 days, whichever comes first |

We will credit reporters in the advisory unless they prefer to remain anonymous.

## Scope

### In Scope

- All Rust code in this repository
- Cryptographic implementations (Sphinx, SURB, PoW, X25519, ChaCha20)
- Network protocols (P2P, HTTP ingress, packet format)
- Configuration handling (key material, validation, zeroization)
- Economic model (fixed-point paid execution, quote limits, and durable submission)

### Out of Scope

- Third-party dependencies (report upstream to the respective maintainer)
- The Ethereum smart contracts (separate repository: `hisoka-io/darkpool`)
- Infrastructure and deployment issues
- Social engineering attacks

## Supported Versions

| Version        | Supported   |
| -------------- | ----------- |
| Latest `main`  | Yes         |
| Older releases | Best effort |

## Temporary Dependency Exceptions

`cargo deny` remains blocking. Exceptions and accepted yanked warnings require a named owner, a removal deadline,
documented reachability, and an enforced control.

| Advisory | Reachability | Compensating control | Migration owner | Deadline |
| --- | --- | --- | --- | --- |
| `RUSTSEC-2025-0141` | Bincode v1 encodes the versioned mixnet wire; in nox-kps, `kps -> webrtc -> webrtc-dtls` (de)serialises local DTLS session state | Payload size/version limits and strict inner decoding are enforced; outer Sphinx padding has a dedicated zero-only decoder; nox-kps hands bincode no network input; wire bytes are pinned by golden vectors shared with the TypeScript SDK. The advisory covers every bincode release, so a drop-in upgrade does not clear it: the exit is a versioned wire format agreed with the SDK | protocol-wire, nox-kps | 2027-03-31 |
| `RUSTSEC-2025-0057` | `sled 0.34 -> fxhash` in the node's local store | sled hashes only its internal page ids, log offsets and tree names with it, never stored keys | storage | 2026-12-31 |
| `RUSTSEC-2024-0384` | libp2p runtime timing (`instant`) | Protocol expiry and money arithmetic use explicit chain or standard monotonic time, not this crate | networking | 2026-12-31 |
| `RUSTSEC-2024-0436` | `libp2p -> netlink-packet-utils -> paste` proc macro | Build-time expansion only; no runtime input reaches the macro | networking | 2027-06-30 |
| `RUSTSEC-2026-0387` | `k256 0.13 -> elliptic-curve 0.13 -> crypto-bigint 0.5.5` through Alloy's signer: secp256k1 scalar addition, subtraction and reduction when the node signs chain transactions and its handshake identity proof | Signing runs only inside the node process with deterministic RFC 6979 nonces; the advisory's leak needs a co-resident observer with cycle-level timing of that process; the fix ships with `k256 0.14` / `crypto-bigint >=0.7.6`, adopted as soon as the Ethereum signer stack moves to it | chain-signing | 2027-03-31 |
| `RUSTSEC-2026-0441` | Informational (unmaintained) advisory for `pin-utils`, reached through `nix 0.26`: `libp2p-tcp -> if-watch -> rtnetlink`, and `webrtc-util 0.12` in nox-kps | `pin_mut!` is a compile-time pinning macro that expands to `core::pin` code; futures and hyper dropped it from the lockfile. The last paths come from upstream: `if-watch 3.2.1` (still in libp2p 0.57) and `webrtc-util 0.12` both pin `nix 0.26`, and the row clears when either releases on `nix 0.29+` | networking, nox-kps | 2027-03-31 |
| `RUSTSEC-2026-0534` | `libp2p 0.53 -> libp2p-gossipsub 0.46.1` in the node swarm (`crates/nox-node/src/network/behaviour.rs`): a peer's PRUNE messages for unjoined topics are kept as backoff state for up to an hour (memory growth) | Peer admission (`crates/nox-node/src/network/admission.rs`, `peer_admission = "enforce"` by default, `peer_admission_grace_secs` 120, [configuration](docs/configuration.md)) refuses connections and packets from peers outside the on-chain registry once membership is verified and the startup grace period has passed, so only registered nodes reach the gossipsub handler; the fix ships with libp2p 0.57.1 (gossipsub 0.50.1), planned for the next release | networking | 2026-12-19 |
| `RUSTSEC-2026-0535` | `libp2p 0.53 -> libp2p-gossipsub 0.46.1` in the node swarm (`crates/nox-node/src/network/behaviour.rs`): a PRUNE with an oversized backoff overflows the expiry time and panics the node | Peer admission (`crates/nox-node/src/network/admission.rs`, `peer_admission = "enforce"` by default, `peer_admission_grace_secs` 120, [configuration](docs/configuration.md)) refuses connections and packets from peers outside the on-chain registry once membership is verified and the startup grace period has passed, so only registered nodes reach the gossipsub handler; the fix ships with libp2p 0.57.1 (gossipsub 0.50.1), planned for the next release | networking | 2026-12-19 |
| `RUSTSEC-2026-0536` | `libp2p 0.53 -> libp2p-gossipsub 0.46.1` in the node swarm (`crates/nox-node/src/network/behaviour.rs`): GRAFT messages for topics the peer never subscribed to grow its topic set (memory growth) | Peer admission (`crates/nox-node/src/network/admission.rs`, `peer_admission = "enforce"` by default, `peer_admission_grace_secs` 120, [configuration](docs/configuration.md)) refuses connections and packets from peers outside the on-chain registry once membership is verified and the startup grace period has passed, so only registered nodes reach the gossipsub handler; the fix ships with libp2p 0.57.1 (gossipsub 0.50.1), planned for the next release | networking | 2026-12-19 |
| `RUSTSEC-2026-0537` | `libp2p 0.53 -> libp2p-gossipsub 0.46.1` in the node swarm (`crates/nox-node/src/network/behaviour.rs`): a large PRUNE backoff overflows in the heartbeat comparison and panics the node | Peer admission (`crates/nox-node/src/network/admission.rs`, `peer_admission = "enforce"` by default, `peer_admission_grace_secs` 120, [configuration](docs/configuration.md)) refuses connections and packets from peers outside the on-chain registry once membership is verified and the startup grace period has passed, so only registered nodes reach the gossipsub handler; the fix ships with libp2p 0.57.1 (gossipsub 0.50.1), planned for the next release | networking | 2026-12-19 |
| `RUSTSEC-2026-0543` | Informational (unmaintained) advisory for `chrono`, a direct dependency of nox-mixnet, nox-oracle and nox-sim; no maintained release exists to upgrade to | Calls in use are `Utc::now()`, `Duration::seconds`, RFC 3339 and `format` rendering of timestamps for logs, oracle quote freshness and simulator reports; none parse untrusted input. The row clears when those calls move to `time` or `jiff` | nox-mixnet, nox-oracle, nox-sim | 2027-03-31 |
| `RUSTSEC-2026-0620` | `curve25519-dalek 4.1.3` through `x25519-dalek 2` and `nox-crypto` (Sphinx key agreement), `ed25519-dalek 2.2` and `libp2p-noise 0.44` (libp2p identities and handshakes), and `dtls 0.13` in nox-kps: the advisory covers the AVX-512 backend only | In 4.0.0 to 4.1.3 the AVX-512 backend is compiled only by a nightly rustc (`build.rs` sets `cfg(nightly)`, `src/backend/mod.rs` gates the backend on it); nox builds on stable 1.95.0 (`rust-toolchain.toml`, Dockerfile `rust:1.95.0`), so the serial and AVX2 backends run. The fix is in 5.1.0; the libp2p 0.57 upgrade moves the libp2p side, and nox's own crates follow with the x25519-dalek 3 move | nox-crypto, networking, nox-kps | 2027-03-31 |

Chain access runs on Alloy. Owners update libp2p and Reed-Solomon dependencies, replace sled as the node's local
store, and move the v1 bincode wire to a versioned replacement before the recorded deadlines.
`scripts/check-rustsec-exceptions.sh` blocks expired advisory exceptions and warns 30 days ahead; a weekly
scheduled run reports new advisories and upcoming deadlines without waiting for a push. Expired yanked-package entries fail review and must not be extended
without a new security assessment.
