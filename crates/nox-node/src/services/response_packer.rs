//! Fragments response data and packs each fragment into a SURB for anonymous return.
//! Supports FEC (Reed-Solomon parity), multi-round SURB replenishment, and distress signaling.

use crate::telemetry::metrics::MetricsService;
use nox_core::models::payloads::{encode_payload, RelayerPayload};
use nox_core::protocol::fec::{self, FecError, FecInfo};
use nox_core::protocol::fragmentation::{
    Fragment, FragmentationError, RESPONSE_FRAGMENT_DATA_SIZE,
};
use nox_crypto::sphinx::surb::{Surb, SurbError};
use thiserror::Error;
use tracing::debug;

pub use nox_core::protocol::fragmentation::SURB_PAYLOAD_SIZE;

#[derive(Debug, Error)]
pub enum PackerError {
    #[error("Insufficient SURBs: need {needed}, have {available}")]
    InsufficientSurbs { needed: usize, available: usize },

    #[error("Fragmentation error: {0}")]
    Fragmentation(#[from] FragmentationError),

    #[error("SURB encapsulation error: {0}")]
    Surb(#[from] SurbError),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Empty response data")]
    EmptyData,

    #[error("FEC encoding error: {0}")]
    Fec(#[from] FecError),
}

#[derive(Debug)]
pub struct PackedPacket {
    pub first_hop: String,
    pub packet_bytes: Vec<u8>,
    /// `Surb.id` of the SURB this packet was sealed with.
    pub surb_id: [u8; 16],
    /// Sealed in format 2: tagged body, no reply handle on the wire.
    pub v2: bool,
}

impl PackedPacket {
    /// Reply handle to send with this packet: the SURB ID for format 1, none
    /// for format 2 (the entry files those under their delivery ID).
    #[must_use]
    pub fn reply_handle(&self) -> Option<[u8; 16]> {
        (!self.v2).then_some(self.surb_id)
    }
}

/// Tracks fragment numbering across multi-round SURB replenishment.
#[derive(Debug, Clone)]
pub struct ContinuationState {
    pub original_total_fragments: u32,
    pub fragments_already_sent: u32,
    pub original_data_len: usize,
    /// Set when parity shards follow the data. They count in `original_total_fragments`.
    pub fec: Option<FecInfo>,
}

#[derive(Debug, Clone)]
pub struct PendingResponseState {
    /// Unsent data, then the unsent parity shards.
    pub remaining_data: Vec<u8>,
    pub continuation: ContinuationState,
}

impl PendingResponseState {
    /// Data fragments still to send. At 0 only parity is left, in case the client lost packets.
    #[must_use]
    pub fn data_fragments_left(&self) -> usize {
        let state = &self.continuation;
        let data = state
            .fec
            .as_ref()
            .map_or(state.original_total_fragments, |fec| fec.data_shard_count);
        data.saturating_sub(state.fragments_already_sent) as usize
    }
}

#[derive(Debug)]
pub struct PackResult {
    pub packets: Vec<PackedPacket>,
    /// What is left to send: data after a distress signal, or only parity. `None`: nothing.
    pub remaining: Option<PendingResponseState>,
}

/// Parity shards for a response that takes several rounds: one per this many data shards, which
/// the client's spare SURBs carry,
const DATA_PER_PARITY: usize = 4;
/// and this many more for a client that asks again because fragments are missing.
const RETRY_PARITY: usize = 8;
/// Parity shards of a response that fits into one round: one per [`DATA_PER_PARITY`] data shards
/// and this many more. Every exit uses the same number; further spare SURBs stay unused.
const SPARE_PARITY: usize = 1;

pub struct ResponsePacker {
    metrics: Option<MetricsService>,
    reply_v2: bool,
}

impl Default for ResponsePacker {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponsePacker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            metrics: None,
            reply_v2: true,
        }
    }

    /// Whether format 2 SURBs get format 2 replies (`surb_formats`). When
    /// off, a format 2 SURB is answered like any other SURB.
    #[must_use]
    pub fn with_reply_v2(mut self, enabled: bool) -> Self {
        self.reply_v2 = enabled;
        self
    }

    fn seal(&self, surb: &Surb, serialized: &[u8]) -> Result<PackedPacket, PackerError> {
        let v2 = self.reply_v2 && surb.is_v2();
        let sphinx_packet = if v2 {
            surb.encapsulate_v2(serialized)
        } else {
            surb.encapsulate(serialized)
        }
        .map_err(PackerError::Surb)?;
        if let Some(ref m) = self.metrics {
            m.reply_format_total
                .get_or_create(&vec![(
                    "format".into(),
                    if v2 { "v2" } else { "v1" }.into(),
                )])
                .inc();
        }
        Ok(PackedPacket {
            first_hop: surb.first_hop.clone(),
            packet_bytes: sphinx_packet.into_bytes(),
            surb_id: surb.id,
            v2,
        })
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricsService) -> Self {
        self.metrics = Some(metrics);
        self
    }

    fn usable_per_fragment() -> usize {
        RESPONSE_FRAGMENT_DATA_SIZE
    }

    /// SURBs beyond the data carry parity, up to a fixed share of the data.
    /// Fewer SURBs than needed triggers a `NeedMoreSurbs` distress signal.
    pub fn pack_response(
        &self,
        request_id: u64,
        data: &[u8],
        mut surbs: Vec<Surb>,
    ) -> Result<PackResult, PackerError> {
        if data.is_empty() {
            if let Some(ref m) = self.metrics {
                m.response_pack_total
                    .get_or_create(&vec![(
                        "result".to_string(),
                        "error_empty_data".to_string(),
                    )])
                    .inc();
            }
            return Err(PackerError::EmptyData);
        }

        let usable = Self::usable_per_fragment();
        if usable == 0 {
            return Err(PackerError::Fragmentation(
                FragmentationError::InvalidChunkSize(SURB_PAYLOAD_SIZE),
            ));
        }

        let d = data.len().div_ceil(usable);
        let total_fragments = d as u32;

        // Distress path: need at least 2 SURBs (1+ data, 1 distress signal).
        if d > surbs.len() {
            let result = self.pack_continuation(request_id, &Self::split(data), surbs);
            if let Some(ref m) = self.metrics {
                let result = match &result {
                    Ok(_) => "partial_need_more_surbs",
                    Err(PackerError::InsufficientSurbs { .. }) => "error_insufficient_surbs",
                    Err(_) => "error_pack",
                };
                m.response_pack_total
                    .get_or_create(&vec![("result".to_string(), result.to_string())])
                    .inc();
            }
            return result;
        }

        let mut fragments: Vec<Fragment> = data
            .chunks(usable)
            .enumerate()
            .map(|(i, chunk)| Fragment {
                message_id: request_id,
                total_fragments,
                sequence: i as u32,
                data: chunk.to_vec(),
                fec: None,
            })
            .collect();

        // FEC: RS GF(2^8) supports max 255 total shards; clamp or skip accordingly.
        let mut p = (surbs.len() - d).min(d.div_ceil(DATA_PER_PARITY) + SPARE_PARITY);
        let all_fragments = if p > 0 && d > 0 {
            let max_parity = fec::MAX_TOTAL_SHARDS.saturating_sub(d);
            if max_parity == 0 {
                debug!(
                    request_id,
                    data_shards = d,
                    "Skipping FEC: data shards exceed RS GF(2^8) limit of 255"
                );
                if let Some(ref m) = self.metrics {
                    m.fec_operations_total
                        .get_or_create(&vec![
                            ("type".to_string(), "encode".to_string()),
                            ("result".to_string(), "skip_too_many_data".to_string()),
                        ])
                        .inc();
                }
                fragments
            } else {
                if p > max_parity {
                    debug!(
                        request_id,
                        data_shards = d,
                        requested_parity = p,
                        clamped_parity = max_parity,
                        "Clamping FEC parity to RS GF(2^8) limit"
                    );
                    p = max_parity;
                }
                match Self::apply_fec(request_id, data.len(), &mut fragments, p) {
                    Ok(frags) => {
                        if let Some(ref m) = self.metrics {
                            m.fec_operations_total
                                .get_or_create(&vec![
                                    ("type".to_string(), "encode".to_string()),
                                    ("result".to_string(), "success".to_string()),
                                ])
                                .inc();
                        }
                        frags
                    }
                    Err(e) => {
                        debug!(
                            request_id,
                            error = %e,
                            "FEC encoding failed, falling back to data-only fragments"
                        );
                        if let Some(ref m) = self.metrics {
                            m.fec_operations_total
                                .get_or_create(&vec![
                                    ("type".to_string(), "encode".to_string()),
                                    ("result".to_string(), "error_fallback".to_string()),
                                ])
                                .inc();
                        }
                        fragments
                    }
                }
            }
        } else {
            fragments
        };

        // Parallelized via rayon (~0.3ms per 32 KB Lioness encrypt per fragment).
        let total = all_fragments.len();
        let consumed_surbs: Vec<_> = surbs.drain(..total).collect();

        let pack_results: Vec<Result<PackedPacket, PackerError>> = {
            use rayon::prelude::*;
            all_fragments
                .into_par_iter()
                .zip(consumed_surbs.into_par_iter())
                .map(|(fragment, surb)| {
                    let response = RelayerPayload::ServiceResponse {
                        request_id,
                        fragment,
                    };
                    let serialized =
                        encode_payload(&response).map_err(PackerError::Serialization)?;
                    self.seal(&surb, &serialized)
                })
                .collect()
        };

        let mut packets = Vec::with_capacity(total);
        for result in pack_results {
            match result {
                Ok(packet) => packets.push(packet),
                Err(e) => {
                    if let Some(ref m) = self.metrics {
                        m.response_pack_total
                            .get_or_create(&vec![("result".to_string(), "error_pack".to_string())])
                            .inc();
                    }
                    return Err(e);
                }
            }
        }

        if let Some(ref m) = self.metrics {
            m.response_pack_total
                .get_or_create(&vec![("result".to_string(), "success".to_string())])
                .inc();
        }

        Ok(PackResult {
            packets,
            remaining: None,
        })
    }

    /// Continue packing with fresh SURBs, preserving fragment numbering from prior rounds.
    pub fn pack_continuation(
        &self,
        request_id: u64,
        state: &PendingResponseState,
        mut surbs: Vec<Surb>,
    ) -> Result<PackResult, PackerError> {
        let data = &state.remaining_data;
        if data.is_empty() {
            return Err(PackerError::EmptyData);
        }

        let usable = Self::usable_per_fragment();
        if usable == 0 {
            return Err(PackerError::Fragmentation(
                FragmentationError::InvalidChunkSize(SURB_PAYLOAD_SIZE),
            ));
        }

        let cont = &state.continuation;
        let data_left = state.data_fragments_left();
        let distress_surb = if data_left > surbs.len() {
            if surbs.len() < 2 {
                return Err(PackerError::InsufficientSurbs {
                    needed: data_left,
                    available: surbs.len(),
                });
            }
            surbs.pop()
        } else {
            None
        };

        // SURBs beyond the data carry parity.
        let mut fragments: Vec<Fragment> = data
            .chunks(usable)
            .zip(cont.fragments_already_sent..)
            .take(surbs.len())
            .map(|(chunk, sequence)| Fragment {
                message_id: request_id,
                total_fragments: cont.original_total_fragments,
                sequence,
                data: chunk.to_vec(),
                fec: cont.fec.clone(),
            })
            .collect();
        let sent = fragments.len();
        let mut packets = self.pack_fragments_with_surbs(request_id, &mut fragments, &mut surbs)?;
        if let Some(surb) = distress_surb {
            let fragments_remaining = (data_left - sent) as u32;
            packets.push(self.pack_distress_signal(request_id, fragments_remaining, surb)?);
        } else if let Some(ref m) = self.metrics {
            m.response_pack_total
                .get_or_create(&vec![(
                    "result".to_string(),
                    "continuation_success".to_string(),
                )])
                .inc();
        }

        let unsent = data.get(sent * usable..).unwrap_or_default();
        Ok(PackResult {
            packets,
            remaining: (!unsent.is_empty()).then(|| PendingResponseState {
                remaining_data: unsent.to_vec(),
                continuation: ContinuationState {
                    fragments_already_sent: cont.fragments_already_sent + sent as u32,
                    ..cont.clone()
                },
            }),
        })
    }

    /// A response that takes several rounds, with parity for lost packets. Responses that leave
    /// no room for parity under the RS GF(2^8) limit go without.
    fn split(data: &[u8]) -> PendingResponseState {
        let usable = Self::usable_per_fragment();
        let shards = data.len().div_ceil(usable);
        let parity = (shards.div_ceil(DATA_PER_PARITY) + RETRY_PARITY)
            .min(fec::MAX_TOTAL_SHARDS.saturating_sub(shards));
        if parity == 0 {
            return PendingResponseState {
                remaining_data: data.to_vec(),
                continuation: ContinuationState {
                    original_total_fragments: shards as u32,
                    fragments_already_sent: 0,
                    original_data_len: data.len(),
                    fec: None,
                },
            };
        }
        let chunks: Vec<Vec<u8>> = data.chunks(usable).map(<[u8]>::to_vec).collect();
        let encoded = fec::pad_to_uniform(&chunks)
            .and_then(|(padded, _)| Ok((fec::encode_parity_shards(&padded, parity)?, padded)));

        let mut state = PendingResponseState {
            remaining_data: Vec::new(),
            continuation: ContinuationState {
                original_total_fragments: shards as u32,
                fragments_already_sent: 0,
                original_data_len: data.len(),
                fec: None,
            },
        };
        match encoded {
            Ok((parity_shards, mut all)) => {
                all.extend(parity_shards);
                state.remaining_data = all.concat();
                state.continuation.original_total_fragments = all.len() as u32;
                state.continuation.fec = Some(FecInfo {
                    data_shard_count: shards as u32,
                    original_data_len: data.len() as u64,
                });
            }
            Err(e) => {
                debug!(data_shards = shards, error = %e, "Large response goes without parity");
                state.remaining_data = data.to_vec();
            }
        }
        state
    }

    /// Pack a single chunk into one SURB packet (used by streaming response path).
    pub fn pack_single_fragment(
        &self,
        request_id: u64,
        chunk: &[u8],
        surb: &Surb,
        sequence: u32,
        total_fragments: u32,
    ) -> Result<PackedPacket, PackerError> {
        let fragment = Fragment {
            message_id: request_id,
            total_fragments,
            sequence,
            data: chunk.to_vec(),
            fec: None,
        };
        let response = RelayerPayload::ServiceResponse {
            request_id,
            fragment,
        };
        let serialized = encode_payload(&response).map_err(PackerError::Serialization)?;
        self.seal(surb, &serialized)
    }

    fn pack_fragments_with_surbs(
        &self,
        request_id: u64,
        fragments: &mut [Fragment],
        surbs: &mut Vec<Surb>,
    ) -> Result<Vec<PackedPacket>, PackerError> {
        let mut packets = Vec::with_capacity(fragments.len());
        for (fragment, surb) in fragments.iter().zip(surbs.drain(..fragments.len())) {
            let response = RelayerPayload::ServiceResponse {
                request_id,
                fragment: fragment.clone(),
            };
            let serialized = encode_payload(&response).map_err(PackerError::Serialization)?;
            packets.push(self.seal(&surb, &serialized)?);
        }
        Ok(packets)
    }

    pub fn pack_distress_signal(
        &self,
        request_id: u64,
        fragments_remaining: u32,
        surb: Surb,
    ) -> Result<PackedPacket, PackerError> {
        let signal = RelayerPayload::NeedMoreSurbs {
            request_id,
            fragments_remaining,
        };
        let serialized = encode_payload(&signal).map_err(PackerError::Serialization)?;
        self.seal(&surb, &serialized)
    }

    fn apply_fec(
        request_id: u64,
        original_data_len: usize,
        data_fragments: &mut Vec<Fragment>,
        parity_count: usize,
    ) -> Result<Vec<Fragment>, PackerError> {
        let d = data_fragments.len();
        let total = (d + parity_count) as u32;

        let raw_chunks: Vec<Vec<u8>> = data_fragments.iter().map(|f| f.data.clone()).collect();
        let (padded, _shard_size) = fec::pad_to_uniform(&raw_chunks)?;

        let parity_shards = fec::encode_parity_shards(&padded, parity_count)?;

        let fec_info = FecInfo {
            data_shard_count: d as u32,
            original_data_len: original_data_len as u64,
        };

        for (i, fragment) in data_fragments.iter_mut().enumerate() {
            fragment.data.clone_from(&padded[i]);
            fragment.total_fragments = total;
            fragment.fec = Some(fec_info.clone());
        }

        let mut all_fragments: Vec<Fragment> = std::mem::take(data_fragments);
        for (i, parity_data) in parity_shards.into_iter().enumerate() {
            all_fragments.push(
                Fragment::new_with_fec(
                    request_id,
                    total,
                    (d + i) as u32,
                    parity_data,
                    fec_info.clone(),
                )
                .map_err(PackerError::Fragmentation)?,
            );
        }

        Ok(all_fragments)
    }

    #[must_use]
    pub fn surbs_needed(&self, data_size: usize) -> usize {
        if data_size == 0 {
            return 0;
        }
        let usable = Self::usable_per_fragment();
        data_size.div_ceil(usable)
    }
}

/// SURBs over a one-hop route, for tests.
#[cfg(test)]
pub(crate) fn test_surbs(count: usize) -> Vec<Surb> {
    let key = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let path = [nox_crypto::sphinx::PathHop {
        public_key: x25519_dalek::PublicKey::from(&key),
        address: "/ip4/127.0.0.1/tcp/9100".to_string(),
    }];
    (0..count)
        .map(|_| Surb::new(&path, rand::random(), 0).expect("surb").0)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nox_core::models::payloads::decode_payload;
    use nox_core::protocol::fragmentation::{Reassembler, ReassemblerConfig};
    use nox_crypto::sphinx::lioness::lioness_decrypt;
    use nox_crypto::sphinx::PathHop;
    use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519SecretKey};

    fn make_test_surbs(count: usize) -> Vec<Surb> {
        let mut surbs = Vec::with_capacity(count);
        let mut rng = rand::thread_rng();

        for _ in 0..count {
            let sk = X25519SecretKey::random_from_rng(&mut rng);
            let path = vec![PathHop {
                public_key: X25519PublicKey::from(&sk),
                address: "/ip4/127.0.0.1/tcp/9000".to_string(),
            }];

            let id: [u8; 16] = rand::random();
            let (surb, _recovery) = Surb::new(&path, id, 0).expect("SURB creation failed");
            surbs.push(surb);
        }

        surbs
    }

    #[test]
    fn test_pack_single_fragment() {
        let packer = ResponsePacker::new();
        let data = b"Hello, World!";
        let surbs = make_test_surbs(1);

        let result = packer.pack_response(123, data, surbs);
        assert!(result.is_ok());

        let pack_result = result.unwrap();
        assert_eq!(pack_result.packets.len(), 1);
        assert!(!pack_result.packets[0].packet_bytes.is_empty());
        assert!(pack_result.remaining.is_none());
    }

    #[test]
    fn test_pack_multiple_fragments() {
        let packer = ResponsePacker::new();
        let data: Vec<u8> = (0..50_000).map(|i| (i % 256) as u8).collect();
        let surbs_needed = packer.surbs_needed(data.len());
        let surbs = make_test_surbs(surbs_needed + 1); // Extra for safety

        let result = packer.pack_response(456, &data, surbs);
        assert!(result.is_ok());

        let pack_result = result.unwrap();
        assert!(
            pack_result.packets.len() >= 2,
            "Should need multiple packets"
        );
    }

    #[test]
    fn test_insufficient_surbs() {
        let packer = ResponsePacker::new();
        let data: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
        let surbs = make_test_surbs(1); // Not enough!

        let result = packer.pack_response(789, &data, surbs);
        assert!(matches!(result, Err(PackerError::InsufficientSurbs { .. })));
    }

    #[test]
    fn test_empty_data() {
        let packer = ResponsePacker::new();
        let surbs = make_test_surbs(1);

        let result = packer.pack_response(0, &[], surbs);
        assert!(matches!(result, Err(PackerError::EmptyData)));
    }

    #[test]
    fn test_surbs_needed_calculation() {
        let packer = ResponsePacker::new();
        let usable = RESPONSE_FRAGMENT_DATA_SIZE;

        assert_eq!(packer.surbs_needed(0), 0);
        assert_eq!(packer.surbs_needed(100), 1);
        assert_eq!(packer.surbs_needed(usable), 1);
        assert_eq!(packer.surbs_needed(usable + 1), 2);
        assert!(packer.surbs_needed(usable * 2) >= 2);
    }

    #[test]
    fn test_fec_with_extra_surbs() {
        let packer = ResponsePacker::new();
        let data: Vec<u8> = (0..50_000).map(|i| (i % 256) as u8).collect();
        let d = packer.surbs_needed(data.len());
        let surbs = make_test_surbs(d + 1); // 1 extra for parity

        let result = packer.pack_response(100, &data, surbs);
        assert!(result.is_ok());

        let pack_result = result.unwrap();
        assert_eq!(pack_result.packets.len(), d + 1);
        assert!(pack_result.remaining.is_none());
    }

    #[test]
    fn test_no_fec_with_exact_surbs() {
        let packer = ResponsePacker::new();
        let data: Vec<u8> = (0..50_000).map(|i| (i % 256) as u8).collect();
        let d = packer.surbs_needed(data.len());
        let surbs = make_test_surbs(d); // Exact, no extras

        let result = packer.pack_response(200, &data, surbs);
        assert!(result.is_ok());

        let pack_result = result.unwrap();
        assert_eq!(pack_result.packets.len(), d);
    }

    #[test]
    fn test_single_fragment_fec() {
        let packer = ResponsePacker::new();
        let data = b"Small response";
        let surbs = make_test_surbs(2); // D=1, P=1

        let result = packer.pack_response(300, data, surbs);
        assert!(result.is_ok());

        let pack_result = result.unwrap();
        assert_eq!(pack_result.packets.len(), 2);
    }

    #[test]
    fn test_surbs_needed_unchanged() {
        let packer = ResponsePacker::new();
        let usable = ResponsePacker::usable_per_fragment();

        assert_eq!(packer.surbs_needed(usable), 1);
        assert_eq!(packer.surbs_needed(usable * 3), 3);
    }

    #[test]
    fn test_distress_signal_emitted_on_partial_surbs() {
        let packer = ResponsePacker::new();
        // 100 KB -> needs ~4 data fragments
        let data: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
        let d = packer.surbs_needed(data.len());
        assert!(d >= 4, "test requires D >= 4 data fragments");

        let surbs = make_test_surbs(3);
        let result = packer.pack_response(999, &data, surbs);
        assert!(
            result.is_ok(),
            "partial delivery should succeed, not error: {:?}",
            result.err()
        );
        let pack_result = result.unwrap();
        assert_eq!(pack_result.packets.len(), 3);
        assert!(pack_result.remaining.is_some());
    }

    #[test]
    fn test_distress_requires_at_least_two_surbs() {
        let packer = ResponsePacker::new();
        let data: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
        let surbs = make_test_surbs(1);
        let result = packer.pack_response(111, &data, surbs);
        assert!(matches!(result, Err(PackerError::InsufficientSurbs { .. })));
    }

    #[test]
    fn test_no_distress_when_surbs_exact() {
        let packer = ResponsePacker::new();
        let data: Vec<u8> = (0..60_000).map(|i| (i % 256) as u8).collect();
        let d = packer.surbs_needed(data.len());
        let surbs = make_test_surbs(d);
        let result = packer.pack_response(222, &data, surbs);
        assert!(result.is_ok());
        let pack_result = result.unwrap();
        assert_eq!(pack_result.packets.len(), d);
        assert!(pack_result.remaining.is_none());
    }

    #[test]
    fn test_continuation_fragment_numbering() {
        let packer = ResponsePacker::new();
        // 200 KB data -> needs ~7 data fragments
        let data: Vec<u8> = (0..200_000).map(|i| (i % 256) as u8).collect();
        let d = packer.surbs_needed(data.len());
        assert!(d >= 7, "test requires at least 7 data fragments, got {d}");

        let surbs = make_test_surbs(4);
        let result = packer.pack_response(42, &data, surbs).unwrap();
        assert_eq!(result.packets.len(), 4);
        let pending = result.remaining.expect("should have remaining state");
        assert_eq!(pending.continuation.fragments_already_sent, 3);
        assert_eq!(pending.data_fragments_left(), d - 3);
        assert_eq!(pending.continuation.original_data_len, data.len());

        let result2 = packer
            .pack_continuation(42, &pending, make_test_surbs(d - 3))
            .unwrap();
        assert_eq!(result2.packets.len(), d - 3);
        let parity = result2.remaining.expect("parity is kept");
        assert_eq!(parity.data_fragments_left(), 0);

        let result3 = packer
            .pack_continuation(42, &parity, make_test_surbs(100))
            .unwrap();
        assert_eq!(
            d + result3.packets.len(),
            parity.continuation.original_total_fragments as usize
        );
        assert!(result3.remaining.is_none());
    }

    /// Packs `data` in rounds of the given numbers of SURBs, loses the packets at the positions
    /// in `lost`, and reassembles the rest as the client does.
    fn deliver(data: &[u8], rounds: &[usize], lost: &[usize]) -> Option<Vec<u8>> {
        let packer = ResponsePacker::new();
        let mut reassembler = Reassembler::new(ReassemblerConfig::default());
        let mut state = None;
        let mut position = 0;
        for &count in rounds {
            let (surbs, recoveries): (Vec<_>, Vec<_>) = (0..count).map(|_| v2_surb()).unzip();
            let result = match &state {
                None => packer.pack_response(7, data, surbs),
                Some(state) => packer.pack_continuation(7, state, surbs),
            }
            .expect("pack");
            state = result.remaining;
            for (packed, recovery) in result.packets.iter().zip(&recoveries) {
                position += 1;
                if lost.contains(&(position - 1)) {
                    continue;
                }
                let mut packet = body(packed).to_vec();
                lioness_decrypt(&recovery.layer_keys[0], &mut packet);
                let payload = recovery.decrypt(&packet).expect("reply");
                if let RelayerPayload::ServiceResponse { fragment, .. } =
                    decode_payload(&payload).expect("payload")
                {
                    if let Some(done) = reassembler.add_fragment(fragment).expect("fragment") {
                        return Some(done);
                    }
                }
            }
        }
        None
    }

    #[test]
    fn a_large_response_survives_lost_packets() {
        let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
        let d = ResponsePacker::new().surbs_needed(data.len());
        // The first round carries 6 data fragments and the distress signal.
        assert_eq!(deliver(&data, &[7, d - 6], &[]), Some(data.clone()));
        assert_eq!(deliver(&data, &[7, d - 6], &[2]), None);
        assert_eq!(
            deliver(&data, &[7, d - 6 + 2], &[2, 9]),
            Some(data.clone()),
            "spare SURBs carry parity"
        );
        assert_eq!(
            deliver(&data, &[7, d - 6, 4], &[0, 2, 8, 9]),
            Some(data.clone()),
            "a client that asks again gets parity"
        );
    }

    #[test]
    fn a_response_too_large_for_parity_still_arrives() {
        let data = vec![7u8; 256 * RESPONSE_FRAGMENT_DATA_SIZE];
        let state = ResponsePacker::split(&data);
        assert_eq!(state.continuation.original_total_fragments, 256);
        assert!(state.continuation.fec.is_none());
        assert_eq!(state.remaining_data, data);
    }

    fn v2_surb() -> (Surb, nox_crypto::SurbRecovery) {
        let sk = X25519SecretKey::random_from_rng(rand::thread_rng());
        let path = vec![PathHop {
            public_key: X25519PublicKey::from(&sk),
            address: "/ip4/127.0.0.1/tcp/9000".to_string(),
        }];
        Surb::new_v2(&path, 0).expect("v2 SURB")
    }

    /// Body of a sealed one-hop reply as the client sees it.
    fn body(packed: &PackedPacket) -> &[u8] {
        &packed.packet_bytes[nox_crypto::sphinx::HEADER_SIZE..]
    }

    #[test]
    fn test_v2_surb_gets_tagged_reply_and_no_handle() {
        let metrics = MetricsService::new();
        let packer = ResponsePacker::new().with_metrics(metrics.clone());
        let (surb, recovery) = v2_surb();
        let recovery = nox_crypto::SurbRecovery {
            id: recovery.id,
            layer_keys: vec![],
            payload_keys: recovery.payload_keys.clone(),
            version: 2,
        };
        let packed = packer.pack_distress_signal(7, 3, surb).expect("pack");
        assert!(packed.v2);
        assert_eq!(packed.reply_handle(), None);
        let message = recovery.decrypt(body(&packed)).expect("tag verifies");
        assert!(matches!(
            nox_core::models::payloads::decode_payload::<RelayerPayload>(&message),
            Ok(RelayerPayload::NeedMoreSurbs { request_id: 7, .. })
        ));
        assert_eq!(
            metrics
                .reply_format_total
                .get_or_create(&vec![("format".into(), "v2".into())])
                .get(),
            1
        );
    }

    #[test]
    fn test_v2_surbs_in_a_multi_fragment_response_all_get_v2() {
        let packer = ResponsePacker::new();
        let data = vec![0x11u8; 70_000];
        let surbs: Vec<Surb> = (0..packer.surbs_needed(data.len()))
            .map(|_| v2_surb().0)
            .collect();
        let result = packer.pack_response(9, &data, surbs).expect("pack");
        assert!(result.remaining.is_none());
        assert!(result
            .packets
            .iter()
            .all(|p| p.v2 && p.reply_handle().is_none()));
    }

    #[test]
    fn test_v1_mode_answers_v2_surbs_in_format_1() {
        let packer = ResponsePacker::new().with_reply_v2(false);
        let (surb, recovery) = v2_surb();
        let packed = packer.pack_distress_signal(7, 3, surb).expect("pack");
        assert!(!packed.v2);
        assert_eq!(packed.reply_handle(), Some(nox_crypto::SURB_V2_MARKER));
        let v1_view = nox_crypto::SurbRecovery {
            id: recovery.id,
            layer_keys: vec![],
            payload_keys: recovery.payload_keys.clone(),
            version: 1,
        };
        assert!(v1_view.decrypt(body(&packed)).is_ok());
    }

    #[test]
    fn test_v1_surb_keeps_its_handle() {
        let packer = ResponsePacker::new();
        let surb = make_test_surbs(1).remove(0);
        let id = surb.id;
        let packed = packer.pack_distress_signal(1, 1, surb).expect("pack");
        assert!(!packed.v2);
        assert_eq!(packed.reply_handle(), Some(id));
    }

    #[test]
    fn test_pack_single_fragment_basic() {
        let packer = ResponsePacker::new();
        let chunk = vec![0xABu8; 1000];
        let surb = make_test_surbs(1).remove(0);
        let result = packer.pack_single_fragment(42, &chunk, &surb, 0, 5);
        assert!(result.is_ok());
        let packed = result.unwrap();
        assert!(!packed.packet_bytes.is_empty());
        assert_eq!(packed.surb_id, surb.id);
    }

    #[test]
    fn test_pack_single_fragment_sequence() {
        let packer = ResponsePacker::new();
        let surbs = make_test_surbs(3);
        for (i, surb) in surbs.iter().enumerate() {
            let chunk = vec![i as u8; 500];
            let result = packer.pack_single_fragment(99, &chunk, surb, i as u32, 3);
            assert!(result.is_ok());
        }
    }

    #[test]
    fn test_fec_fallback_over_255_shards() {
        let packer = ResponsePacker::new();
        let data: Vec<u8> = vec![0x42; 8 * 1024 * 1024];
        let d = packer.surbs_needed(data.len());
        assert!(d > 255, "test requires >255 data fragments, got {d}");

        let surbs = make_test_surbs(d + 50);
        let result = packer.pack_response(1, &data, surbs);
        assert!(
            result.is_ok(),
            "should succeed with FEC fallback, not error"
        );
        let pack = result.unwrap();
        assert_eq!(
            pack.packets.len(),
            d,
            "should have {d} data-only packets (FEC skipped)"
        );
        assert!(pack.remaining.is_none());
    }

    #[test]
    fn test_fec_parity_clamped_to_255_limit() {
        let packer = ResponsePacker::new();
        let data = vec![0x42u8; 250 * ResponsePacker::usable_per_fragment()];
        let pack = packer
            .pack_response(2, &data, make_test_surbs(300))
            .unwrap();
        assert_eq!(pack.packets.len(), 255, "250 data and 5 parity shards");
    }

    #[test]
    fn spare_reply_blocks_carry_a_fixed_share_of_parity() {
        let packer = ResponsePacker::new();
        for (fragments, surbs, packets) in [(1, 45, 3), (1, 2, 2), (4, 45, 6), (8, 9, 9)] {
            let data = vec![1u8; fragments * RESPONSE_FRAGMENT_DATA_SIZE];
            let pack = packer
                .pack_response(3, &data, make_test_surbs(surbs))
                .unwrap();
            assert_eq!(pack.packets.len(), packets, "{fragments} with {surbs}");
        }
    }

    #[test]
    fn test_multi_round_continuation() {
        let packer = ResponsePacker::new();
        let data: Vec<u8> = (0..300_000).map(|i| (i % 256) as u8).collect();
        let d = packer.surbs_needed(data.len());
        assert!(d >= 10, "test requires at least 10 data fragments, got {d}");

        let surbs = make_test_surbs(3);
        let r1 = packer.pack_response(7, &data, surbs).unwrap();
        assert_eq!(r1.packets.len(), 3);
        let p1 = r1.remaining.expect("round 1 should have remaining");
        assert_eq!(p1.continuation.fragments_already_sent, 2);

        let surbs = make_test_surbs(3);
        let r2 = packer.pack_continuation(7, &p1, surbs).unwrap();
        assert_eq!(r2.packets.len(), 3);
        let p2 = r2.remaining.expect("round 2 should have remaining");
        assert_eq!(p2.continuation.fragments_already_sent, 4);

        let surbs = make_test_surbs(d - 4);
        let r3 = packer.pack_continuation(7, &p2, surbs).unwrap();
        let left = r3.remaining.expect("parity is kept");
        assert_eq!(left.data_fragments_left(), 0, "round 3 completes delivery");
        assert_eq!(r3.packets.len(), d - 4);
    }
}
