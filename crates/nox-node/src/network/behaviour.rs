use libp2p::connection_limits::{self, ConnectionLimits};
use libp2p::request_response::ProtocolSupport;
use libp2p::{gossipsub, identify, ping, request_response, swarm::NetworkBehaviour};
use serde::{Deserialize, Serialize};

use super::admission::AdmissionGate;
use super::packet_codec::{PacketCodec, PACKET_PROTOCOL_V1, PACKET_PROTOCOL_V2};
use nox_core::models::handshake::Handshake;
use nox_core::models::topology::TopologySnapshot;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SphinxPacket {
    pub id: String,
    pub data: Vec<u8>,
}

/// Multiplexed over a single `RequestResponse` protocol for handshakes,
/// Sphinx packets, session resumption, and topology exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemMessage {
    Handshake(Handshake),
    Packet(SphinxPacket),
    HandshakeAck {
        accepted: bool,
        reason: Option<String>,
        /// Present only on successful handshake.
        session_ticket: Option<Vec<u8>>,
    },
    SessionResume {
        ticket: Vec<u8>,
    },
    Ack,
    TopologyRequest,
    TopologyResponse(TopologySnapshot),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GossipMessage {
    pub topic: String,
    pub content: Vec<u8>,
}

/// Field order is the order libp2p asks each behaviour to accept a new
/// connection, and the first refusal stops it. Behaviours that can refuse come
/// first: one listed later would refuse a connection that earlier behaviours
/// already registered, and `request_response` then keeps sending requests to
/// that connection, which never exists, so those packets are lost.
#[derive(NetworkBehaviour)]
pub struct NoxBehaviour {
    /// First, so registry admission is decided before other behaviours set up
    /// state for the connection.
    pub admission: AdmissionGate,
    /// Second, for the same reason: a connection over the per-peer or total
    /// limit is refused before any behaviour below has seen it.
    pub connection_limits: connection_limits::Behaviour,
    pub ping: ping::Behaviour,
    pub identify: identify::Behaviour,
    pub gossipsub: gossipsub::Behaviour,
    pub direct_message: request_response::Behaviour<PacketCodec>,
}

impl NoxBehaviour {
    pub fn new(
        local_key: libp2p::identity::Keypair,
        config: &crate::config::NetworkConfig,
        admission: AdmissionGate,
    ) -> Result<Self, String> {
        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(std::time::Duration::from_secs(config.gossip_heartbeat_secs))
            .validation_mode(gossipsub::ValidationMode::Strict)
            .build()
            .map_err(|e| format!("GossipSub config build failed: {e}"))?;

        let gossipsub = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(local_key.clone()),
            gossipsub_config,
        )
        .map_err(|e| format!("GossipSub behaviour init failed: {e}"))?;

        let rr_config = request_response::Config::default()
            .with_max_concurrent_streams(config.max_concurrent_streams);
        let direct_message = request_response::Behaviour::new(
            // In order of preference: nodes without version 2 get version 1.
            [PACKET_PROTOCOL_V2, PACKET_PROTOCOL_V1].map(|p| (p, ProtocolSupport::Full)),
            rr_config,
        );

        let identify = identify::Behaviour::new(identify::Config::new(
            "/nox/1.0.0".into(),
            local_key.public(),
        ));

        let ping = ping::Behaviour::new(
            ping::Config::new()
                .with_interval(std::time::Duration::from_secs(config.ping_interval_secs))
                .with_timeout(std::time::Duration::from_secs(config.ping_timeout_secs)),
        );

        let limits = ConnectionLimits::default()
            .with_max_established(Some(config.max_connections))
            .with_max_established_per_peer(Some(config.max_connections_per_peer));
        let connection_limits = connection_limits::Behaviour::new(limits);

        Ok(Self {
            admission,
            connection_limits,
            ping,
            identify,
            gossipsub,
            direct_message,
        })
    }
}
