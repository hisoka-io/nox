//! A relay that is stopped sends on every packet it has accepted.
#![cfg(all(unix, feature = "dev-node"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use libp2p::multiaddr::Protocol;
use libp2p::{identity, PeerId};
use nox_core::models::topology::RelayerNode;
use nox_core::models::wire_id::PacketOrigin;
use nox_core::{IEventPublisher, IEventSubscriber, NoxEvent};
use nox_crypto::{build_multi_hop_packet, PathHop};
use nox_node::network::service::P2PService;
use nox_node::services::network_manager::TopologyManager;
use nox_node::telemetry::metrics::MetricsService;
use nox_node::{NodeStore, NoxConfig, TokioEventBus};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use x25519_dalek::{PublicKey, StaticSecret};

const PACKETS: usize = 30;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("address").port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepted_packets_leave_a_relay_that_stops() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (metrics_port, p2p_port) = (free_port(), free_port());
    let routing_key = StaticSecret::random_from_rng(rand::thread_rng());
    let p2p_key = identity::Keypair::generate_ed25519();
    let relay_peer = PeerId::from(p2p_key.public());
    let relay_addr = format!("/ip4/127.0.0.1/tcp/{p2p_port}/p2p/{relay_peer}");
    let p2p_bytes = p2p_key.try_into_ed25519().expect("ed25519").to_bytes();
    let config = dir.path().join("nox.toml");
    let text = format!(
        r#"
eth_rpc_url = "http://127.0.0.1:1"
chain_id = 31337
node_role = "relay"
benchmark_mode = true
routing_private_key = "{routing}"
p2p_private_key = "{p2p}"
p2p_port = {p2p_port}
p2p_listen_addr = "127.0.0.1"
metrics_port = {metrics_port}
db_path = "{dir}/db"

[relayer]
mix_delay_ms = 500.0
cover_traffic_rate = 0.0
drop_traffic_rate = 0.0
"#,
        routing = hex::encode(routing_key.to_bytes()),
        p2p = hex::encode(&p2p_bytes[..32]),
        dir = dir.path().display()
    );
    std::fs::write(&config, text).expect("write config");
    let mut relay = tokio::process::Command::from(Command::new(env!("CARGO_BIN_EXE_nox")))
        .arg("--config")
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start nox");
    while tokio::net::TcpStream::connect(("127.0.0.1", metrics_port))
        .await
        .is_err()
    {
        assert!(relay.try_wait().unwrap().is_none(), "the node exited");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The port opens before the rest of the node runs.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // The neighbour that sends the packets is also their next hop.
    let bus = TokioEventBus::new(4096);
    let publisher: Arc<dyn IEventPublisher> = Arc::new(bus.clone());
    let subscriber: Arc<dyn IEventSubscriber> = Arc::new(bus.clone());
    let db = Arc::new(NodeStore::new(dir.path().join("peer")).expect("db"));
    let mut peer_config = NoxConfig::default();
    peer_config.p2p_port = 0;
    peer_config.p2p_listen_addr = "127.0.0.1".into();
    peer_config.p2p_identity_path = dir.path().join("peer.key").to_string_lossy().into_owned();
    let topology = Arc::new(TopologyManager::new(db.clone(), subscriber.clone(), None));
    topology
        .hydrate_from_snapshot(vec![RelayerNode::new(
            format!("0x{:040x}", 1),
            "00".repeat(32),
            relay_addr.clone(),
            "1000".into(),
            1,
        )])
        .await;
    let (tx, rx) = oneshot::channel();
    let mut service = P2PService::new(
        &peer_config,
        publisher,
        subscriber,
        db,
        MetricsService::new(),
        topology,
    )
    .await
    .expect("p2p service")
    .with_bind_signal(tx);
    tokio::spawn(async move { service.run().await });
    let (peer, addr) = rx.await.expect("bind");
    let mut events = bus.subscribe();
    let path = [
        PathHop {
            public_key: PublicKey::from(&routing_key),
            address: relay_addr.clone(),
        },
        PathHop {
            public_key: PublicKey::from(&StaticSecret::random_from_rng(rand::thread_rng())),
            address: addr.with(Protocol::P2p(peer)).to_string(),
        },
    ];
    bus.publish(NoxEvent::RelayerRegistered {
        address: format!("0x{:040x}", 1),
        sphinx_key: "00".into(),
        url: relay_addr.clone(),
        stake: "1000".into(),
        role: 1,
        ingress_url: None,
        metadata_url: None,
    })
    .expect("publish");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !matches!(events.recv().await, Ok(NoxEvent::PeerConnected { .. })) {}
    })
    .await
    .expect("connected");

    for i in 0..PACKETS {
        bus.publish(NoxEvent::SendPacket {
            next_hop_peer_id: relay_addr.clone(),
            packet_id: format!("packet-{i}"),
            data: build_multi_hop_packet(&path, b"payload", 0).expect("packet"),
            reply_handle: None,
            origin: PacketOrigin::Originated,
        })
        .expect("publish");
    }
    // Long enough to cross the link, short against the delay in the relay.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let pid = relay.id().expect("running").to_string();
    assert!(Command::new("kill").arg(pid).status().unwrap().success());

    let mut arrived = 0;
    let _ = tokio::time::timeout(Duration::from_secs(15), async {
        while arrived < PACKETS {
            if let Ok(NoxEvent::PacketReceived { .. }) = events.recv().await {
                arrived += 1;
            }
        }
    })
    .await;
    assert_eq!(arrived, PACKETS);
    let stopped = tokio::time::timeout(Duration::from_secs(10), relay.wait()).await;
    assert!(stopped.expect("stopped").unwrap().success());
}
