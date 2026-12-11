//! TopologyManager unit tests: registration, removal, fingerprints, hydration.

use nox_core::models::topology::RelayerNode;
use nox_core::{events::NoxEvent, IEventPublisher, IEventSubscriber};
use nox_node::{services::network_manager::TopologyManager, NodeStore, TokioEventBus};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

fn make_storage() -> (Arc<NodeStore>, TempDir) {
    let dir = TempDir::new().expect("tempdir");
    let repo = Arc::new(NodeStore::new(dir.path()).expect("open NodeStore"));
    (repo, dir)
}

fn make_bus() -> Arc<TokioEventBus> {
    Arc::new(TokioEventBus::new(64))
}

fn registration_event(address: &str, role: u8) -> NoxEvent {
    NoxEvent::RelayerRegistered {
        address: address.to_string(),
        sphinx_key: "0xdeadbeef".to_string(),
        url: format!("/ip4/127.0.0.1/tcp/{}", 9000 + role as u16),
        stake: "1000000000000000000".to_string(),
        role,
        ingress_url: None,
        metadata_url: None,
    }
}

async fn spawn_manager() -> (
    Arc<TopologyManager>,
    Arc<TokioEventBus>,
    tokio_util::sync::CancellationToken,
    TempDir,
) {
    let bus = make_bus();
    let (storage, dir) = make_storage();
    let subscriber: Arc<dyn IEventSubscriber> = bus.clone();
    let cancel = tokio_util::sync::CancellationToken::new();

    let mgr = Arc::new(TopologyManager::with_cancel_token(
        storage,
        subscriber,
        None,
        cancel.clone(),
    ));

    let mgr_clone = mgr.clone();
    tokio::spawn(async move { mgr_clone.run().await });
    // The manager subscribes inside `run`; events published before that are lost.
    wait_for("topology manager subscribed", || {
        bus.publish(NoxEvent::NodeStarted { timestamp: 0 })
            .is_ok_and(|receivers| receivers > 0)
    })
    .await;

    (mgr, bus, cancel, dir)
}

/// Polls `cond` until it holds; fails the test after 10 s. Event handling includes database
/// commits, so a slow runner can take far longer than a fixed sleep allows.
async fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let polled = tokio::time::timeout(Duration::from_secs(10), async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(polled.is_ok(), "timed out waiting for: {what}");
}

/// Registering a node makes it visible in `get_nodes_in_layer` and `lookup_by_address`.
#[tokio::test]
async fn test_topology_registration_adds_node() {
    let (mgr, bus, cancel, _dir) = spawn_manager().await;

    // role=2 -> always layer 2 (exit)
    bus.publish(registration_event(
        "0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa",
        2,
    ))
    .expect("publish");

    wait_for("registration applied", || {
        (0..3).all(|layer| mgr.get_nodes_in_layer(layer).len() == 1)
            && mgr.get_all_nodes().len() == 1
            && mgr
                .lookup_by_address("0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa")
                .is_some()
    })
    .await;

    cancel.cancel();
}

/// Removing a node via the event bus clears it from the layer map and address index.
#[tokio::test]
async fn test_topology_removal_clears_node() {
    let (mgr, bus, cancel, _dir) = spawn_manager().await;

    let addr = "0xBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBbBb";

    bus.publish(registration_event(addr, 2))
        .expect("publish register");
    wait_for("registration applied", || {
        (0..3).all(|layer| mgr.get_nodes_in_layer(layer).len() == 1)
            && mgr.lookup_by_address(addr).is_some()
    })
    .await;

    bus.publish(NoxEvent::RelayerRemoved {
        address: addr.to_string(),
    })
    .expect("publish remove");
    wait_for("removal applied", || {
        (0..3).all(|layer| mgr.get_nodes_in_layer(layer).is_empty())
            && mgr.lookup_by_address(addr).is_none()
    })
    .await;

    cancel.cancel();
}

/// XOR fingerprint is self-inverse: register then remove restores original.
#[tokio::test]
async fn test_topology_fingerprint_self_inverse() {
    let (mgr, bus, cancel, _dir) = spawn_manager().await;

    let initial_fp = mgr.get_current_fingerprint();

    let addr = "0xCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCcCc";

    bus.publish(registration_event(addr, 2)).expect("publish");
    wait_for("registration changes the fingerprint", || {
        mgr.lookup_by_address(addr).is_some() && mgr.get_current_fingerprint() != initial_fp
    })
    .await;

    bus.publish(NoxEvent::RelayerRemoved {
        address: addr.to_string(),
    })
    .expect("remove");
    // XOR is self-inverse: removal must restore the initial fingerprint.
    wait_for("removal restores the initial fingerprint", || {
        mgr.lookup_by_address(addr).is_none() && mgr.get_current_fingerprint() == initial_fp
    })
    .await;

    cancel.cancel();
}

/// `compute_topology_fingerprint` is order-independent (XOR is commutative).
#[test]
fn test_compute_fingerprint_deterministic_and_order_independent() {
    let addrs = vec![
        "0x1111111111111111111111111111111111111111".to_string(),
        "0x2222222222222222222222222222222222222222".to_string(),
        "0x3333333333333333333333333333333333333333".to_string(),
    ];

    let fp_abc = TopologyManager::compute_topology_fingerprint(&addrs);

    let addrs_reversed = {
        let mut v = addrs.clone();
        v.reverse();
        v
    };
    let fp_cba = TopologyManager::compute_topology_fingerprint(&addrs_reversed);

    assert_eq!(fp_abc, fp_cba);

    let mut addrs_plus = addrs.clone();
    addrs_plus.push("0x4444444444444444444444444444444444444444".to_string());
    let fp_plus = TopologyManager::compute_topology_fingerprint(&addrs_plus);

    assert_ne!(fp_abc, fp_plus);
}

/// `hydrate_from_snapshot` replaces the entire topology atomically.
#[tokio::test]
async fn test_topology_hydrate_from_snapshot() {
    let (mgr, bus, cancel, _dir) = spawn_manager().await;

    bus.publish(registration_event(
        "0xOLDADDR00000000000000000000000000000000",
        2,
    ))
    .expect("publish");
    // The in-memory update must land before the snapshot, or it would land on top of it.
    wait_for("registration applied", || {
        mgr.lookup_by_address("0xOLDADDR00000000000000000000000000000000")
            .is_some()
    })
    .await;

    let snapshot: Vec<RelayerNode> = vec![
        {
            let mut n = RelayerNode::new(
                "0x1111111111111111111111111111111111111111".to_string(),
                "0xkey1".to_string(),
                "/ip4/10.0.0.1/tcp/9001".to_string(),
                "1".to_string(),
                2,
            );
            n.layer = 2;
            n
        },
        {
            let mut n = RelayerNode::new(
                "0x2222222222222222222222222222222222222222".to_string(),
                "0xkey2".to_string(),
                "/ip4/10.0.0.2/tcp/9002".to_string(),
                "1".to_string(),
                2,
            );
            n.layer = 2;
            n
        },
        {
            let mut n = RelayerNode::new(
                "0x3333333333333333333333333333333333333333".to_string(),
                "0xkey3".to_string(),
                "/ip4/10.0.0.3/tcp/9003".to_string(),
                "1".to_string(),
                2,
            );
            n.layer = 2;
            n
        },
    ];

    mgr.hydrate_from_snapshot(snapshot.clone()).await;

    let old = mgr.lookup_by_address("0xOLDADDR00000000000000000000000000000000");
    assert!(old.is_none());

    let layer2 = mgr.get_nodes_in_layer(2);
    assert_eq!(layer2.len(), 3);

    let expected_fp = TopologyManager::compute_topology_fingerprint(
        &snapshot
            .iter()
            .map(|n| n.address.clone())
            .collect::<Vec<_>>(),
    );
    assert_eq!(mgr.get_current_fingerprint(), expected_fp);

    cancel.cancel();
}

#[tokio::test]
async fn test_hydrate_places_nodes_by_role() {
    let (db, _dir) = make_storage();
    let sub: Arc<dyn IEventSubscriber> = make_bus();
    let tm = TopologyManager::new(db, sub, None);

    // Create a snapshot with nodes across all layers
    let nodes = vec![
        RelayerNode {
            address: "0x1111111111111111111111111111111111111111".to_string(),
            sphinx_key: "aa".repeat(32),
            url: "/ip4/127.0.0.1/tcp/9001".to_string(),
            stake: "1000".to_string(),
            last_seen: 0,
            is_privileged: false,
            layer: 0,
            role: 1, // Relay
            ingress_url: None,
            metadata_url: None,
        },
        RelayerNode {
            address: "0x2222222222222222222222222222222222222222".to_string(),
            sphinx_key: "bb".repeat(32),
            url: "/ip4/127.0.0.1/tcp/9002".to_string(),
            stake: "1000".to_string(),
            last_seen: 0,
            is_privileged: false,
            layer: 1,
            role: 1, // Relay
            ingress_url: None,
            metadata_url: None,
        },
        RelayerNode {
            address: "0x3333333333333333333333333333333333333333".to_string(),
            sphinx_key: "cc".repeat(32),
            url: "/ip4/127.0.0.1/tcp/9003".to_string(),
            stake: "1000".to_string(),
            last_seen: 0,
            is_privileged: false,
            layer: 2,
            role: 2, // Exit
            ingress_url: None,
            metadata_url: None,
        },
    ];

    // Hydrate
    tm.hydrate_from_snapshot(nodes.clone()).await;

    let l0 = tm.get_nodes_in_layer(0);
    let l1 = tm.get_nodes_in_layer(1);
    let l2 = tm.get_nodes_in_layer(2);
    assert_eq!(l0.len(), 3);
    assert_eq!(l1.len(), 3);
    assert_eq!(l2.len(), 1);
    assert_eq!(l2[0].role, 2);

    let fp = tm.get_current_fingerprint();
    let addresses: Vec<String> = nodes.iter().map(|n| n.address.clone()).collect();
    let expected_fp = TopologyManager::compute_topology_fingerprint(&addresses);
    assert_eq!(fp, expected_fp);

    let all = tm.get_all_nodes();
    assert_eq!(all.len(), 3);
}

#[tokio::test]
async fn test_hydrate_overwrites_previous() {
    let (db, _dir) = make_storage();
    let sub: Arc<dyn IEventSubscriber> = make_bus();
    let tm = TopologyManager::new(db, sub, None);

    // First hydration: 2 nodes
    let nodes_v1 = vec![
        RelayerNode {
            address: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            sphinx_key: "11".repeat(32),
            url: "/ip4/10.0.0.1/tcp/9001".to_string(),
            stake: "500".to_string(),
            last_seen: 0,
            is_privileged: false,
            layer: 0,
            role: 1,
            ingress_url: None,
            metadata_url: None,
        },
        RelayerNode {
            address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            sphinx_key: "22".repeat(32),
            url: "/ip4/10.0.0.2/tcp/9002".to_string(),
            stake: "500".to_string(),
            last_seen: 0,
            is_privileged: false,
            layer: 2,
            role: 2,
            ingress_url: None,
            metadata_url: None,
        },
    ];
    tm.hydrate_from_snapshot(nodes_v1).await;
    assert_eq!(tm.get_all_nodes().len(), 2);

    let fp_v1 = tm.get_current_fingerprint();

    // Second hydration: 1 different node -- should completely replace
    let nodes_v2 = vec![RelayerNode {
        address: "0xcccccccccccccccccccccccccccccccccccccccc".to_string(),
        sphinx_key: "33".repeat(32),
        url: "/ip4/10.0.0.3/tcp/9003".to_string(),
        stake: "1000".to_string(),
        last_seen: 0,
        is_privileged: false,
        layer: 1,
        role: 3,
        ingress_url: None,
        metadata_url: None,
    }];
    tm.hydrate_from_snapshot(nodes_v2).await;

    assert_eq!(tm.get_all_nodes().len(), 1);
    assert_eq!(tm.get_nodes_in_layer(0).len(), 1);
    assert_eq!(tm.get_nodes_in_layer(1).len(), 1);
    assert_eq!(tm.get_nodes_in_layer(2).len(), 1);

    let fp_v2 = tm.get_current_fingerprint();
    assert_ne!(fp_v1, fp_v2);
}
