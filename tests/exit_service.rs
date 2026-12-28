//! ExitService payload dispatch tests (simulation mode, no Ethereum handler).

use nox_core::{
    models::payloads::{encode_payload, RelayerPayload, ServiceRequest},
    IEventPublisher, IEventSubscriber, NoxEvent,
};
use nox_crypto::{PathHop, Surb};
use nox_node::{
    config::HttpConfig,
    services::{
        exit::ExitService,
        handlers::{echo::EchoHandler, traffic::TrafficHandler},
        response_packer::ResponsePacker,
    },
    telemetry::metrics::MetricsService,
    TokioEventBus,
};
use std::sync::Arc;
use std::time::Duration;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519SecretKey};

fn make_bus() -> Arc<TokioEventBus> {
    Arc::new(TokioEventBus::new(256))
}

fn make_surbs(count: usize) -> Vec<Surb> {
    let mut rng = rand::thread_rng();
    let sk = X25519SecretKey::random_from_rng(&mut rng);
    let path = vec![PathHop {
        public_key: X25519PublicKey::from(&sk),
        address: "/ip4/127.0.0.1/tcp/9100".to_string(),
    }];
    (0..count)
        .map(|_| {
            let id: [u8; 16] = rand::random();
            let (surb, _) = Surb::new(&path, id, 0).expect("SURB creation failed");
            surb
        })
        .collect()
}

fn make_service() -> (ExitService, Arc<TokioEventBus>) {
    let bus = make_bus();
    let publisher: Arc<dyn IEventPublisher> = bus.clone();
    let subscriber: Arc<dyn IEventSubscriber> = bus.clone();

    let metrics = MetricsService::new();
    let packer = Arc::new(ResponsePacker::new());
    let echo = Arc::new(EchoHandler::new(packer.clone(), publisher.clone()));
    let traffic = Arc::new(TrafficHandler {
        metrics: metrics.clone(),
    });
    let http = Arc::new(nox_node::services::handlers::http::HttpHandler::new(
        HttpConfig::default(),
        packer.clone(),
        publisher.clone(),
        metrics.clone(),
    ));

    let svc =
        ExitService::simulation(subscriber, traffic, http, echo, metrics).with_publisher(publisher);

    (svc, bus)
}

fn anon_request(req: &ServiceRequest, surbs: Vec<Surb>) -> Vec<u8> {
    let inner = encode_payload(req).expect("encode inner");
    let payload = RelayerPayload::AnonymousRequest {
        inner,
        reply_surbs: surbs,
    };
    encode_payload(&payload).expect("encode outer")
}

/// Echo request through the full ExitService dispatch path produces `SendPacket`.
#[tokio::test]
async fn test_exit_service_echo_produces_send_packet() {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let surbs = make_surbs(2);
    let payload_bytes = anon_request(
        &ServiceRequest::Echo {
            data: b"hello".to_vec(),
        },
        surbs,
    );

    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-echo-1".to_string(),
        payload: payload_bytes,
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");

    let event = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match rx.recv().await {
                Ok(NoxEvent::SendPacket {
                    packet_id,
                    reply_handle: Some(handle),
                    ..
                }) if packet_id == nox_core::models::wire_id::reply_wire_id(&handle) => {
                    return packet_id;
                }
                Ok(_) => continue,
                Err(_) => panic!("channel closed"),
            }
        }
    })
    .await
    .expect("timeout waiting for SendPacket");

    assert!(
        event.starts_with("reply-0-") && event.len() == "reply-0-".len() + 32,
        "expected a reply-0- identifier, got: {event}"
    );
    cancel.cancel();
}

/// Sends an echo request that waits `hold_ms`, and returns how long the first reply took.
async fn held_echo(hold_ms: u32) -> Option<Duration> {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();
    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let payload = RelayerPayload::HeldRequest {
        hold_ms,
        inner: encode_payload(&ServiceRequest::Echo {
            data: b"hello".to_vec(),
        })
        .expect("encode inner"),
        reply_surbs: make_surbs(2),
    };
    let sent = std::time::Instant::now();
    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "held".to_string(),
        payload: encode_payload(&payload).expect("encode outer"),
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");
    let reply = tokio::time::timeout(Duration::from_secs(3), async {
        while !matches!(rx.recv().await, Ok(NoxEvent::SendPacket { .. })) {}
        sent.elapsed()
    });
    let reply = reply.await.ok();
    cancel.cancel();
    reply
}

#[tokio::test]
async fn a_held_request_is_answered_after_its_wait() {
    assert!(held_echo(400).await.expect("reply") >= Duration::from_millis(400));
    assert!(held_echo(0).await.expect("reply") < Duration::from_millis(400));
}

#[tokio::test]
async fn a_request_that_asks_for_too_long_a_wait_is_dropped() {
    assert_eq!(held_echo(2_001).await, None);
}

/// Dummy payload routes to traffic handler -- no `SendPacket` emitted.
#[tokio::test]
async fn test_exit_service_dummy_payload_no_send_packet() {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let payload_bytes = encode_payload(&RelayerPayload::Dummy {
        padding: vec![0u8; 64],
    })
    .expect("encode");

    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-dummy-1".to_string(),
        payload: payload_bytes,
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");

    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut got_send_packet = false;
    while let Ok(event) = rx.try_recv() {
        if matches!(event, NoxEvent::SendPacket { .. }) {
            got_send_packet = true;
        }
    }
    assert!(
        !got_send_packet,
        "Dummy payload must not produce SendPacket"
    );
    cancel.cancel();
}

/// Heartbeat payload is handled without panicking or emitting `SendPacket`.
#[tokio::test]
async fn test_exit_service_heartbeat_no_send_packet() {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let payload_bytes = encode_payload(&RelayerPayload::Heartbeat {
        id: 42,
        timestamp: 1_700_000_000,
    })
    .expect("encode");

    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-hb-1".to_string(),
        payload: payload_bytes,
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");

    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut got_send_packet = false;
    while let Ok(event) = rx.try_recv() {
        if matches!(event, NoxEvent::SendPacket { .. }) {
            got_send_packet = true;
        }
    }
    assert!(!got_send_packet, "Heartbeat must not produce SendPacket");
    cancel.cancel();
}

/// Garbage/undecodable payload is silently dropped -- no panic, no `SendPacket`.
#[tokio::test]
async fn test_exit_service_garbage_payload_ignored() {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let garbage: Vec<u8> = (0..200).map(|_| rand::random::<u8>()).collect();

    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-garbage-1".to_string(),
        payload: garbage,
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");

    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut got_send_packet = false;
    while let Ok(event) = rx.try_recv() {
        if matches!(event, NoxEvent::SendPacket { .. }) {
            got_send_packet = true;
        }
    }
    assert!(
        !got_send_packet,
        "Garbage payload must not produce SendPacket"
    );
    cancel.cancel();
}

/// `ServiceResponse` (client-bound) is silently dropped at the exit node.
#[tokio::test]
async fn test_exit_service_service_response_ignored() {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let resp = RelayerPayload::ServiceResponse {
        request_id: 99,
        fragment: nox_core::protocol::fragmentation::Fragment {
            message_id: 1,
            sequence: 0,
            total_fragments: 1,
            data: b"for client".to_vec(),
            fec: None,
        },
    };
    let payload_bytes = encode_payload(&resp).expect("encode");

    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-resp-1".to_string(),
        payload: payload_bytes,
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");

    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut got_send_packet = false;
    while let Ok(event) = rx.try_recv() {
        if matches!(event, NoxEvent::SendPacket { .. }) {
            got_send_packet = true;
        }
    }
    assert!(
        !got_send_packet,
        "ServiceResponse must not produce SendPacket"
    );
    cancel.cancel();
}

/// Sends an echo request as a single forward fragment and reports whether the
/// exit answered it.
async fn single_fragment_echo_answered(with_fec: bool) -> bool {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let inner = anon_request(
        &ServiceRequest::Echo {
            data: b"fragmented".to_vec(),
        },
        make_surbs(2),
    );
    // A well-formed 1-of-1 FEC header that would reassemble to the same bytes.
    let fec = with_fec.then_some(nox_core::FecInfo {
        data_shard_count: 1,
        original_data_len: inner.len() as u64,
    });
    let payload = encode_payload(&RelayerPayload::Fragment {
        frag: nox_core::protocol::fragmentation::Fragment {
            message_id: 7,
            sequence: 0,
            total_fragments: 1,
            fec,
            data: inner,
        },
    })
    .expect("encode fragment");

    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-frag-1".to_string(),
        payload,
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");

    let answered = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            match rx.recv().await {
                Ok(NoxEvent::SendPacket { .. }) => return true,
                Ok(_) => continue,
                Err(_) => return false,
            }
        }
    })
    .await
    .unwrap_or(false);
    cancel.cancel();
    answered
}

/// A plain forward fragment is reassembled and dispatched.
#[tokio::test]
async fn test_exit_service_forward_fragment_dispatched() {
    assert!(single_fragment_echo_answered(false).await);
}

/// FEC is only used on responses; the exit drops forward fragments that carry it.
#[tokio::test]
async fn test_exit_service_forward_fec_fragment_rejected() {
    assert!(!single_fragment_echo_answered(true).await);
}

/// `NeedMoreSurbs` at the exit node is a routing anomaly -- silently dropped.
#[tokio::test]
async fn test_exit_service_need_more_surbs_ignored() {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let payload_bytes = encode_payload(&RelayerPayload::NeedMoreSurbs {
        request_id: 7,
        fragments_remaining: 3,
    })
    .expect("encode");

    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-nms-1".to_string(),
        payload: payload_bytes,
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");

    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut got_send_packet = false;
    while let Ok(event) = rx.try_recv() {
        if matches!(event, NoxEvent::SendPacket { .. }) {
            got_send_packet = true;
        }
    }
    assert!(
        !got_send_packet,
        "NeedMoreSurbs must not produce SendPacket"
    );
    cancel.cancel();
}

/// Multiple Echo requests all produce `SendPacket` events.
#[tokio::test]
async fn test_exit_service_multiple_echo_requests() {
    let (svc, bus) = make_service();
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    const N: usize = 5;
    for i in 0..N {
        let surbs = make_surbs(1);
        let payload_bytes = anon_request(
            &ServiceRequest::Echo {
                data: format!("msg-{i}").into_bytes(),
            },
            surbs,
        );
        bus.publish(NoxEvent::PayloadDecrypted {
            packet_id: format!("pkt-multi-{i}"),
            payload: payload_bytes,
            reply_handle: None,
            delivery: None,
        })
        .expect("publish");
    }

    let mut count = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

    while count < N {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(NoxEvent::SendPacket {
                packet_id,
                reply_handle: Some(handle),
                ..
            })) if packet_id == nox_core::models::wire_id::reply_wire_id(&handle) => {
                count += 1;
            }
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }
    }

    assert_eq!(count, N, "Expected {N} SendPacket events, got {count}");
    cancel.cancel();
}

/// Accepts TCP connections and never answers, so a proxied HTTP request hangs.
async fn hanging_http_server() -> (String, tokio::task::JoinHandle<()>) {
    hanging_http_server_at("127.0.0.1").await
}

async fn hanging_http_server_at(ip: &str) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind((ip, 0))
        .await
        .expect("bind hanging server");
    let address = listener.local_addr().expect("hanging server address");
    let handle = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    (format!("http://{address}/slow"), handle)
}

fn make_service_with_lanes(
    workers: nox_node::config::ExitWorkerConfig,
) -> (ExitService, Arc<TokioEventBus>, MetricsService) {
    let http = HttpConfig {
        allow_private_ips: true,
        request_timeout_secs: 30,
        ..HttpConfig::default()
    };
    make_service_with_http(workers, http, 0)
}

fn make_service_with_http(
    workers: nox_node::config::ExitWorkerConfig,
    http: HttpConfig,
    per_destination: usize,
) -> (ExitService, Arc<TokioEventBus>, MetricsService) {
    let bus = make_bus();
    let publisher: Arc<dyn IEventPublisher> = bus.clone();
    let subscriber: Arc<dyn IEventSubscriber> = bus.clone();

    let metrics = MetricsService::new();
    let packer = Arc::new(ResponsePacker::new());
    let echo = Arc::new(EchoHandler::new(packer.clone(), publisher.clone()));
    let traffic = Arc::new(TrafficHandler {
        metrics: metrics.clone(),
    });
    let http = Arc::new(
        nox_node::services::handlers::http::HttpHandler::new(
            http,
            packer.clone(),
            publisher.clone(),
            metrics.clone(),
        )
        .with_destination_slots(nox_node::services::exit_limits::DestinationSlots::new(
            per_destination,
        )),
    );

    let svc = ExitService::simulation(subscriber, traffic, http, echo, metrics.clone())
        .with_publisher(publisher)
        .with_worker_config(workers);

    (svc, bus, metrics)
}

fn slow_http_request(url: &str) -> Vec<u8> {
    http_request(url, make_surbs(2))
}

fn http_request(url: &str, surbs: Vec<Surb>) -> Vec<u8> {
    anon_request(
        &ServiceRequest::HttpRequest {
            method: "GET".to_string(),
            url: url.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        },
        surbs,
    )
}

fn deliver(bus: &TokioEventBus, payload: Vec<u8>) {
    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "request".to_string(),
        payload,
        reply_handle: None,
        delivery: None,
    })
    .expect("publish");
}

/// Waits until a packet sealed with one of `surbs` leaves the exit.
async fn answered(
    rx: &mut tokio::sync::broadcast::Receiver<NoxEvent>,
    surbs: &[Surb],
    within: Duration,
) -> bool {
    tokio::time::timeout(within, async {
        loop {
            if let Ok(NoxEvent::SendPacket {
                reply_handle: Some(handle),
                ..
            }) = rx.recv().await
            {
                if surbs.iter().any(|surb| surb.id == handle) {
                    return;
                }
            }
        }
    })
    .await
    .is_ok()
}

/// A silent host keeps its own share of the exit's places. Requests to it above that share wait
/// without a place, so other hosts still get through.
#[tokio::test]
async fn a_silent_host_leaves_places_for_other_hosts() {
    let share = nox_node::config::DEFAULT_EXIT_DESTINATION_CONCURRENCY;
    let (silent, server) = hanging_http_server_at("127.0.0.2").await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.3", 0))
        .await
        .expect("bind");
    let upstream = format!("http://{}/", listener.local_addr().expect("address"));
    let router = axum::Router::new().route("/", axum::routing::get(|| async { "here" }));
    let upstream_task = tokio::spawn(async move { axum::serve(listener, router).await });
    let (svc, bus, _metrics) = make_service_with_http(
        nox_node::config::ExitWorkerConfig {
            proxy_concurrency: share + 1,
            ..Default::default()
        },
        HttpConfig {
            allow_private_ips: true,
            request_timeout_secs: 30,
            silence_timeout_secs: 3,
            ..HttpConfig::default()
        },
        share,
    );
    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    for _ in 0..share + 2 {
        deliver(&bus, slow_http_request(&silent));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for (url, within) in [(&upstream, 2), (&silent, 8)] {
        let mut rx = bus.subscribe();
        let surbs = make_surbs(2);
        deliver(&bus, http_request(url, surbs.clone()));
        assert!(answered(&mut rx, &surbs, Duration::from_secs(within)).await);
    }
    cancel.cancel();
    server.abort();
    upstream_task.abort();
}

/// A burst to one host is served in turn: every request reaches the host, and the host never has
/// more than its share of them open.
#[tokio::test]
async fn a_burst_to_one_host_is_served_in_turn() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    const BURST: usize = 40;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/", listener.local_addr().expect("address"));
    let (open, most, served) = <(Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>)>::default();
    let seen = (open, most.clone(), served.clone());
    let router = axum::Router::new().route(
        "/",
        axum::routing::get(move || {
            let (open, most, served) = seen.clone();
            async move {
                most.fetch_max(open.fetch_add(1, SeqCst) + 1, SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                open.fetch_sub(1, SeqCst);
                served.fetch_add(1, SeqCst);
                "here"
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let share = nox_node::config::DEFAULT_EXIT_DESTINATION_CONCURRENCY;
    let http = HttpConfig {
        allow_private_ips: true,
        ..HttpConfig::default()
    };
    let (svc, bus, _metrics) = make_service_with_http(Default::default(), http, share);
    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    for _ in 0..BURST {
        deliver(&bus, slow_http_request(&url));
    }
    let all = tokio::time::timeout(Duration::from_secs(8), async {
        while served.load(SeqCst) < BURST {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    assert!(all.await.is_ok(), "{} of {BURST}", served.load(SeqCst));
    assert_eq!(most.load(SeqCst), share, "requests open at the host");
    cancel.cancel();
    server.abort();
}

/// An upstream that accepts a request and stays silent is given up after
/// `http.silence_timeout_secs`, and the client hears about it.
#[tokio::test]
async fn a_silent_upstream_is_given_up_early() {
    let (silent, server) = hanging_http_server().await;
    let (svc, bus, _metrics) = make_service_with_http(
        Default::default(),
        HttpConfig {
            allow_private_ips: true,
            request_timeout_secs: 30,
            silence_timeout_secs: 1,
            ..HttpConfig::default()
        },
        0,
    );
    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    let mut rx = bus.subscribe();
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let surbs = make_surbs(2);
    deliver(&bus, http_request(&silent, surbs.clone()));
    assert!(answered(&mut rx, &surbs, Duration::from_secs(4)).await);
    cancel.cancel();
    server.abort();
}

/// A proxied HTTP request that never answers must not hold up other exit payloads.
#[tokio::test]
async fn test_exit_service_slow_http_does_not_block_echo() {
    let (url, server) = hanging_http_server().await;
    let (svc, bus, _metrics) = make_service_with_lanes(Default::default());
    let mut rx = bus.subscribe();

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-slow-http".to_string(),
        payload: slow_http_request(&url),
        reply_handle: None,
        delivery: None,
    })
    .expect("publish http");
    tokio::time::sleep(Duration::from_millis(50)).await;
    bus.publish(NoxEvent::PayloadDecrypted {
        packet_id: "pkt-echo-after-http".to_string(),
        payload: anon_request(
            &ServiceRequest::Echo {
                data: b"still here".to_vec(),
            },
            make_surbs(2),
        ),
        reply_handle: None,
        delivery: None,
    })
    .expect("publish echo");

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match rx.recv().await {
                Ok(NoxEvent::SendPacket {
                    packet_id,
                    reply_handle: Some(handle),
                    ..
                }) if packet_id == nox_core::models::wire_id::reply_wire_id(&handle) => {
                    return;
                }
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => panic!("channel closed"),
            }
        }
    })
    .await
    .expect("echo was blocked behind the slow HTTP request");
    cancel.cancel();
    server.abort();
}

/// When a lane's workers and queue are full, further requests are counted and answered with
/// "busy" instead of stalling the bus loop.
#[tokio::test]
async fn test_exit_service_full_lane_answers_busy_and_counts() {
    let (url, server) = hanging_http_server().await;
    let (svc, bus, metrics) = make_service_with_lanes(nox_node::config::ExitWorkerConfig {
        proxy_concurrency: 1,
        queue_capacity: 1,
        ..Default::default()
    });

    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = svc.with_cancel_token(cancel.clone());
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    for _ in 0..2 {
        deliver(&bus, slow_http_request(&url));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut rx = bus.subscribe();
    let surbs = make_surbs(2);
    deliver(&bus, http_request(&url, surbs.clone()));
    assert!(answered(&mut rx, &surbs, Duration::from_secs(2)).await);

    let dropped = metrics
        .exit_payloads_dropped_total
        .get_or_create(&vec![
            ("lane".to_string(), "proxy".to_string()),
            ("reason".to_string(), "queue_full".to_string()),
        ])
        .get();
    assert_eq!(dropped, 1, "one request in flight, one queued, one refused");
    assert_eq!(
        metrics
            .exit_lane_inflight
            .get_or_create(&vec![("lane".to_string(), "proxy".to_string())])
            .get(),
        1
    );
    cancel.cancel();
    server.abort();
}

/// A response that waits for SURBs only ever uses SURBs sent for it. The exit numbers web
/// requests at random, so SURBs filed under any other number stay unused.
#[tokio::test]
async fn surbs_filed_under_a_guessed_number_do_not_receive_the_response() {
    let body = "x".repeat(400_000);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/", listener.local_addr().expect("address"));
    let router = axum::Router::new().route("/", axum::routing::get(move || async move { body }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await });

    let bus = make_bus();
    let publisher: Arc<dyn IEventPublisher> = bus.clone();
    let metrics = MetricsService::new();
    let packer = Arc::new(ResponsePacker::new());
    let pending = ExitService::new_pending_map();
    let accumulator = ExitService::new_surb_accumulator();
    let http = nox_node::services::handlers::http::HttpHandler::new(
        HttpConfig {
            allow_private_ips: true,
            ..HttpConfig::default()
        },
        packer.clone(),
        publisher.clone(),
        metrics.clone(),
    )
    .with_stash_remaining(ExitService::make_stash_closure(
        pending.clone(),
        accumulator.clone(),
        packer.clone(),
        publisher.clone(),
    ));
    let cancel = tokio_util::sync::CancellationToken::new();
    let svc = ExitService::simulation(
        bus.clone(),
        Arc::new(TrafficHandler {
            metrics: metrics.clone(),
        }),
        Arc::new(http),
        Arc::new(EchoHandler::new(packer, publisher.clone())),
        metrics,
    )
    .with_publisher(publisher)
    .with_pending_replenishments(pending.clone())
    .with_surb_accumulator(accumulator)
    .with_cancel_token(cancel.clone());
    let mut rx = bus.subscribe();
    tokio::spawn(async move { svc.run().await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let deliver = |packet_id: &str, payload| {
        bus.publish(NoxEvent::PayloadDecrypted {
            packet_id: packet_id.to_string(),
            payload,
            reply_handle: None,
            delivery: None,
        })
        .expect("publish");
    };

    let packet_id = "http-abc0000000000001";
    let strangers = make_surbs(5);
    let guess = u64::from_le_bytes(*b"http-abc");
    deliver(
        "http-def0000000000002",
        anon_request(
            &ServiceRequest::ReplenishSurbs {
                request_id: guess,
                surbs: strangers.clone(),
            },
            vec![],
        ),
    );
    let own = make_surbs(3);
    deliver(
        packet_id,
        anon_request(
            &ServiceRequest::HttpRequest {
                method: "GET".to_string(),
                url,
                headers: Vec::new(),
                body: Vec::new(),
            },
            own.clone(),
        ),
    );

    let mut used = Vec::new();
    while let Ok(event) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
        if let Ok(NoxEvent::SendPacket {
            reply_handle: Some(handle),
            ..
        }) = event
        {
            used.push(handle);
        }
    }
    cancel.cancel();
    server.abort();
    assert!(own.iter().all(|surb| used.contains(&surb.id)));
    let leaked = strangers.iter().filter(|surb| used.contains(&surb.id));
    assert_eq!(leaked.count(), 0, "a stranger received the response");
    assert_eq!(
        pending.lock().len(),
        1,
        "the response waits for its own SURBs"
    );
}
