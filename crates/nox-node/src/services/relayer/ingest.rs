use super::worker::PacketMeta;
use crate::telemetry::metrics::MetricsService;
use async_channel::Sender;
use nox_core::{events::NoxEvent, traits::IEventSubscriber};
use nox_crypto::sphinx::packet::PACKET_SIZE;
use nox_crypto::sphinx::SphinxHeader;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// Parses incoming packets and hands them to the workers. Replay checks run in
/// the workers, after the header MAC is verified (see `WorkerStage`).
pub struct IngestStage {
    bus_subscriber: Arc<dyn IEventSubscriber>,
    worker_tx: Sender<(SphinxHeader, Vec<u8>, PacketMeta)>,
    metrics: MetricsService,
    cancel_token: Option<CancellationToken>,
}

impl IngestStage {
    pub fn new(
        bus_subscriber: Arc<dyn IEventSubscriber>,
        worker_tx: Sender<(SphinxHeader, Vec<u8>, PacketMeta)>,
        metrics: MetricsService,
    ) -> Self {
        Self {
            bus_subscriber,
            worker_tx,
            metrics,
            cancel_token: None,
        }
    }

    #[must_use]
    pub fn with_cancel_token(mut self, token: CancellationToken) -> Self {
        self.cancel_token = Some(token);
        self
    }

    pub async fn run(self) {
        info!("Relayer Ingest Stage active.");
        let mut rx = self.bus_subscriber.subscribe();

        loop {
            tokio::select! {
                event = rx.recv() => {
                    match event {
                        Ok(NoxEvent::PacketReceived {
                            packet_id, data, reply_handle, prev_peer, ..
                        }) => {
                            let meta = PacketMeta { packet_id, reply_handle, prev_peer };
                            self.handle_packet(meta, data).await;
                        }
                        Ok(_) => {} // Ignore other events
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!("Ingest bus lagged by {} events, continuing.", n);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            warn!("Event bus closed, Ingest Stage shutting down.");
                            break;
                        }
                    }
                }
                () = async {
                    match &self.cancel_token {
                        Some(token) => token.cancelled().await,
                        None => std::future::pending().await,
                    }
                } => {
                    info!("Ingest stage: graceful shutdown via cancellation token");
                    break;
                }
            }
        }
    }

    async fn handle_packet(&self, meta: PacketMeta, data: Vec<u8>) {
        // Every packet has the same size, so that none can be told apart by it.
        if data.len() != PACKET_SIZE {
            debug!(size = data.len(), "Packet dropped: wrong size");
            self.metrics
                .ingest_dropped_total
                .get_or_create(&vec![("reason".to_string(), "size".to_string())])
                .inc();
            return;
        }
        let (header, body) = match SphinxHeader::from_bytes(&data) {
            Ok(res) => res,
            Err(e) => {
                debug!(error = %e, "Invalid Sphinx packet structure");
                self.metrics
                    .ingest_dropped_total
                    .get_or_create(&vec![("reason".to_string(), "parse_error".to_string())])
                    .inc();
                return;
            }
        };

        // PoW is enforced at HTTP ingress, not here (Sphinx header transforms per hop).
        if let Err(e) = self.worker_tx.try_send((header, body.to_vec(), meta)) {
            if e.is_full() {
                debug!("Relayer overload: dropping packet due to backpressure");
                self.metrics
                    .ingest_dropped_total
                    .get_or_create(&vec![("reason".to_string(), "backpressure".to_string())])
                    .inc();
            } else {
                error!("Worker channel closed: {:?}", e);
            }
        } else {
            self.metrics
                .relayer_worker_queue_depth
                .set(self.worker_tx.len() as i64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::event_bus::TokioEventBus;

    #[tokio::test]
    async fn only_packets_of_the_exact_size_pass() {
        let (worker_tx, worker_rx) = async_channel::bounded(16);
        let subscriber: Arc<dyn IEventSubscriber> = Arc::new(TokioEventBus::new(64));
        let ingest = IngestStage::new(subscriber, worker_tx, MetricsService::new());
        let key = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::random_from_rng(
            rand::thread_rng(),
        ));
        let hop = nox_crypto::PathHop {
            public_key: key,
            address: "/ip4/127.0.0.1/tcp/9000".into(),
        };
        let packet = nox_crypto::build_multi_hop_packet(&[hop], b"payload", 0).expect("packet");
        for (extra, passed) in [(0, 1), (1, 0)] {
            let mut data = packet.clone();
            data.extend(vec![0; extra]);
            ingest.handle_packet(PacketMeta::local("p"), data).await;
            assert_eq!(worker_rx.len(), passed);
            while worker_rx.try_recv().is_ok() {}
        }
        let short = packet[..PACKET_SIZE - 1].to_vec();
        ingest.handle_packet(PacketMeta::local("p"), short).await;
        assert!(worker_rx.is_empty());
    }

    #[tokio::test]
    async fn test_ingest_stops_on_cancellation() {
        let bus = TokioEventBus::new(64);
        let subscriber: Arc<dyn IEventSubscriber> = Arc::new(bus);
        let (worker_tx, _worker_rx) = async_channel::bounded(16);
        let metrics = MetricsService::new();
        let token = CancellationToken::new();

        let ingest =
            IngestStage::new(subscriber, worker_tx, metrics).with_cancel_token(token.clone());

        let handle = tokio::spawn(async move {
            ingest.run().await;
        });

        // Give ingest time to start
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Cancel -- should exit gracefully
        token.cancel();

        let result = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        assert!(
            result.is_ok(),
            "IngestStage should exit within 2s after cancellation"
        );
    }
}
