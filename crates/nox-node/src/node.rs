use crate::blockchain::executor::ChainExecutor;
use crate::blockchain::observer::{ChainObserver, ObservedChain};
use crate::blockchain::registry_scope::{
    enforce_registry_scope, fetch_registry_fingerprint, log_registry_scope_outcome, registry_scope,
};
use crate::blockchain::registry_sync::RegistryReconciler;
use crate::blockchain::tx_manager::TransactionManager;
use crate::config::NoxConfig;
use crate::infra::event_bus::TokioEventBus;
use crate::infra::storage::NodeStore;
use crate::ingress::claim::ClaimSettings;
use crate::ingress::http_server::{IngressServer, IngressState};
use crate::ingress::response_buffer::ResponseBuffer;
use crate::ingress::response_router::ResponseRouter;
use crate::network::service::P2PService;
use crate::telemetry::adapter::MetricsAdapter;
use crate::telemetry::metrics::MetricsService;
use nox_core::events::NoxEvent;
use nox_core::models::topology::TopologySnapshot;
use nox_core::traits::{IEventPublisher, IEventSubscriber};

use crate::services::exit::ExitService;
use crate::services::mixing::{NoMixStrategy, PoissonMixStrategy};
use crate::services::network_manager::TopologyManager;
use crate::services::relayer::RelayerService;
use crate::services::traffic_shaping::TrafficShapingService;

use axum::{extract::State, middleware, routing::get, Json, Router};
use prometheus_client::encoding::text::encode;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct BenchAdminState {
    publisher: Arc<dyn IEventPublisher>,
}

#[derive(Clone)]
struct TopologyApiState {
    topology: Arc<TopologyManager>,
    pow_difficulty: u32,
    observed_chain: Option<Arc<ObservedChain>>,
    liveness_window_secs: u64,
}
use tracing::{error, info, warn};

/// Longest wait for the P2P service, which stops last.
const NETWORK_STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// How long shutdown waits for service tasks before aborting them.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// The metrics service and the two tasks behind it.
struct MetricsTasks {
    service: MetricsService,
    adapter: MetricsAdapter,
    server: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
}

pub struct NoxNode;

impl NoxNode {
    pub async fn run(config: NoxConfig) -> anyhow::Result<()> {
        info!("Starting NOX node (role: {:?})...", config.node_role);

        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let location = info.location().map_or_else(
                || "<unknown>".to_string(),
                |loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
            );
            let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "Box<dyn Any>".to_string()
            };
            // Use eprintln here because tracing may not be available during panic unwind
            eprintln!("PANIC at {location}: {payload}");
            default_hook(info);
        }));

        crate::infra::fd_limit::ensure_fd_budget(&config)
            .map_err(|e| anyhow::anyhow!("Open-file limit check failed: {e}"))?;

        let shutdown_token = CancellationToken::new();
        let mut join_set = JoinSet::new();

        info!("Initializing Persistence Layer at {}...", config.db_path);
        Self::compact_on_start(&config);
        let db = match NodeStore::new(&config.db_path) {
            Ok(d) => Arc::new(d),
            Err(e) => {
                error!("Database init failed: {}", e);
                return Err(anyhow::anyhow!(e));
            }
        };

        // Must run before any persisted peer or cursor is read: a volume that
        // followed another registry would otherwise resume its cursor and serve
        // its node set.
        let registry_configured =
            config.registry_contract_address != "0x0000000000000000000000000000000000000000";
        if registry_configured {
            let scope = registry_scope(config.chain_id, &config.registry_contract_address)
                .map_err(|e| anyhow::anyhow!(e))?;
            let outcome = enforce_registry_scope(
                db.as_ref(),
                config.chain_id,
                &config.registry_contract_address,
            )
            .await
            .map_err(|e| anyhow::anyhow!("Registry scope check failed: {e}"))?;
            log_registry_scope_outcome(
                &outcome,
                &scope,
                config.chain_start_block,
                !config.bootstrap_topology_urls.is_empty(),
            );
        }

        info!("Initializing Event Bus...");
        let event_bus = TokioEventBus::new(4096);
        let bus_publisher: Arc<dyn IEventPublisher> = Arc::new(event_bus.clone());
        let bus_subscriber: Arc<dyn IEventSubscriber> = Arc::new(event_bus.clone());

        let topology_manager = Arc::new(TopologyManager::with_cancel_token(
            db.clone(),
            bus_subscriber.clone(),
            None,
            shutdown_token.clone(),
        ));

        topology_manager.hydrate_from_storage().await;
        let observed_chain = Arc::new(ObservedChain::default());

        let node_id = format!("nox:{}", config.metrics_port);
        let bench_publisher = if config.benchmark_mode_active() {
            Some(bus_publisher.clone())
        } else {
            None
        };
        let MetricsTasks {
            service: metrics_service,
            adapter: metrics_adapter,
            server: metrics_server,
        } = Self::build_metrics(
            config.metrics_port,
            bus_subscriber.clone(),
            topology_manager.clone(),
            node_id,
            bench_publisher,
            config.min_pow_difficulty,
            Some(observed_chain.clone()),
            &config.ingress.cors_allowed_origins,
            config.network.topology_liveness_window_secs,
            &shutdown_token,
        );
        join_set.spawn(async move { metrics_adapter.run().await });
        join_set.spawn(metrics_server);
        if config.relayer.surb_formats.v2_enabled() {
            metrics_service.add_capability("surb_v2");
        }
        if config.ingress.max_steady_clients > 0 {
            metrics_service.add_capability("steady_replies");
        }
        if config.node_role.is_exit_capable() && config.exit_workers.held_capacity > 0 {
            metrics_service.add_capability("held_requests");
        }

        let start_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        metrics_service.node_start_time_seconds.set(start_epoch);

        let process_monitor =
            crate::telemetry::process::ProcessMonitor::new(metrics_service.clone(), start_epoch)
                .with_storage_degraded_flag(db.degraded_flag())
                .with_storage_size_source(db.as_ref().clone());
        process_monitor.record_build_info(
            env!("CARGO_PKG_VERSION"),
            &format!("{:?}", config.node_role),
        );
        let monitor_shutdown = shutdown_token.clone();
        join_set.spawn(async move {
            tokio::select! {
                () = process_monitor.run() => {}
                () = monitor_shutdown.cancelled() => {}
            }
        });

        let response_buffer = Arc::new(
            ResponseBuffer::new()
                .with_claim_grace(Duration::from_millis(config.ingress.claim_retain_grace_ms)),
        );
        if config.ingress_port > 0 {
            let ingress_state = Arc::new(IngressState {
                event_publisher: bus_publisher.clone(),
                response_buffer: response_buffer.clone(),
                metrics: metrics_service.clone(),
                long_poll_timeout: Duration::from_secs(30),
                min_pow_difficulty: config.min_pow_difficulty,
                claim: ClaimSettings::new(
                    Duration::from_millis(config.ingress.claim_wait_max_ms),
                    config.ingress.claim_wait_max_concurrent,
                )
                .with_stop(shutdown_token.clone())
                .with_ws_max_subscriptions(config.ingress.ws_max_subscriptions)
                .with_push_limits(
                    config.ingress.push_max_connections,
                    config.ingress.push_max_connections_per_client,
                )
                .with_max_steady_clients(config.ingress.max_steady_clients),
            });
            let ingress_router = IngressServer::router_with_policy(ingress_state, &config.ingress)
                .layer(middleware::from_fn(
                    crate::telemetry::version::version_header,
                ));
            let ingress_port = config.ingress_port;
            let ingress_shutdown = shutdown_token.clone();
            join_set.spawn(async move {
                let addr = SocketAddr::from(([0, 0, 0, 0], ingress_port));
                info!("HTTP Ingress: http://{}/api/v1/packets", addr);
                match tokio::net::TcpListener::bind(addr).await {
                    Ok(listener) => {
                        if let Err(e) = axum::serve(
                            listener,
                            ingress_router.into_make_service_with_connect_info::<SocketAddr>(),
                        )
                        .with_graceful_shutdown(ingress_shutdown.cancelled_owned())
                        .await
                        {
                            error!("HTTP ingress server error: {}", e);
                        }
                    }
                    Err(e) => error!("Failed to bind ingress port {}: {}", ingress_port, e),
                }
            });

            let router = ResponseRouter::new(
                bus_subscriber.clone(),
                response_buffer,
                config.response_prune_interval_secs,
                metrics_service.clone(),
            )
            .with_buffer_all_payloads(config.benchmark_mode_active())
            .with_cancel_token(shutdown_token.clone());
            join_set.spawn(async move {
                router.run().await;
            });
        }

        let chain_executor = if config.benchmark_mode_active() {
            info!("Skipping Chain Executor (benchmark mode -- simulation exit service used).");
            None
        } else if config.node_role.is_exit_capable() {
            info!("Initializing Chain Executor (exit/full role)...");
            let cx = ChainExecutor::new(&config).await.map_err(|e| {
                anyhow::anyhow!("Failed to initialize Chain Executor (Wallet): {e}")
            })?;
            Some(Arc::new(cx))
        } else {
            info!("Skipping Chain Executor (relay role -- no wallet needed).");
            None
        };

        info!("Initializing P2P Transport...");
        let network_token = CancellationToken::new();
        let mut p2p_service = P2PService::new(
            &config,
            bus_publisher.clone(),
            bus_subscriber.clone(),
            db.clone(),
            metrics_service.clone(),
            topology_manager.clone(),
        )
        .await?
        .with_intake_token(shutdown_token.clone())
        .with_cancel_token(network_token.clone());

        // Not in the join set: it stops after every service that still sends packets.
        let mut network_task = tokio::spawn(async move {
            p2p_service.run().await;
        });

        let topology_clone = topology_manager.clone();
        join_set.spawn(async move {
            topology_clone.run().await;
        });

        if !config.bootstrap_topology_urls.is_empty() {
            info!(
                "Attempting topology bootstrap from {} seed URL(s)...",
                config.bootstrap_topology_urls.len()
            );
            // Seeds only prove self-consistency; pin them to this node's registry
            // so a seed that follows another registry cannot inject its node set.
            let seeds = &config.bootstrap_topology_urls;
            let bootstrap_result = if registry_configured {
                match fetch_registry_fingerprint(
                    &config.eth_rpc_url,
                    config.chain_rpc.operator_limits(),
                    &config.registry_contract_address,
                )
                .await
                {
                    Ok(fingerprint) => {
                        Self::bootstrap_topology(seeds, &topology_manager, Some(fingerprint)).await
                    }
                    Err(e) => Err(format!("cannot read registry topologyFingerprint(): {e}")),
                }
            } else {
                Self::bootstrap_topology(seeds, &topology_manager, None).await
            };
            match bootstrap_result {
                Ok(count) => info!("Topology bootstrap succeeded: {} nodes loaded", count),
                Err(e) => warn!(
                    "Topology bootstrap failed ({}). Falling back to ChainObserver replay.",
                    e
                ),
            }
        }

        if config.topology_api_port > 0 {
            let topo_api_tm = topology_manager.clone();
            let topo_api_port = config.topology_api_port;
            let topo_shutdown = shutdown_token.clone();
            let topo_observed_chain = observed_chain.clone();
            let topo_pow_difficulty = config.min_pow_difficulty;
            let topo_cors_origins = config.ingress.cors_allowed_origins.clone();
            let topo_liveness_window = config.network.topology_liveness_window_secs;
            join_set.spawn(async move {
                let app = Router::new()
                    .route("/topology", get(handle_topology_request))
                    .layer(crate::ingress::policy::cors_layer(&topo_cors_origins))
                    .layer(middleware::from_fn(
                        crate::telemetry::version::version_header,
                    ))
                    .with_state(TopologyApiState {
                        topology: topo_api_tm,
                        pow_difficulty: topo_pow_difficulty,
                        observed_chain: Some(topo_observed_chain),
                        liveness_window_secs: topo_liveness_window,
                    });
                let addr = SocketAddr::from(([0, 0, 0, 0], topo_api_port));
                info!("Public topology API: http://{}/topology", addr);
                match tokio::net::TcpListener::bind(addr).await {
                    Ok(listener) => {
                        if let Err(e) = axum::serve(listener, app)
                            .with_graceful_shutdown(topo_shutdown.cancelled_owned())
                            .await
                        {
                            error!("Public topology API server error: {}", e);
                        }
                    }
                    Err(e) => error!(
                        "Failed to bind public topology API port {}: {}",
                        topo_api_port, e
                    ),
                }
            });
        }

        let traffic_shaping = TrafficShapingService::new(
            config.clone(),
            topology_manager.clone(),
            bus_publisher.clone(),
            metrics_service.clone(),
        )
        .with_loop_returns(bus_subscriber.clone())
        .with_cancel_token(shutdown_token.clone());
        join_set.spawn(async move {
            traffic_shaping.run().await;
        });

        let mix_delay = config.relayer.mix_delay_ms;
        let mix_strategy: Arc<dyn nox_core::traits::IMixStrategy> = if mix_delay > 0.0 {
            Arc::new(PoissonMixStrategy::new(mix_delay))
        } else {
            Arc::new(NoMixStrategy)
        };
        let replay_db = {
            let bloom_path = std::path::Path::new(&config.db_path).join("bloom.bin");
            let filter =
                crate::infra::persistence::rotational_bloom::RotationalBloomFilter::for_node(
                    config.relayer.bloom_capacity,
                    std::time::Duration::from_secs(config.relayer.replay_window),
                )
                .with_file_persistence(&bloom_path)
                .with_metrics(metrics_service.clone());

            if let Err(e) = filter.restore_from_file().await {
                error!(
                    "Failed to restore replay filter from file: {e}. Starting with empty filter."
                );
            }

            info!(
                capacity = config.relayer.bloom_capacity,
                path = %bloom_path.display(),
                persist_interval_secs = config.relayer.bloom_persist_interval_secs,
                "Replay filter initialized (flat file persistence)"
            );

            let filter = Arc::new(filter);
            let persist_filter = Arc::clone(&filter);
            let persist_interval =
                std::time::Duration::from_secs(config.relayer.bloom_persist_interval_secs);
            let persist_shutdown = shutdown_token.clone();
            join_set.spawn(async move {
                persist_filter
                    .run_persistence(persist_interval, persist_shutdown)
                    .await;
            });
            filter
        };
        let relayer_service = RelayerService::new(
            config.clone(),
            bus_subscriber.clone(),
            bus_publisher.clone(),
            replay_db,
            mix_strategy,
            metrics_service.clone(),
        )
        .with_cancel_token(shutdown_token.clone());
        // Each stage stops once the stage before it has stopped (ingest on the token),
        // so the drain below waits for packets already in the pipeline.
        let relayer_stages = relayer_service
            .run()
            .await
            .map_err(|e| anyhow::anyhow!("Relayer failed to start: {e}"))?;
        let mut detached_aborts = Vec::with_capacity(relayer_stages.len());
        for stage in relayer_stages {
            detached_aborts.push(stage.abort_handle());
            join_set.spawn(async move {
                if let Err(e) = stage.await {
                    if e.is_panic() {
                        std::panic::resume_unwind(e.into_panic());
                    }
                }
            });
        }

        let config_chain = config.clone();
        let publisher_chain = bus_publisher.clone();
        let db_chain = db.clone();
        let metrics_chain = metrics_service.clone();
        let observer_shutdown = shutdown_token.clone();
        let observer_chain = observed_chain.clone();
        let observer_resync = topology_manager.resync_signal();
        join_set.spawn(async move {
            if config_chain.registry_contract_address
                == "0x0000000000000000000000000000000000000000"
            {
                warn!("Registry Contract Address not set. Chain Sync disabled.");
                return;
            }

            match ChainObserver::new(
                &config_chain,
                &config_chain.registry_contract_address,
                publisher_chain,
                db_chain,
                metrics_chain,
            ) {
                Ok(observer) => {
                    observer
                        .with_cancel_token(observer_shutdown)
                        .with_observed_chain(observer_chain)
                        .with_resync_signal(observer_resync)
                        .start()
                        .await;
                }
                Err(e) => error!("Chain Observer failed: {}", e),
            }
        });

        if registry_configured && config.topology_reconcile_interval_secs > 0 {
            match RegistryReconciler::new(
                &config,
                topology_manager.clone(),
                observed_chain.clone(),
                metrics_service.clone(),
            ) {
                Ok(reconciler) => {
                    let reconciler = reconciler.with_cancel_token(shutdown_token.clone());
                    join_set.spawn(async move {
                        reconciler.run().await;
                    });
                }
                Err(e) => error!("Registry reconciler failed to start: {}", e),
            }
        } else {
            warn!("Registry reconciler disabled; P2P admission will not enforce membership.");
        }

        {
            let maintenance = crate::infra::maintenance::StorageMaintenance::new(
                db.clone(),
                metrics_service.clone(),
                &config,
            )
            .with_cancel_token(shutdown_token.clone());
            join_set.spawn(async move {
                maintenance.run().await;
            });
        }

        let destination_slots = crate::services::exit_limits::DestinationSlots::new(
            config.exit_limits.destination_concurrency,
        );
        if config.benchmark_mode_active() && config.node_role.is_exit_capable() {
            let has_rpc = !config.eth_rpc_url.is_empty();
            info!(
                rpc_proxy = has_rpc,
                "Initializing Exit Service in benchmark/simulation mode (HTTP + Echo{})...",
                if has_rpc { " + RPC" } else { "" }
            );
            let traffic_handler = Arc::new(crate::services::handlers::traffic::TrafficHandler {
                metrics: metrics_service.clone(),
            });
            let response_packer = Arc::new(
                crate::services::response_packer::ResponsePacker::new()
                    .with_metrics(metrics_service.clone())
                    .with_reply_v2(config.relayer.surb_formats.v2_enabled()),
            );
            let replenishment_limits = crate::services::replenishment::ReplenishmentLimits::from(
                &config.exit_replenishment,
            );
            let pending_map = ExitService::new_pending_map_with(replenishment_limits);
            let surb_acc = ExitService::new_surb_accumulator_with(replenishment_limits);
            let stash = ExitService::make_stash_closure(
                pending_map.clone(),
                surb_acc.clone(),
                response_packer.clone(),
                bus_publisher.clone(),
            );
            let destination_limiter = crate::services::exit_limits::KeyedRateLimiter::destination(
                &config.exit_limits,
                &metrics_service,
            );
            let http_handler = Arc::new(
                crate::services::handlers::http::HttpHandler::new(
                    config.http.clone(),
                    response_packer.clone(),
                    bus_publisher.clone(),
                    metrics_service.clone(),
                )
                .with_stash_remaining(stash.clone())
                .with_destination_limiter(destination_limiter.clone())
                .with_destination_slots(destination_slots.clone()),
            );
            crate::services::handlers::http::HttpHandler::spawn_upstream_warmer(&http_handler);
            let echo_handler = Arc::new(crate::services::handlers::echo::EchoHandler::new(
                response_packer.clone(),
                bus_publisher.clone(),
            ));
            let tunnel_handler = Self::tunnel_handler(
                &config,
                &metrics_service,
                response_packer.clone(),
                bus_publisher.clone(),
                shutdown_token.clone(),
                destination_limiter.clone(),
            );

            let exit_service = if has_rpc {
                let rpc_handler = crate::services::handlers::rpc::RpcHandler::new_simulation(
                    response_packer,
                    bus_publisher.clone(),
                    &config.eth_rpc_url,
                    &config.chain_rpc,
                    metrics_service.clone(),
                )
                .map_err(|e| anyhow::anyhow!("Failed to create RPC handler: {e}"))?
                .with_destination_limiter(destination_limiter)
                .with_destination_slots(destination_slots)
                .with_stash_remaining(stash);

                ExitService::simulation_with_rpc(
                    bus_subscriber.clone(),
                    traffic_handler,
                    http_handler,
                    echo_handler,
                    Arc::new(rpc_handler),
                    metrics_service.clone(),
                )
            } else {
                ExitService::simulation(
                    bus_subscriber.clone(),
                    traffic_handler,
                    http_handler,
                    echo_handler,
                    metrics_service.clone(),
                )
            };

            let exit_service = exit_service
                .with_tunnel_handler(tunnel_handler)
                .with_worker_config(config.exit_workers.clone())
                .with_pending_replenishments(pending_map)
                .with_surb_accumulator(surb_acc)
                .with_publisher(bus_publisher.clone())
                .with_cancel_token(shutdown_token.clone());
            join_set.spawn(async move {
                exit_service.run().await;
            });
        } else if let Some(ref executor) = chain_executor {
            metrics_service.add_capability("paid_v2");
            info!("Initializing Transaction Manager (exit/full role)...");
            let tx_manager = match TransactionManager::new(
                executor.clone(),
                db.clone(),
                metrics_service.clone(),
                config.replacement_step_bps,
            )
            .await
            {
                Ok(m) => Arc::new(m.with_cancel_token(shutdown_token.clone())),
                Err(e) => return Err(anyhow::anyhow!("TxManager init failed: {e}")),
            };

            let tx_manager_monitor = tx_manager.clone();
            join_set.spawn(async move {
                tx_manager_monitor.run_monitor().await;
            });

            info!("Initializing Exit Service (exit/full role)...");
            let price_client = Arc::new(
                crate::price::client::PriceClient::new(
                    &config.oracle_url,
                    crate::price::client::PriceFreshness {
                        cache_ttl: std::time::Duration::from_secs(config.oracle_cache_ttl_secs),
                        max_observation_age: std::time::Duration::from_secs(
                            config.oracle_max_observation_age_secs,
                        ),
                        max_future_skew: std::time::Duration::from_secs(
                            config.oracle_max_future_skew_secs,
                        ),
                    },
                )
                .map_err(|error| anyhow::anyhow!("price client initialization failed: {error}"))?
                .with_metrics(metrics_service.clone()),
            );

            let destination_limiter = crate::services::exit_limits::KeyedRateLimiter::destination(
                &config.exit_limits,
                &metrics_service,
            );
            // Half of the broadcast places at most go to one destination.
            let broadcast_slots = crate::services::exit_limits::DestinationSlots::new(
                config.exit_workers.broadcast_concurrency.div_ceil(2),
            );
            let mut eth_handler =
                crate::services::handlers::ethereum::EthereumHandler::from_config(
                    executor.clone(),
                    tx_manager.clone(),
                    metrics_service.clone(),
                    config.min_profit_margin_percent,
                    price_client,
                    &config.nox_reward_pool_address,
                    config.max_broadcast_tx_size,
                    &config.native_asset_price_id,
                    config.native_asset_decimals,
                    config.gas_limit_buffer_bps,
                    config.initial_fee_buffer_bps,
                    &config.nox_entry_point_address,
                )?
                .with_client_url_limits(config.chain_rpc.client_url_limits())
                .with_quote_policy(&config)?
                .with_credential_limiter(
                    crate::services::exit_limits::KeyedRateLimiter::credential(
                        &config.exit_limits,
                        &metrics_service,
                    ),
                )
                .with_destination_limiter(destination_limiter.clone())
                .with_destination_slots(broadcast_slots);

            eth_handler.clear_tokens();
            for token in &config.tokens {
                let addr = nox_core::eth::parse_address(&token.address).map_err(|e| {
                    anyhow::anyhow!("Invalid token address '{}': {e}", token.address)
                })?;
                eth_handler.register_token(addr, &token.symbol, token.decimals, &token.price_id);
                info!(
                    address = %token.address,
                    symbol = %token.symbol,
                    decimals = token.decimals,
                    price_id = %token.price_id,
                    "Registered token in profitability engine"
                );
            }

            let ethereum_handler = Arc::new(eth_handler);
            let traffic_handler = Arc::new(crate::services::handlers::traffic::TrafficHandler {
                metrics: metrics_service.clone(),
            });

            let response_packer = Arc::new(
                crate::services::response_packer::ResponsePacker::new()
                    .with_metrics(metrics_service.clone())
                    .with_reply_v2(config.relayer.surb_formats.v2_enabled()),
            );
            let replenishment_limits = crate::services::replenishment::ReplenishmentLimits::from(
                &config.exit_replenishment,
            );
            let pending_map = ExitService::new_pending_map_with(replenishment_limits);
            let surb_acc = ExitService::new_surb_accumulator_with(replenishment_limits);
            let stash = ExitService::make_stash_closure(
                pending_map.clone(),
                surb_acc.clone(),
                response_packer.clone(),
                bus_publisher.clone(),
            );

            let http_handler = Arc::new(
                crate::services::handlers::http::HttpHandler::new(
                    config.http.clone(),
                    response_packer.clone(),
                    bus_publisher.clone(),
                    metrics_service.clone(),
                )
                .with_stash_remaining(stash.clone())
                .with_destination_limiter(destination_limiter.clone())
                .with_destination_slots(destination_slots.clone()),
            );
            crate::services::handlers::http::HttpHandler::spawn_upstream_warmer(&http_handler);
            let echo_handler = Arc::new(crate::services::handlers::echo::EchoHandler::new(
                response_packer.clone(),
                bus_publisher.clone(),
            ));
            let tunnel_handler = Self::tunnel_handler(
                &config,
                &metrics_service,
                response_packer.clone(),
                bus_publisher.clone(),
                shutdown_token.clone(),
                destination_limiter.clone(),
            );
            let rpc_handler = Arc::new(
                crate::services::handlers::rpc::RpcHandler::new(
                    executor.clone(),
                    response_packer.clone(),
                    bus_publisher.clone(),
                    &config.eth_rpc_url,
                    &config.chain_rpc,
                    metrics_service.clone(),
                )
                .map_err(|e| anyhow::anyhow!("RPC handler init failed: {e}"))?
                .with_destination_limiter(destination_limiter.clone())
                .with_destination_slots(destination_slots)
                .with_stash_remaining(stash),
            );

            let exit_service = ExitService::with_all_handlers(
                bus_subscriber.clone(),
                ethereum_handler,
                traffic_handler,
                Some(http_handler),
                Some(echo_handler),
                Some(rpc_handler),
                config.relayer.fragmentation.clone(),
                metrics_service.clone(),
            )
            .with_publisher(bus_publisher.clone())
            .with_tunnel_handler(tunnel_handler)
            .with_worker_config(config.exit_workers.clone())
            .with_pending_replenishments(pending_map)
            .with_surb_accumulator(surb_acc)
            .with_cancel_token(shutdown_token.clone());
            join_set.spawn(async move {
                exit_service.run().await;
            });
        } else {
            info!(
                "Skipping Transaction Manager and Exit Service (relay role -- no chain execution)."
            );
        }

        let startup_timestamp =
            match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => d.as_secs(),
                Err(e) => {
                    error!("System clock before UNIX_EPOCH: {e}");
                    0
                }
            };
        let startup_event = NoxEvent::NodeStarted {
            timestamp: startup_timestamp,
        };
        if let Err(e) = bus_publisher.publish(startup_event) {
            warn!(error = %e, "Failed to publish NodeStarted event (non-critical)");
        }

        let task_count = join_set.len();
        info!(
            "Node Ready (role: {:?}). {} services running.",
            config.node_role, task_count
        );

        #[cfg(unix)]
        {
            // Safety: SIGTERM handler registration only fails if called outside a Tokio runtime,
            // which is impossible here (we're inside NoxNode::run, an async fn).
            #[allow(clippy::expect_used)]
            let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())
                .expect("Failed to register SIGTERM handler -- requires Tokio runtime");
            tokio::select! {
                result = signal::ctrl_c() => {
                    match result {
                        Ok(()) => info!("Received SIGINT (ctrl+c)."),
                        Err(err) => error!("Unable to listen for shutdown signal: {}", err),
                    }
                }
                _ = sigterm.recv() => {
                    info!("Received SIGTERM.");
                }
                () = shutdown_token.cancelled() => {
                    info!("Shutdown initiated via cancellation token.");
                }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                result = signal::ctrl_c() => {
                    match result {
                        Ok(()) => info!("Received shutdown signal (ctrl+c)."),
                        Err(err) => error!("Unable to listen for shutdown signal: {}", err),
                    }
                }
                () = shutdown_token.cancelled() => {
                    info!("Shutdown initiated via cancellation token.");
                }
            }
        }

        shutdown_token.cancel();
        info!(
            "Draining {} service tasks ({}s timeout)...",
            join_set.len(),
            SHUTDOWN_DRAIN_TIMEOUT.as_secs()
        );

        let drain_deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
        let mut completed = 0u32;
        let mut panicked = 0u32;

        loop {
            tokio::select! {
                result = join_set.join_next() => {
                    match result {
                        Some(Ok(())) => completed += 1,
                        Some(Err(e)) if e.is_panic() => {
                            panicked += 1;
                            error!("Service task panicked during shutdown: {}", e);
                        }
                        Some(Err(e)) => {
                            completed += 1;
                            warn!("Service task ended with error: {}", e);
                        }
                        None => {
                            break;
                        }
                    }
                }
                () = tokio::time::sleep_until(drain_deadline) => {
                    let remaining = join_set.len();
                    warn!(
                        "Shutdown timeout: {} tasks did not finish within {}s. Aborting them.",
                        remaining,
                        SHUTDOWN_DRAIN_TIMEOUT.as_secs()
                    );
                    join_set.abort_all();
                    for stage in &detached_aborts {
                        stage.abort();
                    }
                    while let Some(result) = join_set.join_next().await {
                        match result {
                            Err(e) if e.is_panic() => {
                                panicked += 1;
                                error!("Service task panicked: {}", e);
                            }
                            Ok(()) | Err(_) => completed += 1,
                        }
                    }
                    break;
                }
            }
        }

        network_token.cancel();
        match tokio::time::timeout(NETWORK_STOP_TIMEOUT, &mut network_task).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => error!("P2P service ended abnormally: {e}"),
            Err(_) => network_task.abort(),
        }

        if panicked > 0 {
            error!(
                "Shutdown complete: {} tasks finished, {} panicked.",
                completed, panicked
            );
        } else {
            info!(
                "Shutdown complete: all {} tasks finished cleanly.",
                completed
            );
        }

        Ok(())
    }
    async fn bootstrap_topology(
        seed_urls: &[String],
        topology_manager: &Arc<TopologyManager>,
        registry_fingerprint: Option<[u8; 32]>,
    ) -> Result<usize, String> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| format!("Failed to create HTTP client: {e}"))?;

        let mut last_error = String::new();
        for url in seed_urls {
            match client.get(url).send().await {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        last_error = format!("{url}: HTTP {}", resp.status());
                        warn!("Bootstrap seed {url} returned HTTP {}", resp.status());
                        continue;
                    }
                    match resp.json::<TopologySnapshot>().await {
                        Ok(snapshot) => {
                            let node_count = snapshot.nodes.len();
                            if let Err(reason) =
                                verify_bootstrap_snapshot(&snapshot, registry_fingerprint)
                            {
                                last_error = format!("{url}: {reason}");
                                warn!("Bootstrap seed rejected: {}", last_error);
                                continue;
                            }
                            topology_manager.hydrate_from_snapshot(snapshot.nodes).await;
                            return Ok(node_count);
                        }
                        Err(e) => {
                            last_error = format!("{url}: JSON parse error: {e}");
                            warn!("Bootstrap seed {url}: failed to parse response: {e}");
                        }
                    }
                }
                Err(e) => {
                    last_error = format!("{url}: connection error: {e}");
                    warn!("Bootstrap seed {url}: connection failed: {e}");
                }
            }
        }
        Err(format!(
            "All {} seed URLs failed. Last: {last_error}",
            seed_urls.len()
        ))
    }

    /// Tunnel handler for an exit. With `tunnel.enabled` the node advertises `tunnel_v1`;
    /// otherwise tunnel requests are answered with `Disabled`.
    fn tunnel_handler(
        config: &NoxConfig,
        metrics: &MetricsService,
        packer: Arc<crate::services::response_packer::ResponsePacker>,
        publisher: Arc<dyn IEventPublisher>,
        shutdown: CancellationToken,
        destination_limiter: Option<Arc<crate::services::exit_limits::KeyedRateLimiter>>,
    ) -> Arc<crate::services::handlers::tunnel::TunnelHandler> {
        if config.tunnel.enabled {
            metrics.add_capability(nox_core::TUNNEL_V1_CAPABILITY);
            info!(
                ports = ?config.tunnel.allowed_ports,
                max_sessions = config.tunnel.max_sessions,
                "End-to-end TLS tunnels enabled"
            );
        }
        Arc::new(
            crate::services::handlers::tunnel::TunnelHandler::new(
                config.tunnel.clone(),
                &config.http,
                packer,
                publisher,
                metrics.clone(),
                shutdown,
            )
            .with_destination_limiter(destination_limiter),
        )
    }

    /// Compacts `nox.redb` before it is opened when it holds more than
    /// `storage.compact_on_start_fragmented_bytes` free bytes. A failure is
    /// logged and startup continues; opening the database reports anything
    /// that still blocks it (for example sled files from rc.12 or earlier).
    fn compact_on_start(config: &NoxConfig) {
        let path = std::path::Path::new(&config.db_path);
        match crate::infra::compaction::compact_store_if_fragmented(
            path,
            config.storage.compact_on_start_fragmented_bytes,
        ) {
            Ok(Some(report)) => info!(
                bytes_before = report.bytes_before,
                bytes_after = report.bytes_after,
                records = report.records,
                "Startup compaction finished"
            ),
            Ok(None) => {}
            Err(e) => error!(error = %e, "Startup compaction failed"),
        }
    }

    pub fn spawn_metrics(
        port: u16,
        bus_subscriber: Arc<dyn IEventSubscriber>,
        topology_manager: Arc<TopologyManager>,
        node_id: String,
    ) -> MetricsService {
        Self::spawn_metrics_with_admin(
            port,
            bus_subscriber,
            topology_manager,
            node_id,
            None,
            0,
            None,
            &[],
            crate::config::NetworkConfig::default().topology_liveness_window_secs,
        )
    }

    /// Pass `Some(publisher)` to enable benchmark-only admin topology registration.
    /// The adapter and HTTP server run detached until the process exits; `NoxNode::run`
    /// instead ties both to its shutdown token.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_metrics_with_admin(
        port: u16,
        bus_subscriber: Arc<dyn IEventSubscriber>,
        topology_manager: Arc<TopologyManager>,
        node_id: String,
        bench_publisher: Option<Arc<dyn IEventPublisher>>,
        pow_difficulty: u32,
        observed_chain: Option<Arc<ObservedChain>>,
        cors_allowed_origins: &[String],
        liveness_window_secs: u64,
    ) -> MetricsService {
        let MetricsTasks {
            service,
            adapter,
            server,
        } = Self::build_metrics(
            port,
            bus_subscriber,
            topology_manager,
            node_id,
            bench_publisher,
            pow_difficulty,
            observed_chain,
            cors_allowed_origins,
            liveness_window_secs,
            &CancellationToken::new(),
        );
        tokio::spawn(async move { adapter.run().await });
        tokio::spawn(server);
        service
    }

    /// Builds the metrics service with its event-bus adapter and HTTP server, both of
    /// which stop when `shutdown` is cancelled. The caller spawns the two tasks.
    #[allow(clippy::too_many_arguments)]
    fn build_metrics(
        port: u16,
        bus_subscriber: Arc<dyn IEventSubscriber>,
        topology_manager: Arc<TopologyManager>,
        node_id: String,
        bench_publisher: Option<Arc<dyn IEventPublisher>>,
        pow_difficulty: u32,
        observed_chain: Option<Arc<ObservedChain>>,
        cors_allowed_origins: &[String],
        liveness_window_secs: u64,
        shutdown: &CancellationToken,
    ) -> MetricsTasks {
        info!("Initializing Observability...");
        let metrics_service = MetricsService::new();
        let metrics_registry = metrics_service.get_registry();

        let sse_bus = bus_subscriber.clone();
        let metrics_adapter = MetricsAdapter::new(metrics_service.clone(), bus_subscriber)
            .with_cancel_token(shutdown.clone());

        let metrics_addr = SocketAddr::from(([0, 0, 0, 0], port));
        let json_metrics = metrics_service.clone();
        let mut metrics_app = Router::new()
            .route(
                "/metrics",
                get(move || {
                    let registry = metrics_registry.clone();
                    async move {
                        let mut buffer = String::new();
                        let reg_lock = registry.lock();
                        if let Err(e) = encode(&mut buffer, &reg_lock) {
                            error!("Failed to encode metrics: {}", e);
                            return String::new();
                        }
                        buffer
                    }
                }),
            )
            .route(
                "/metrics/json",
                get(move || {
                    let m = json_metrics.clone();
                    async move { axum::Json(m.to_json()) }
                }),
            )
            .route("/topology", get(handle_topology_request))
            .route("/events", get(crate::telemetry::sse::handle_sse_events))
            .layer(axum::extract::Extension(node_id))
            .layer(axum::extract::Extension(sse_bus))
            .layer(axum::extract::Extension(
                crate::telemetry::sse::SseShutdown(shutdown.clone()),
            ))
            .layer(crate::ingress::policy::cors_layer(cors_allowed_origins))
            .layer(middleware::from_fn(
                crate::telemetry::version::version_header,
            ))
            .with_state(TopologyApiState {
                topology: topology_manager,
                pow_difficulty,
                observed_chain,
                liveness_window_secs,
            });

        if let Some(publisher) = bench_publisher {
            let admin_state = BenchAdminState { publisher };
            let admin_router = Router::new()
                .route(
                    "/admin/topology/register",
                    axum::routing::post(handle_admin_topology_register),
                )
                .with_state(admin_state);
            metrics_app = metrics_app.merge(admin_router);
            info!("Benchmark admin endpoint enabled: POST http://{metrics_addr}/admin/topology/register");
        }

        let server_shutdown = shutdown.clone();
        let server = Box::pin(async move {
            info!(
                "API Endpoints: http://{}/metrics, http://{}/topology, http://{}/events",
                metrics_addr, metrics_addr, metrics_addr
            );
            match tokio::net::TcpListener::bind(metrics_addr).await {
                Ok(listener) => {
                    if let Err(e) = axum::serve(listener, metrics_app)
                        .with_graceful_shutdown(server_shutdown.cancelled_owned())
                        .await
                    {
                        error!("HTTP server error: {}", e);
                    }
                }
                Err(e) => error!("Failed to bind HTTP port {}: {}", port, e),
            }
        });
        MetricsTasks {
            service: metrics_service,
            adapter: metrics_adapter,
            server,
        }
    }
}

/// Accepts a seed snapshot only if it is non-empty, its fingerprint matches its
/// own node list, and (when known) it matches the configured registry's
/// on-chain `topologyFingerprint()`.
fn verify_bootstrap_snapshot(
    snapshot: &TopologySnapshot,
    registry_fingerprint: Option<[u8; 32]>,
) -> Result<(), String> {
    if snapshot.nodes.is_empty() {
        return Err("empty snapshot".to_string());
    }
    let addresses: Vec<String> = snapshot.nodes.iter().map(|n| n.address.clone()).collect();
    let computed = TopologyManager::compute_topology_fingerprint(&addresses);
    let received = hex::decode(snapshot.fingerprint.trim_start_matches("0x"))
        .map_err(|e| format!("invalid hex fingerprint: {e}"))?;
    if computed.as_slice() != received.as_slice() {
        return Err(format!(
            "fingerprint mismatch (computed={}, received={})",
            hex::encode(computed),
            snapshot.fingerprint
        ));
    }
    if let Some(on_chain) = registry_fingerprint {
        if computed != on_chain {
            return Err(format!(
                "snapshot fingerprint {} does not match registry topologyFingerprint() {} \
                 (seed follows another registry or is stale)",
                hex::encode(computed),
                hex::encode(on_chain)
            ));
        }
    }
    Ok(())
}

async fn handle_topology_request(State(state): State<TopologyApiState>) -> Json<TopologySnapshot> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    // The block the observer has applied, not the RPC head: the head can be
    // ahead of both the node set and the client's own RPC. `snapshot` reads it
    // after the node set, since the observer records a log's block before
    // publishing it.
    let observed_chain = state.observed_chain.clone();
    let block_number = move || observed_chain.map_or(0, |chain| chain.topology_block());

    Json(state.topology.snapshot(
        block_number,
        state.pow_difficulty,
        timestamp,
        state.liveness_window_secs,
    ))
}

#[derive(serde::Deserialize)]
struct AdminTopologyRegisterRequest {
    address: String,
    sphinx_key: String,
    url: String,
    #[serde(default = "default_stake")]
    stake: String,
    #[serde(default = "default_role_full")]
    role: u8,
    #[serde(default)]
    ingress_url: Option<String>,
    #[serde(default)]
    metadata_url: Option<String>,
}

fn default_stake() -> String {
    "1000".to_string()
}

fn default_role_full() -> u8 {
    3
}

async fn handle_admin_topology_register(
    State(state): State<BenchAdminState>,
    axum::extract::Json(req): axum::extract::Json<AdminTopologyRegisterRequest>,
) -> axum::http::StatusCode {
    match state.publisher.publish(NoxEvent::RelayerRegistered {
        address: req.address.clone(),
        sphinx_key: req.sphinx_key,
        url: req.url,
        stake: req.stake,
        role: req.role,
        ingress_url: req.ingress_url,
        metadata_url: req.metadata_url,
    }) {
        Ok(_receivers) => {
            info!(address = %req.address, "Admin: topology node registered");
            axum::http::StatusCode::CREATED
        }
        Err(e) => {
            error!(error = %e, "Admin: failed to publish RelayerRegistered");
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nox_core::models::topology::RelayerNode;

    fn snapshot(addresses: &[&str]) -> TopologySnapshot {
        let owned: Vec<String> = addresses.iter().map(ToString::to_string).collect();
        TopologySnapshot {
            nodes: owned
                .iter()
                .map(|address| {
                    RelayerNode::new(
                        address.clone(),
                        "11".repeat(32),
                        "/ip4/127.0.0.1/tcp/15000".to_string(),
                        "0".to_string(),
                        1,
                    )
                })
                .collect(),
            fingerprint: hex::encode(TopologyManager::compute_topology_fingerprint(&owned)),
            timestamp: 0,
            block_number: 0,
            pow_difficulty: 0,
            schema_version: 1,
            liveness: Vec::new(),
        }
    }

    const A: &str = "0x74486dc1ac551e5cd3f4eef80727cc9d50d3abe9";
    const B: &str = "0x8c9fb3e9fe537067c8430480f80a4a5b9a12be1a";

    #[test]
    fn seed_snapshot_must_match_registry_fingerprint() {
        let seed = snapshot(&[A, B]);
        let matching = TopologyManager::compute_topology_fingerprint(&[A.into(), B.into()]);
        let other_registry = TopologyManager::compute_topology_fingerprint(&[A.into()]);

        assert!(verify_bootstrap_snapshot(&seed, None).is_ok());
        assert!(verify_bootstrap_snapshot(&seed, Some(matching)).is_ok());
        let error = verify_bootstrap_snapshot(&seed, Some(other_registry)).unwrap_err();
        assert!(error.contains("does not match registry"), "{error}");
    }

    #[test]
    fn seed_snapshot_must_be_self_consistent_and_non_empty() {
        let mut drifted = snapshot(&[A, B]);
        drifted.fingerprint = "14".repeat(32);
        assert!(verify_bootstrap_snapshot(&drifted, None)
            .unwrap_err()
            .contains("fingerprint mismatch"));
        assert_eq!(
            verify_bootstrap_snapshot(&snapshot(&[]), None).unwrap_err(),
            "empty snapshot"
        );
    }
}
