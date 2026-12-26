//! A stopped node must leave at once, not after the 30 s limit for tasks that hang.
#![cfg(all(unix, feature = "dev-node"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("address").port()
}

#[test]
fn a_node_stops_soon_after_sigterm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (metrics_port, p2p_port) = (free_port(), free_port());
    let config = dir.path().join("nox.toml");
    let text = format!(
        r#"
eth_rpc_url = "http://127.0.0.1:1"
chain_id = 31337
node_role = "relay"
benchmark_mode = true
p2p_port = {p2p_port}
p2p_listen_addr = "127.0.0.1"
metrics_port = {metrics_port}
db_path = "{dir}/db"
p2p_identity_path = "{dir}/id.key"
"#,
        dir = dir.path().display()
    );
    std::fs::write(&config, text).expect("write config");

    let mut node = Node(
        Command::new(env!("CARGO_BIN_EXE_nox"))
            .arg("--config")
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start nox"),
    );
    let started = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", metrics_port)).is_err() {
        assert!(node.0.try_wait().unwrap().is_none(), "the node exited");
        assert!(started.elapsed() < Duration::from_secs(30), "not started");
        std::thread::sleep(Duration::from_millis(50));
    }
    // The port opens before the signal handler is in place.
    std::thread::sleep(Duration::from_secs(2));

    let stopped = Instant::now();
    let kill = Command::new("kill").arg(node.0.id().to_string()).status();
    assert!(kill.expect("kill").success());
    let status = loop {
        if let Some(status) = node.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            stopped.elapsed() < Duration::from_secs(10),
            "still running 10 s after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "{status}");
}
