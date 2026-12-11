use std::net::TcpListener;
use std::process::Command;

fn free_port() -> u16 {
    let l = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

fn quixigate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_quixigate")
}

#[test]
fn detached_daemon_start_logs_restart_stop_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path();
    let port = free_port();

    // 1. Start detached daemon
    let start_out = Command::new(quixigate_bin())
        .arg("--data-dir")
        .arg(data_dir)
        .args([
            "start",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--no-ui",
            "--master-key",
            "sk-qx-master-e2e-test",
        ])
        .env("QUIXIGATE_NO_BROWSER", "1")
        .output()
        .expect("run quixigate start");
    assert!(
        start_out.status.success(),
        "start failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr)
    );
    let start_stdout = String::from_utf8_lossy(&start_out.stdout);
    assert!(start_stdout.contains("Started QuixiGate in the background"));

    // Verify daemon.json exists and does NOT store master key secret
    let daemon_json_path = data_dir.join("daemon.json");
    let daemon_json_raw = std::fs::read_to_string(&daemon_json_path).expect("read daemon.json");
    assert!(!daemon_json_raw.contains("sk-qx-master-e2e-test"));
    let state1: serde_json::Value = serde_json::from_str(&daemon_json_raw).unwrap();
    let pid1 = state1["pid"].as_u64().expect("pid1");
    assert_eq!(state1["port"].as_u64(), Some(port as u64));

    // 2. Verify idempotent `start` reports already running
    let start_again = Command::new(quixigate_bin())
        .arg("--data-dir")
        .arg(data_dir)
        .args(["start", "--port", &port.to_string()])
        .output()
        .expect("run second start");
    assert!(start_again.status.success());
    assert!(
        String::from_utf8_lossy(&start_again.stdout).contains("already running"),
        "expected already running notice"
    );

    // 3. Verify `logs` reads the startup banner from log file
    let logs_out = Command::new(quixigate_bin())
        .arg("--data-dir")
        .arg(data_dir)
        .args(["logs", "-n", "50"])
        .output()
        .expect("run quixigate logs");
    assert!(logs_out.status.success());
    let logs_stdout = String::from_utf8_lossy(&logs_out.stdout);
    assert!(
        logs_stdout.contains("QuixiGate"),
        "expected banner in logs, got: {logs_stdout}"
    );

    // 4. Verify `restart` without flags preserves the port and spawns a new PID
    let restart_out = Command::new(quixigate_bin())
        .arg("--data-dir")
        .arg(data_dir)
        .arg("restart")
        .output()
        .expect("run quixigate restart");
    assert!(
        restart_out.status.success(),
        "restart failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&restart_out.stdout),
        String::from_utf8_lossy(&restart_out.stderr)
    );
    let state2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&daemon_json_path).unwrap()).unwrap();
    let pid2 = state2["pid"].as_u64().expect("pid2");
    assert_ne!(pid1, pid2, "restart should launch a fresh PID");
    assert_eq!(state2["port"].as_u64(), Some(port as u64));

    // 5. Verify `stop` cleanly shuts down and removes daemon.json
    let stop_out = Command::new(quixigate_bin())
        .arg("--data-dir")
        .arg(data_dir)
        .arg("stop")
        .output()
        .expect("run quixigate stop");
    assert!(
        stop_out.status.success(),
        "stop failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&stop_out.stdout),
        String::from_utf8_lossy(&stop_out.stderr)
    );
    assert!(
        !daemon_json_path.exists(),
        "daemon.json should be removed after clean stop"
    );
}

#[test]
fn service_install_print_never_leaks_master_key() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = Command::new(quixigate_bin())
        .arg("--data-dir")
        .arg(tmp.path())
        .args([
            "service",
            "install",
            "--print",
            "--port",
            "4123",
            "--master-key",
            "sk-qx-master-top-secret-value",
        ])
        .output()
        .expect("run quixigate service install --print");
    assert!(
        out.status.success(),
        "service install --print failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("4123"), "expected port in rendered service");
    assert!(
        stdout.contains("service.env"),
        "expected env-file reference in rendered service: {stdout}"
    );
    assert!(
        !stdout.contains("sk-qx-master-top-secret-value"),
        "secret must never be embedded directly in service unit/plist/xml"
    );
}
