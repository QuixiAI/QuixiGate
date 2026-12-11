//! Cross-platform background daemon management (`start`, `stop`, `restart`, `logs`)
//! and graceful shutdown handling for `quixigate serve`.
//!
//! Uses safe child re-exec (`std::process::Command::new(current_exe)`) instead of Unix `fork()`
//! so multi-threaded Tokio, `mimalloc`, `rusqlite`, and `rustls` state is always freshly initialized.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use clap::Args;
use serde::{Deserialize, Serialize};

/// Maximum log file size before automatic rotation on daemon start (10 MiB).
pub const DEFAULT_LOG_ROTATE_BYTES: u64 = 10 * 1024 * 1024;
/// Number of rotated log archives to retain (`quixigate.log.1` .. `.3`).
pub const DEFAULT_LOG_KEEP_FILES: usize = 3;

/// Shared server configuration flags used by `serve`, `start`, `restart`, and `service install`.
#[derive(Args, Debug, Clone)]
pub struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1", env = "QUIXIGATE_HOST")]
    pub host: String,
    #[arg(short, long, default_value_t = 4000, env = "QUIXIGATE_PORT")]
    pub port: u16,
    /// Enforce strict session / key authentication even on 127.0.0.1 loopback.
    #[arg(long)]
    pub require_auth: bool,
    /// Disable passwordless local container trust (`host.docker.internal` & local Docker/Podman/OrbStack bridges).
    #[arg(long)]
    pub no_trust_containers: bool,
    /// Additional CIDR/IP ranges permitted without an API key when `--require-auth` is not set (e.g. `100.64.0.0/10`).
    #[arg(
        long = "trusted-cidr",
        value_delimiter = ',',
        env = "QUIXIGATE_TRUSTED_CIDRS"
    )]
    pub trusted_cidrs: Vec<String>,
    /// Master Key for remote & admin management (falls back to `LITELLM_MASTER_KEY`; auto-generated and printed to stdout if unset).
    #[arg(long, env = "QUIXIGATE_MASTER_KEY")]
    pub master_key: Option<String>,
    /// Explicitly enable the optional `/ui` convenience Web UI.
    #[arg(long, env = "QUIXIGATE_UI", conflicts_with = "no_ui")]
    pub ui: bool,
    /// Disable the `/ui` Web UI at runtime (LiteLLM parity: `--disable-admin-ui` / `DISABLE_ADMIN_UI=true`).
    #[arg(long, visible_alias = "disable-admin-ui")]
    pub no_ui: bool,
    /// Open `/ui` (or `/docs` if UI is disabled) in the default browser after startup.
    #[arg(long)]
    pub open: bool,
    /// Optional override URL for local Ollama discovery.
    #[arg(long, env = "QUIXIGATE_OLLAMA_URL")]
    pub ollama_url: Option<String>,
    /// Optional override URL for local llama.cpp (`llama-server`) discovery.
    #[arg(long, env = "QUIXIGATE_LLAMACPP_URL")]
    pub llamacpp_url: Option<String>,
    /// Optional override URL for local LM Studio discovery.
    #[arg(long, env = "QUIXIGATE_LMSTUDIO_URL")]
    pub lmstudio_url: Option<String>,
    /// Optional `KEY=VALUE` environment file loaded without exposing secrets on the command line.
    #[arg(long, env = "QUIXIGATE_ENV_FILE")]
    pub env_file: Option<PathBuf>,
    /// Optional log file path for tracing and startup output (used by background services).
    #[arg(long, env = "QUIXIGATE_LOG_FILE")]
    pub log_file: Option<PathBuf>,
}

impl ServeArgs {
    /// Serializes non-secret `serve` CLI arguments for re-exec or OS service definitions.
    ///
    /// Never includes `--master-key` so secrets do not leak into `ps`, plists, or unit files.
    pub fn to_serve_argv(
        &self,
        include_open: bool,
        override_env_file: Option<&Path>,
        override_log_file: Option<&Path>,
    ) -> Vec<String> {
        let mut argv = vec![
            "--host".to_owned(),
            self.host.clone(),
            "--port".to_owned(),
            self.port.to_string(),
        ];
        if self.require_auth {
            argv.push("--require-auth".to_owned());
        }
        if self.no_trust_containers {
            argv.push("--no-trust-containers".to_owned());
        }
        for cidr in &self.trusted_cidrs {
            let trimmed = cidr.trim();
            if !trimmed.is_empty() {
                argv.push("--trusted-cidr".to_owned());
                argv.push(trimmed.to_owned());
            }
        }
        if self.ui {
            argv.push("--ui".to_owned());
        } else if self.no_ui {
            argv.push("--no-ui".to_owned());
        }
        if include_open && self.open {
            argv.push("--open".to_owned());
        }
        if let Some(u) = self
            .ollama_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            argv.push("--ollama-url".to_owned());
            argv.push(u.to_owned());
        }
        if let Some(u) = self
            .llamacpp_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            argv.push("--llamacpp-url".to_owned());
            argv.push(u.to_owned());
        }
        if let Some(u) = self
            .lmstudio_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            argv.push("--lmstudio-url".to_owned());
            argv.push(u.to_owned());
        }
        let env_path = override_env_file.or(self.env_file.as_deref());
        if let Some(ef) = env_path {
            argv.push("--env-file".to_owned());
            argv.push(ef.to_string_lossy().into_owned());
        }
        let log_path = override_log_file.or(self.log_file.as_deref());
        if let Some(lf) = log_path {
            argv.push("--log-file".to_owned());
            argv.push(lf.to_string_lossy().into_owned());
        }
        argv
    }
}

/// Persisted metadata for a detached background `quixigate start` instance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonState {
    pub pid: u32,
    pub host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub log_file: PathBuf,
    pub started_at_ms: i64,
    pub binary: PathBuf,
    #[serde(default)]
    pub serve_args: Vec<String>,
}

/// Runtime inspection summary of the detached daemon for `status` and `doctor`.
#[derive(Debug, Clone)]
pub enum DaemonInspection {
    Running { state: DaemonState, healthy: bool },
    Stale { state: DaemonState },
    Stopped,
}

pub fn daemon_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("daemon.json")
}

pub fn default_log_file(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("quixigate.log")
}

pub fn service_env_file(data_dir: &Path) -> PathBuf {
    data_dir.join("service.env")
}

/// Restricts a file to owner-only read/write (`0600`) on Unix.
#[cfg(unix)]
pub fn restrict_file_permissions_0600(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
pub fn restrict_file_permissions_0600(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Parses a `KEY=VALUE` environment file (comments, blank lines, optional `export ` prefix,
/// single or double quoted values). Never mutates process-wide `std::env`.
pub fn load_env_file(path: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read env file {}", path.display()))?;
    Ok(parse_env_file_contents(&raw))
}

pub fn parse_env_file_contents(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((k, v)) = body.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val_raw = v.trim();
        let val = if val_raw.len() >= 2 && val_raw.starts_with('"') && val_raw.ends_with('"') {
            unescape_double_quoted(&val_raw[1..val_raw.len() - 1])
        } else if val_raw.len() >= 2 && val_raw.starts_with('\'') && val_raw.ends_with('\'') {
            val_raw[1..val_raw.len() - 1].to_owned()
        } else {
            val_raw.to_owned()
        };
        map.insert(key.to_owned(), val);
    }
    map
}

fn unescape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Writes `KEY="VALUE"` lines with `0600` permissions on Unix.
pub fn write_env_file(path: &Path, vars: &BTreeMap<String, String>) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let mut buf = String::from("# Managed by QuixiGate — do not commit secrets\n");
    for (k, v) in vars {
        let escaped = v
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r");
        buf.push_str(&format!("{k}=\"{escaped}\"\n"));
    }
    fs::write(path, buf).with_context(|| format!("failed to write {}", path.display()))?;
    let _ = restrict_file_permissions_0600(path);
    Ok(())
}

/// Rotates `log_path` -> `log_path.1` .. `log_path.<keep>` if its size exceeds `max_bytes`.
pub fn rotate_log_if_needed(log_path: &Path, max_bytes: u64, keep: usize) -> io::Result<()> {
    let Ok(meta) = fs::metadata(log_path) else {
        return Ok(());
    };
    if meta.len() < max_bytes || keep == 0 {
        return Ok(());
    }
    let base = log_path.to_string_lossy();
    let oldest = PathBuf::from(format!("{base}.{keep}"));
    let _ = fs::remove_file(&oldest);
    for idx in (1..keep).rev() {
        let src = PathBuf::from(format!("{base}.{idx}"));
        let dst = PathBuf::from(format!("{base}.{}", idx + 1));
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    let first = PathBuf::from(format!("{base}.1"));
    fs::rename(log_path, &first)?;
    Ok(())
}

/// Opens (or creates) a log file in append mode, rotating if oversized and setting `0600` on Unix.
pub fn open_log_file_append(log_path: &Path) -> anyhow::Result<File> {
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create log directory {}", parent.display()))?;
    }
    let _ = rotate_log_if_needed(log_path, DEFAULT_LOG_ROTATE_BYTES, DEFAULT_LOG_KEEP_FILES);
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .with_context(|| format!("failed to open log file {}", log_path.display()))?;
    let _ = restrict_file_permissions_0600(log_path);
    Ok(file)
}

/// Maps wildcard bind hosts (`0.0.0.0`, `::`) to a loopback address for local liveness checks.
pub fn probe_host_for_bind(host: &str) -> String {
    let h = host.trim();
    match h {
        "" | "0.0.0.0" | "*" => "127.0.0.1".to_owned(),
        "::" | "[::]" => "[::1]".to_owned(),
        other if other.contains(':') && !other.starts_with('[') => format!("[{other}]"),
        other => other.to_owned(),
    }
}

pub fn health_url_for(host: &str, port: u16) -> String {
    format!(
        "http://{}:{port}/health/liveness",
        probe_host_for_bind(host)
    )
}

pub async fn probe_liveness(host: &str, port: u16) -> bool {
    let Ok(http) = reqwest::Client::builder()
        .timeout(Duration::from_millis(400))
        .build()
    else {
        return false;
    };
    http.get(health_url_for(host, port))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

pub fn load_daemon_state(data_dir: &Path) -> Option<DaemonState> {
    let raw = fs::read_to_string(daemon_state_path(data_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_daemon_state(data_dir: &Path, state: &DaemonState) -> anyhow::Result<()> {
    fs::create_dir_all(data_dir)
        .with_context(|| format!("failed to create data directory {}", data_dir.display()))?;
    let path = daemon_state_path(data_dir);
    let payload = serde_json::to_string_pretty(state)?;
    fs::write(&path, payload).with_context(|| format!("failed to write {}", path.display()))?;
    let _ = restrict_file_permissions_0600(&path);
    Ok(())
}

/// Removes `daemon.json` if and only if it belongs to the currently exiting PID.
pub fn cleanup_own_daemon_state(data_dir: &Path) {
    let my_pid = std::process::id();
    if let Some(st) = load_daemon_state(data_dir)
        && st.pid == my_pid
    {
        let _ = fs::remove_file(daemon_state_path(data_dir));
    }
}

/// Returns `true` if a process with `pid` is currently alive on the host OS.
#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(out) = Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .output()
    else {
        return false;
    };
    if out.status.success() {
        return true;
    }
    // `EPERM` ("Operation not permitted") means the process exists under another UID.
    let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    stderr.contains("not permitted") || stderr.contains("eperm")
}

#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(out) = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let needle = format!("\"{pid}\"");
    stdout.lines().any(|line| line.contains(&needle))
}

#[cfg(not(any(unix, windows)))]
pub fn is_pid_alive(_pid: u32) -> bool {
    false
}

/// Sends a graceful (`SIGTERM`) or forced (`SIGKILL`) termination signal to `pid`.
#[cfg(unix)]
pub fn terminate_pid(pid: u32, force: bool) -> anyhow::Result<()> {
    let sig = if force { "-KILL" } else { "-TERM" };
    let out = Command::new("kill")
        .args([sig, &pid.to_string()])
        .output()
        .context("failed to invoke `kill`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.to_ascii_lowercase().contains("no such process") {
            bail!("failed to signal PID {pid} ({sig}): {}", stderr.trim());
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn terminate_pid(pid: u32, force: bool) -> anyhow::Result<()> {
    let mut cmd = Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string(), "/T"]);
    if force {
        cmd.arg("/F");
    }
    let out = cmd.output().context("failed to invoke `taskkill`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.to_ascii_lowercase().contains("not found") {
            bail!("failed to stop PID {pid}: {}", stderr.trim());
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn terminate_pid(_pid: u32, _force: bool) -> anyhow::Result<()> {
    bail!("stopping background processes is unsupported on this OS")
}

/// Resolves when the server should begin graceful shutdown (`SIGINT`, `SIGTERM`, or Windows
/// console/shutdown control events). When `is_daemon` is true on Unix, `SIGHUP` is ignored so
/// closing the launching terminal does not terminate the background process.
pub async fn shutdown_signal(is_daemon: bool) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        if is_daemon && let Ok(mut sighup) = signal(SignalKind::hangup()) {
            tokio::spawn(async move { while sighup.recv().await.is_some() {} });
        }

        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let sigterm = async {
            if let Ok(mut term) = signal(SignalKind::terminate()) {
                term.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            _ = ctrl_c => {}
            _ = sigterm => {}
        }
    }

    #[cfg(windows)]
    {
        let _ = is_daemon;
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let ctrl_break = async {
            if let Ok(mut s) = tokio::signal::windows::ctrl_break() {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let ctrl_close = async {
            if let Ok(mut s) = tokio::signal::windows::ctrl_close() {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let ctrl_shutdown = async {
            if let Ok(mut s) = tokio::signal::windows::ctrl_shutdown() {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = ctrl_c => {}
            _ = ctrl_break => {}
            _ = ctrl_close => {}
            _ = ctrl_shutdown => {}
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = is_daemon;
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Inspects the current detached daemon state (checking PID liveness and `/health/liveness`).
pub async fn inspect_daemon(data_dir: &Path) -> DaemonInspection {
    let Some(state) = load_daemon_state(data_dir) else {
        return DaemonInspection::Stopped;
    };
    if is_pid_alive(state.pid) {
        let healthy = probe_liveness(&state.host, state.port).await;
        DaemonInspection::Running { state, healthy }
    } else {
        DaemonInspection::Stale { state }
    }
}

/// Starts QuixiGate as a detached background process via safe re-exec.
pub async fn cmd_start(
    data_dir: &Path,
    args: &ServeArgs,
    wait_timeout_secs: u64,
) -> anyhow::Result<()> {
    match inspect_daemon(data_dir).await {
        DaemonInspection::Running { state, healthy } => {
            let status_note = if healthy { "healthy" } else { "starting" };
            println!(
                "QuixiGate is already running in the background (PID {}, http://{}:{}, {status_note}).",
                state.pid,
                probe_host_for_bind(&state.host),
                state.port
            );
            println!("  Log File : {}", state.log_file.display());
            println!("  Commands : `quixigate logs -f` | `quixigate restart` | `quixigate stop`");
            return Ok(());
        }
        DaemonInspection::Stale { state } => {
            let _ = fs::remove_file(daemon_state_path(data_dir));
            eprintln!(
                "Cleaned up stale daemon state for exited PID {}.",
                state.pid
            );
        }
        DaemonInspection::Stopped => {}
    }

    fs::create_dir_all(data_dir)
        .with_context(|| format!("failed to create data directory {}", data_dir.display()))?;

    let log_path = args
        .log_file
        .clone()
        .unwrap_or_else(|| default_log_file(data_dir));
    let log_stdout = open_log_file_append(&log_path)?;
    let log_stderr = log_stdout
        .try_clone()
        .context("failed to duplicate log file handle")?;

    let exe = std::env::current_exe().context("failed to locate current quixigate executable")?;
    // When stdout/stderr are already redirected to `log_path`, avoid passing `--log-file` so the
    // child doesn't open a second file descriptor to the same path.
    let serve_argv = args.to_serve_argv(false, None, None);

    let mut cmd = Command::new(&exe);
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("serve")
        .args(&serve_argv)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_stdout))
        .stderr(Stdio::from(log_stderr))
        .env("QUIXIGATE_DAEMON", "1")
        .env("QUIXIGATE_NO_BROWSER", "1");

    if let Some(mk) = args
        .master_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cmd.env("QUIXIGATE_MASTER_KEY", mk);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Put child into its own process group so terminal Ctrl+C / SIGHUP never kills it.
        cmd.process_group(0);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn background process {}", exe.display()))?;
    let pid = child.id();

    let state = DaemonState {
        pid,
        host: args.host.clone(),
        port: args.port,
        data_dir: data_dir.to_path_buf(),
        log_file: log_path.clone(),
        started_at_ms: chrono::Utc::now().timestamp_millis(),
        binary: exe,
        serve_args: serve_argv,
    };
    save_daemon_state(data_dir, &state)?;

    let deadline = Instant::now() + Duration::from_secs(wait_timeout_secs.max(1));
    let mut healthy = false;
    while Instant::now() < deadline {
        if let Some(exit_status) = child.try_wait()? {
            let _ = fs::remove_file(daemon_state_path(data_dir));
            let tail = read_tail_lines(&log_path, 25)
                .unwrap_or_default()
                .join("\n");
            if tail.is_empty() {
                bail!(
                    "QuixiGate exited immediately ({exit_status}). Check {}",
                    log_path.display()
                );
            } else {
                bail!(
                    "QuixiGate exited immediately ({exit_status}). Recent log output ({}):\n{tail}",
                    log_path.display()
                );
            }
        }
        if probe_liveness(&args.host, args.port).await {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let url = format!("http://{}:{}", probe_host_for_bind(&args.host), args.port);
    if healthy {
        println!("Started QuixiGate in the background.");
    } else {
        println!(
            "Started QuixiGate in the background (still warming up after {wait_timeout_secs}s)."
        );
    }
    println!("  PID      : {pid}");
    println!("  Endpoint : {url}");
    println!("  Data Dir : {}", data_dir.display());
    println!("  Log File : {}", log_path.display());
    println!("  Commands : `quixigate logs -f` | `quixigate status` | `quixigate stop`");

    if args.open && std::env::var("QUIXIGATE_NO_BROWSER").is_err() {
        let target = if args.no_ui {
            format!("{url}/docs")
        } else {
            format!("{url}/ui")
        };
        let _ = open::that(&target);
    }

    Ok(())
}

/// Gracefully stops the detached background QuixiGate process.
pub async fn cmd_stop(data_dir: &Path, force: bool, timeout_secs: u64) -> anyhow::Result<()> {
    let Some(state) = load_daemon_state(data_dir) else {
        println!(
            "QuixiGate is not running (no daemon state in {}).",
            data_dir.display()
        );
        println!("  Tip: if managed by an OS service, run `quixigate service stop`.");
        return Ok(());
    };

    if !is_pid_alive(state.pid) {
        let _ = fs::remove_file(daemon_state_path(data_dir));
        println!(
            "QuixiGate PID {} is already stopped (cleaned up stale state file).",
            state.pid
        );
        return Ok(());
    }

    terminate_pid(state.pid, force)?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let mut stopped = false;
    while Instant::now() < deadline {
        if !is_pid_alive(state.pid) {
            stopped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    if !stopped {
        if force {
            bail!(
                "QuixiGate PID {} did not exit after forced termination",
                state.pid
            );
        }
        eprintln!(
            "PID {} did not exit within {timeout_secs}s; sending forced termination…",
            state.pid
        );
        terminate_pid(state.pid, true)?;
        let force_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < force_deadline {
            if !is_pid_alive(state.pid) {
                stopped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    if stopped {
        let _ = fs::remove_file(daemon_state_path(data_dir));
        println!("Stopped QuixiGate (PID {}).", state.pid);
        Ok(())
    } else {
        bail!("failed to stop QuixiGate (PID {})", state.pid)
    }
}

/// Restarts the detached background QuixiGate daemon, preserving previous flags unless overridden.
pub async fn cmd_restart(
    data_dir: &Path,
    new_args: &ServeArgs,
    has_explicit_args: bool,
    wait_timeout_secs: u64,
) -> anyhow::Result<()> {
    let prev = load_daemon_state(data_dir);
    if prev.is_some() {
        cmd_stop(data_dir, false, 10).await?;
    }

    if !has_explicit_args
        && let Some(prev_state) = prev
        && !prev_state.serve_args.is_empty()
    {
        return restart_from_saved_state(data_dir, &prev_state, wait_timeout_secs).await;
    }

    cmd_start(data_dir, new_args, wait_timeout_secs).await
}

async fn restart_from_saved_state(
    data_dir: &Path,
    prev: &DaemonState,
    wait_timeout_secs: u64,
) -> anyhow::Result<()> {
    let log_path = prev.log_file.clone();
    let log_stdout = open_log_file_append(&log_path)?;
    let log_stderr = log_stdout
        .try_clone()
        .context("failed to duplicate log file handle")?;
    let exe = std::env::current_exe().unwrap_or_else(|_| prev.binary.clone());

    let mut cmd = Command::new(&exe);
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("serve")
        .args(&prev.serve_args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_stdout))
        .stderr(Stdio::from(log_stderr))
        .env("QUIXIGATE_DAEMON", "1")
        .env("QUIXIGATE_NO_BROWSER", "1");

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to restart {}", exe.display()))?;
    let pid = child.id();
    let state = DaemonState {
        pid,
        host: prev.host.clone(),
        port: prev.port,
        data_dir: data_dir.to_path_buf(),
        log_file: log_path.clone(),
        started_at_ms: chrono::Utc::now().timestamp_millis(),
        binary: exe,
        serve_args: prev.serve_args.clone(),
    };
    save_daemon_state(data_dir, &state)?;

    let deadline = Instant::now() + Duration::from_secs(wait_timeout_secs.max(1));
    while Instant::now() < deadline {
        if let Some(exit_status) = child.try_wait()? {
            let _ = fs::remove_file(daemon_state_path(data_dir));
            let tail = read_tail_lines(&log_path, 25)
                .unwrap_or_default()
                .join("\n");
            bail!("QuixiGate exited immediately on restart ({exit_status}):\n{tail}");
        }
        if probe_liveness(&prev.host, prev.port).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    println!(
        "Restarted QuixiGate (PID {}, http://{}:{}).",
        pid,
        probe_host_for_bind(&prev.host),
        prev.port
    );
    println!("  Log File : {}", log_path.display());
    Ok(())
}

/// Reads the last `max_lines` lines from a UTF-8 log file cleanly.
pub fn read_tail_lines(path: &Path, max_lines: usize) -> io::Result<Vec<String>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut ring = std::collections::VecDeque::with_capacity(max_lines.min(1024));
    for line in reader.lines() {
        let line = line?;
        if max_lines == 0 {
            continue;
        }
        if ring.len() == max_lines {
            ring.pop_front();
        }
        ring.push_back(line);
    }
    Ok(ring.into_iter().collect())
}

/// Displays (and optionally follows) the background gateway log file.
pub async fn cmd_logs(log_path: &Path, lines: usize, follow: bool) -> anyhow::Result<()> {
    if !log_path.exists() {
        println!("No log file found at {}.", log_path.display());
        println!(
            "  Start the background daemon with `quixigate start` or `quixigate service install`."
        );
        return Ok(());
    }

    let initial = read_tail_lines(log_path, lines)
        .with_context(|| format!("failed to read {}", log_path.display()))?;
    let mut stdout = io::stdout().lock();
    for line in &initial {
        writeln!(stdout, "{line}")?;
    }
    stdout.flush()?;
    drop(stdout);

    if !follow {
        return Ok(());
    }

    let mut offset = fs::metadata(log_path).map(|m| m.len()).unwrap_or(0);
    let mut buf = vec![0u8; 8192];

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                let Ok(meta) = fs::metadata(log_path) else {
                    continue;
                };
                if meta.len() < offset {
                    // File was truncated or rotated.
                    offset = 0;
                }
                if meta.len() > offset
                    && let Ok(mut f) = File::open(log_path)
                    && f.seek(SeekFrom::Start(offset)).is_ok()
                {
                    loop {
                        match f.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                offset += n as u64;
                                let mut out = io::stdout().lock();
                                let _ = out.write_all(&buf[..n]);
                                let _ = out.flush();
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file_roundtrip_and_parsing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.env");
        let mut vars = BTreeMap::new();
        vars.insert(
            "QUIXIGATE_MASTER_KEY".to_owned(),
            "sk-qx-master-abc\"123\\xyz".to_owned(),
        );
        vars.insert(
            "QUIXIGATE_OLLAMA_URL".to_owned(),
            "http://127.0.0.1:11434".to_owned(),
        );
        write_env_file(&path, &vars).unwrap();

        let parsed = load_env_file(&path).unwrap();
        assert_eq!(parsed, vars);

        let manual = parse_env_file_contents(
            "# comment\n\nexport FOO=bar\nSINGLE='hello world'\nDOUBLE=\"a\\nb\"\nINVALID_LINE\n",
        );
        assert_eq!(manual.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(
            manual.get("SINGLE").map(String::as_str),
            Some("hello world")
        );
        assert_eq!(manual.get("DOUBLE").map(String::as_str), Some("a\nb"));
        assert!(!manual.contains_key("INVALID_LINE"));
    }

    #[test]
    fn serve_args_never_emit_master_key_in_argv() {
        let args = ServeArgs {
            host: "0.0.0.0".to_owned(),
            port: 4040,
            require_auth: true,
            no_trust_containers: true,
            trusted_cidrs: vec!["100.64.0.0/10".to_owned()],
            master_key: Some("super-secret-master-key".to_owned()),
            ui: true,
            no_ui: false,
            open: true,
            ollama_url: Some("http://localhost:11434".to_owned()),
            llamacpp_url: None,
            lmstudio_url: None,
            env_file: None,
            log_file: None,
        };
        let argv = args.to_serve_argv(false, Some(Path::new("/tmp/service.env")), None);
        assert!(!argv.iter().any(|a| a.contains("super-secret-master-key")));
        assert!(!argv.iter().any(|a| a == "--master-key"));
        assert!(!argv.iter().any(|a| a == "--open"));
        assert!(argv.windows(2).any(|w| w == ["--host", "0.0.0.0"]));
        assert!(argv.windows(2).any(|w| w == ["--port", "4040"]));
        assert!(
            argv.windows(2)
                .any(|w| w == ["--env-file", "/tmp/service.env"])
        );
    }

    #[test]
    fn probe_host_maps_wildcards() {
        assert_eq!(probe_host_for_bind("0.0.0.0"), "127.0.0.1");
        assert_eq!(probe_host_for_bind("::"), "[::1]");
        assert_eq!(probe_host_for_bind("::1"), "[::1]");
        assert_eq!(probe_host_for_bind("127.0.0.1"), "127.0.0.1");
    }

    #[test]
    fn log_rotation_and_tail_work() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("quixigate.log");
        fs::write(&log, "line1\nline2\nline3\nline4\n").unwrap();
        assert_eq!(read_tail_lines(&log, 2).unwrap(), vec!["line3", "line4"]);

        rotate_log_if_needed(&log, 10, 2).unwrap();
        assert!(!log.exists());
        assert!(dir.path().join("quixigate.log.1").exists());
    }
}
