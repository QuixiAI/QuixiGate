//! Native OS background service management (`quixigate service ...`).
//!
//! Defaults to **per-user** services (no `sudo` / UAC required, shares `$HOME/.quixigate`
//! with `quixigate login`, `status`, and `run`):
//! - macOS: `launchd` LaunchAgent (`~/Library/LaunchAgents/ai.quixi.quixigate.plist`)
//! - Linux: `systemd --user` (`~/.config/systemd/user/quixigate.service`), plus `--system`
//! - Windows: per-user Task Scheduler (`QuixiGate`, logon trigger, hidden, restart on failure)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};
use clap::Subcommand;

use crate::daemon::{
    ServeArgs, cmd_logs, default_log_file, probe_liveness, service_env_file, write_env_file,
};

#[allow(dead_code)]
pub const LAUNCHD_LABEL: &str = "ai.quixi.quixigate";
#[allow(dead_code)]
pub const SYSTEMD_UNIT_NAME: &str = "quixigate.service";
#[allow(dead_code)]
pub const WINDOWS_TASK_NAME: &str = "QuixiGate";

#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceFormat {
    Auto,
    Launchd,
    Systemd,
    Windows,
}

#[derive(Subcommand, Debug)]
pub enum ServiceAction {
    /// Install and start QuixiGate as a native OS background service (per-user by default).
    Install {
        #[command(flatten)]
        serve: ServeArgs,
        /// Install as a system-wide service (Linux `/etc/systemd/system`, macOS `/Library/LaunchDaemons`; requires elevated privileges).
        #[arg(long)]
        system: bool,
        /// Print the generated service definition to stdout without installing it.
        #[arg(long)]
        print: bool,
        /// Override target format when using `--print` (`auto`, `launchd`, `systemd`, `windows`).
        #[arg(long, value_enum, default_value_t = ServiceFormat::Auto)]
        format: ServiceFormat,
        /// Install the service definition without starting it immediately.
        #[arg(long)]
        no_start: bool,
    },
    /// Stop and remove the installed OS background service (preserves data directory & vault).
    Uninstall {
        /// Target the system-wide service instead of the per-user service.
        #[arg(long)]
        system: bool,
    },
    /// Start the installed OS background service.
    Start {
        #[arg(long)]
        system: bool,
    },
    /// Stop the installed OS background service.
    Stop {
        #[arg(long)]
        system: bool,
    },
    /// Restart the installed OS background service.
    Restart {
        #[arg(long)]
        system: bool,
    },
    /// Show OS service installation and runtime status.
    Status {
        #[arg(long)]
        system: bool,
    },
    /// Show or stream logs from the installed OS service.
    Logs {
        #[arg(long)]
        system: bool,
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
        #[arg(short, long)]
        follow: bool,
    },
}

/// Platform-independent specification rendered into launchd / systemd / Windows Task Scheduler files.
#[derive(Debug, Clone)]
pub struct ServiceSpec {
    pub binary: PathBuf,
    pub data_dir: PathBuf,
    pub log_file: PathBuf,
    pub env_file: Option<PathBuf>,
    pub serve_argv: Vec<String>,
    pub system_scope: bool,
    pub host: String,
    pub port: u16,
}

impl ServiceSpec {
    pub fn full_argv(&self) -> Vec<String> {
        let mut args = Vec::with_capacity(self.serve_argv.len() + 4);
        args.push(self.binary.to_string_lossy().into_owned());
        args.push("--data-dir".to_owned());
        args.push(self.data_dir.to_string_lossy().into_owned());
        args.push("serve".to_owned());
        args.extend(self.serve_argv.iter().cloned());
        args
    }
}

/// Summary shown inside `quixigate status` / `quixigate doctor`.
#[derive(Debug, Clone)]
pub struct InstalledServiceSummary {
    pub manager: &'static str,
    pub scope: &'static str,
    pub definition_path: PathBuf,
    pub active: bool,
}

pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Quotes a single token for systemd `ExecStart=` / `WorkingDirectory=` lines.
pub fn systemd_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_' | ':' | '=' | ',')
        })
    {
        return arg.to_owned();
    }
    let escaped = arg
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "$$")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

/// Quotes a Windows command-line argument using standard CreateProcess/CommandLineToArgvW rules.
pub fn windows_quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        if c == '\\' {
            backslashes += 1;
        } else if c == '"' {
            out.push_str(&"\\".repeat(backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            if backslashes > 0 {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
            }
            out.push(c);
        }
    }
    if backslashes > 0 {
        out.push_str(&"\\".repeat(backslashes * 2));
    }
    out.push('"');
    out
}

/// Renders a macOS `launchd` LaunchAgent / LaunchDaemon `.plist`.
pub fn render_launchd_plist(spec: &ServiceSpec) -> String {
    let mut args_xml = String::new();
    for arg in spec.full_argv() {
        args_xml.push_str(&format!("        <string>{}</string>\n", xml_escape(&arg)));
    }
    let log_esc = xml_escape(&spec.log_file.to_string_lossy());
    let wd_esc = xml_escape(&spec.data_dir.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}    </array>
    <key>WorkingDirectory</key>
    <string>{wd_esc}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>{log_esc}</string>
    <key>StandardErrorPath</key>
    <string>{log_esc}</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
        <key>QUIXIGATE_NO_BROWSER</key>
        <string>1</string>
    </dict>
</dict>
</plist>
"#
    )
}

/// Renders a Linux `systemd` unit file (user or system scope).
pub fn render_systemd_unit(spec: &ServiceSpec) -> String {
    let exec_start = spec
        .full_argv()
        .iter()
        .map(|a| systemd_quote(a))
        .collect::<Vec<_>>()
        .join(" ");
    let wd = systemd_quote(&spec.data_dir.to_string_lossy());
    let env_line = spec
        .env_file
        .as_ref()
        .map(|p| format!("EnvironmentFile=-{}\n", systemd_quote(&p.to_string_lossy())))
        .unwrap_or_default();
    let wanted_by = if spec.system_scope {
        "multi-user.target"
    } else {
        "default.target"
    };
    format!(
        "[Unit]\n\
         Description=QuixiGate AI Gateway\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         WorkingDirectory={wd}\n\
         Environment=QUIXIGATE_NO_BROWSER=1\n\
         {env_line}\
         Restart=on-failure\n\
         RestartSec=3\n\
         TimeoutStopSec=15\n\
         LimitNOFILE=65536\n\
         \n\
         [Install]\n\
         WantedBy={wanted_by}\n"
    )
}

/// Renders a Windows Task Scheduler XML definition (per-user, hidden, logon trigger, auto-restart).
pub fn render_windows_task_xml(spec: &ServiceSpec) -> String {
    let cmd_esc = xml_escape(&spec.binary.to_string_lossy());
    let mut args = vec![
        "--data-dir".to_owned(),
        spec.data_dir.to_string_lossy().into_owned(),
        "serve".to_owned(),
    ];
    args.extend(spec.serve_argv.iter().cloned());
    let args_joined = args
        .iter()
        .map(|a| windows_quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let args_esc = xml_escape(&args_joined);
    let wd_esc = xml_escape(&spec.data_dir.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>QuixiGate AI Gateway background service</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd_esc}</Command>
      <Arguments>{args_esc}</Arguments>
      <WorkingDirectory>{wd_esc}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#
    )
}

fn collect_service_secrets(serve: &ServeArgs) -> BTreeMap<String, String> {
    let mut env_vars = BTreeMap::new();
    if let Some(mk) = serve
        .master_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        env_vars.insert("QUIXIGATE_MASTER_KEY".to_owned(), mk.to_owned());
    } else if let Ok(lmk) = std::env::var("LITELLM_MASTER_KEY")
        && !lmk.trim().is_empty()
    {
        env_vars.insert("LITELLM_MASTER_KEY".to_owned(), lmk.trim().to_owned());
    }
    env_vars
}

fn build_service_spec(
    data_dir: &Path,
    serve: &ServeArgs,
    system_scope: bool,
    write_secrets_file: bool,
    embed_log_file_arg: bool,
) -> anyhow::Result<ServiceSpec> {
    let binary =
        std::env::current_exe().context("failed to locate current quixigate executable")?;
    let abs_data_dir = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(data_dir)
    };
    let log_file = serve
        .log_file
        .clone()
        .unwrap_or_else(|| default_log_file(&abs_data_dir));

    let secrets = collect_service_secrets(serve);
    let env_file = if let Some(explicit) = &serve.env_file {
        Some(explicit.clone())
    } else if !secrets.is_empty() {
        let p = service_env_file(&abs_data_dir);
        if write_secrets_file {
            write_env_file(&p, &secrets)?;
        }
        Some(p)
    } else {
        None
    };

    let override_log = embed_log_file_arg.then_some(log_file.as_path());
    let serve_argv = serve.to_serve_argv(false, env_file.as_deref(), override_log);

    Ok(ServiceSpec {
        binary,
        data_dir: abs_data_dir,
        log_file,
        env_file,
        serve_argv,
        system_scope,
        host: serve.host.clone(),
        port: serve.port,
    })
}

pub async fn cmd_service(data_dir: &Path, action: ServiceAction) -> anyhow::Result<()> {
    match action {
        ServiceAction::Install {
            serve,
            system,
            print,
            format,
            no_start,
        } => {
            if print {
                let embed_log = matches!(format, ServiceFormat::Windows)
                    || (matches!(format, ServiceFormat::Auto) && cfg!(windows));
                let spec = build_service_spec(data_dir, &serve, system, false, embed_log)?;
                let rendered = match format {
                    ServiceFormat::Auto => render_for_current_os(&spec),
                    ServiceFormat::Launchd => render_launchd_plist(&spec),
                    ServiceFormat::Systemd => render_systemd_unit(&spec),
                    ServiceFormat::Windows => render_windows_task_xml(&spec),
                };
                print!("{rendered}");
                if let Some(ef) = &spec.env_file
                    && serve.env_file.is_none()
                {
                    eprintln!(
                        "# Note: secrets (master key) will be written to {} (0600) on actual install.",
                        ef.display()
                    );
                }
                return Ok(());
            }
            install_platform_service(data_dir, &serve, system, no_start).await
        }
        ServiceAction::Uninstall { system } => uninstall_platform_service(data_dir, system),
        ServiceAction::Start { system } => start_platform_service(data_dir, system).await,
        ServiceAction::Stop { system } => stop_platform_service(data_dir, system),
        ServiceAction::Restart { system } => restart_platform_service(data_dir, system).await,
        ServiceAction::Status { system } => status_platform_service(data_dir, system).await,
        ServiceAction::Logs {
            system,
            lines,
            follow,
        } => logs_platform_service(data_dir, system, lines, follow).await,
    }
}

fn render_for_current_os(spec: &ServiceSpec) -> String {
    #[cfg(target_os = "macos")]
    {
        render_launchd_plist(spec)
    }
    #[cfg(target_os = "linux")]
    {
        render_systemd_unit(spec)
    }
    #[cfg(windows)]
    {
        render_windows_task_xml(spec)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        render_systemd_unit(spec)
    }
}

// ============================================================================
// macOS (launchd)
// ============================================================================

#[cfg(target_os = "macos")]
fn launchd_plist_path(system: bool) -> anyhow::Result<PathBuf> {
    if system {
        return Ok(PathBuf::from(format!(
            "/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist"
        )));
    }
    let home = directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .context("could not determine user home directory")?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist")))
}

#[cfg(target_os = "macos")]
fn launchd_domain(system: bool) -> anyhow::Result<String> {
    if system {
        return Ok("system".to_owned());
    }
    let out = Command::new("id")
        .arg("-u")
        .output()
        .context("failed to determine current UID via `id -u`")?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if uid.is_empty() {
        bail!("failed to determine current user UID");
    }
    Ok(format!("gui/{uid}"))
}

#[cfg(target_os = "macos")]
fn launchd_service_target(system: bool) -> anyhow::Result<String> {
    Ok(format!("{}/{LAUNCHD_LABEL}", launchd_domain(system)?))
}

#[cfg(target_os = "macos")]
fn run_cmd_checked(program: &str, args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `{program}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "`{program} {}` failed ({}): {}{}",
            args.join(" "),
            out.status,
            stderr.trim(),
            if stdout.trim().is_empty() {
                String::new()
            } else {
                format!(" {}", stdout.trim())
            }
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "macos")]
async fn install_platform_service(
    data_dir: &Path,
    serve: &ServeArgs,
    system: bool,
    no_start: bool,
) -> anyhow::Result<()> {
    let spec = build_service_spec(data_dir, serve, system, true, false)?;
    fs::create_dir_all(&spec.data_dir)?;
    if let Some(log_parent) = spec.log_file.parent() {
        fs::create_dir_all(log_parent)?;
    }

    let plist_path = launchd_plist_path(system)?;
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let plist_content = render_launchd_plist(&spec);
    fs::write(&plist_path, plist_content)
        .with_context(|| format!("failed to write {}", plist_path.display()))?;

    let domain = launchd_domain(system)?;
    let target = format!("{domain}/{LAUNCHD_LABEL}");
    let plist_str = plist_path.to_string_lossy().into_owned();

    // Unload any previous registration first (ignore errors if not loaded).
    let _ = Command::new("launchctl")
        .args(["bootout", &target])
        .output();

    if !no_start {
        run_cmd_checked("launchctl", &["bootstrap", &domain, &plist_str])?;
        let _ = Command::new("launchctl")
            .args(["kickstart", "-k", &target])
            .output();
        for _ in 0..40 {
            if probe_liveness(&spec.host, spec.port).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    println!(
        "Installed macOS launchd {} `{LAUNCHD_LABEL}`.",
        if system {
            "LaunchDaemon"
        } else {
            "LaunchAgent"
        }
    );
    println!("  Plist    : {}", plist_path.display());
    println!("  Data Dir : {}", spec.data_dir.display());
    println!("  Log File : {}", spec.log_file.display());
    if no_start {
        println!("  Status   : installed (not started; run `quixigate service start`)");
    } else {
        println!(
            "  Status   : running (starts automatically on {})",
            if system { "boot" } else { "login" }
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    let plist_path = launchd_plist_path(system)?;
    let target = launchd_service_target(system)?;
    let _ = Command::new("launchctl")
        .args(["bootout", &target])
        .output();
    if plist_path.exists() {
        fs::remove_file(&plist_path)
            .with_context(|| format!("failed to remove {}", plist_path.display()))?;
        println!(
            "Uninstalled macOS launchd service `{LAUNCHD_LABEL}` (removed {}).",
            plist_path.display()
        );
    } else {
        println!(
            "macOS launchd service `{LAUNCHD_LABEL}` is not installed ({} not found).",
            plist_path.display()
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn start_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    let plist_path = launchd_plist_path(system)?;
    if !plist_path.exists() {
        bail!(
            "service is not installed ({} not found). Run `quixigate service install` first.",
            plist_path.display()
        );
    }
    let domain = launchd_domain(system)?;
    let target = format!("{domain}/{LAUNCHD_LABEL}");
    let loaded = Command::new("launchctl")
        .args(["print", &target])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !loaded {
        let plist_str = plist_path.to_string_lossy().into_owned();
        run_cmd_checked("launchctl", &["bootstrap", &domain, &plist_str])?;
    }
    run_cmd_checked("launchctl", &["kickstart", &target])?;
    println!("Started macOS launchd service `{LAUNCHD_LABEL}`.");
    Ok(())
}

#[cfg(target_os = "macos")]
fn stop_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    let target = launchd_service_target(system)?;
    let _ = Command::new("launchctl")
        .args(["bootout", &target])
        .output();
    println!("Stopped macOS launchd service `{LAUNCHD_LABEL}`.");
    Ok(())
}

#[cfg(target_os = "macos")]
async fn restart_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    let plist_path = launchd_plist_path(system)?;
    if !plist_path.exists() {
        bail!(
            "service is not installed ({} not found). Run `quixigate service install` first.",
            plist_path.display()
        );
    }
    let domain = launchd_domain(system)?;
    let target = format!("{domain}/{LAUNCHD_LABEL}");
    let loaded = Command::new("launchctl")
        .args(["print", &target])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if loaded {
        run_cmd_checked("launchctl", &["kickstart", "-k", &target])?;
    } else {
        let plist_str = plist_path.to_string_lossy().into_owned();
        run_cmd_checked("launchctl", &["bootstrap", &domain, &plist_str])?;
    }
    println!("Restarted macOS launchd service `{LAUNCHD_LABEL}`.");
    Ok(())
}

#[cfg(target_os = "macos")]
async fn status_platform_service(data_dir: &Path, system: bool) -> anyhow::Result<()> {
    let plist_path = launchd_plist_path(system)?;
    let installed = plist_path.exists();
    let target = launchd_service_target(system)?;
    let out = Command::new("launchctl").args(["print", &target]).output();
    let (loaded, pid_line, state_line) = match out {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            let pid = text
                .lines()
                .find(|l| l.trim_start().starts_with("pid ="))
                .map(|l| l.trim().to_owned());
            let st = text
                .lines()
                .find(|l| l.trim_start().starts_with("state ="))
                .map(|l| l.trim().to_owned());
            (true, pid, st)
        }
        _ => (false, None, None),
    };

    println!(
        "QuixiGate OS Service (macOS launchd {})",
        if system {
            "LaunchDaemon"
        } else {
            "LaunchAgent"
        }
    );
    println!("  Label     : {LAUNCHD_LABEL}");
    println!(
        "  Installed : {} ({})",
        if installed { "yes" } else { "no" },
        plist_path.display()
    );
    println!("  Loaded    : {}", if loaded { "yes" } else { "no" });
    if let Some(st) = state_line {
        println!("  Launchd   : {st}");
    }
    if let Some(pid) = pid_line {
        println!("  Process   : {pid}");
    }
    println!("  Log File  : {}", default_log_file(data_dir).display());
    Ok(())
}

#[cfg(target_os = "macos")]
async fn logs_platform_service(
    data_dir: &Path,
    _system: bool,
    lines: usize,
    follow: bool,
) -> anyhow::Result<()> {
    cmd_logs(&default_log_file(data_dir), lines, follow).await
}

// ============================================================================
// Linux (systemd)
// ============================================================================

#[cfg(target_os = "linux")]
fn systemd_unit_path(system: bool) -> anyhow::Result<PathBuf> {
    if system {
        return Ok(PathBuf::from(format!(
            "/etc/systemd/system/{SYSTEMD_UNIT_NAME}"
        )));
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg)
            .join("systemd")
            .join("user")
            .join(SYSTEMD_UNIT_NAME));
    }
    let home = directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .context("could not determine user home directory")?;
    Ok(home
        .join(".config")
        .join("systemd")
        .join("user")
        .join(SYSTEMD_UNIT_NAME))
}

#[cfg(target_os = "linux")]
fn systemctl_cmd(system: bool, extra: &[&str]) -> anyhow::Result<String> {
    let mut args = Vec::new();
    if !system {
        args.push("--user");
    }
    args.extend_from_slice(extra);
    let out = Command::new("systemctl")
        .args(&args)
        .output()
        .context("failed to execute `systemctl` — is systemd running on this host?")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`systemctl {}` failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "linux")]
async fn install_platform_service(
    data_dir: &Path,
    serve: &ServeArgs,
    system: bool,
    no_start: bool,
) -> anyhow::Result<()> {
    let spec = build_service_spec(data_dir, serve, system, true, false)?;
    fs::create_dir_all(&spec.data_dir)?;

    let unit_path = systemd_unit_path(system)?;
    if let Some(parent) = unit_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    fs::write(&unit_path, render_systemd_unit(&spec))
        .with_context(|| format!("failed to write {}", unit_path.display()))?;

    systemctl_cmd(system, &["daemon-reload"])?;
    if no_start {
        systemctl_cmd(system, &["enable", SYSTEMD_UNIT_NAME])?;
    } else {
        systemctl_cmd(system, &["enable", "--now", SYSTEMD_UNIT_NAME])?;
        for _ in 0..40 {
            if probe_liveness(&spec.host, spec.port).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    println!(
        "Installed Linux systemd {} unit `{SYSTEMD_UNIT_NAME}`.",
        if system { "system" } else { "user" }
    );
    println!("  Unit File : {}", unit_path.display());
    println!("  Data Dir  : {}", spec.data_dir.display());
    if !system {
        println!(
            "  Tip       : On headless/SSH servers, run `loginctl enable-linger $USER` so the service stays alive after logout."
        );
    }
    println!("  Logs      : `quixigate service logs -f`");
    Ok(())
}

#[cfg(target_os = "linux")]
fn uninstall_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    let _ = systemctl_cmd(system, &["disable", "--now", SYSTEMD_UNIT_NAME]);
    let unit_path = systemd_unit_path(system)?;
    if unit_path.exists() {
        fs::remove_file(&unit_path)
            .with_context(|| format!("failed to remove {}", unit_path.display()))?;
        let _ = systemctl_cmd(system, &["daemon-reload"]);
        println!(
            "Uninstalled systemd unit `{SYSTEMD_UNIT_NAME}` (removed {}).",
            unit_path.display()
        );
    } else {
        println!(
            "systemd unit `{SYSTEMD_UNIT_NAME}` is not installed ({} not found).",
            unit_path.display()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn start_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    systemctl_cmd(system, &["start", SYSTEMD_UNIT_NAME])?;
    println!("Started systemd service `{SYSTEMD_UNIT_NAME}`.");
    Ok(())
}

#[cfg(target_os = "linux")]
fn stop_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    systemctl_cmd(system, &["stop", SYSTEMD_UNIT_NAME])?;
    println!("Stopped systemd service `{SYSTEMD_UNIT_NAME}`.");
    Ok(())
}

#[cfg(target_os = "linux")]
async fn restart_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    systemctl_cmd(system, &["restart", SYSTEMD_UNIT_NAME])?;
    println!("Restarted systemd service `{SYSTEMD_UNIT_NAME}`.");
    Ok(())
}

#[cfg(target_os = "linux")]
async fn status_platform_service(_data_dir: &Path, system: bool) -> anyhow::Result<()> {
    let unit_path = systemd_unit_path(system)?;
    let installed = unit_path.exists();
    let mut show_args = Vec::new();
    if !system {
        show_args.push("--user");
    }
    show_args.extend_from_slice(&[
        "show",
        SYSTEMD_UNIT_NAME,
        "--property=ActiveState,SubState,MainPID,UnitFileState",
        "--no-pager",
    ]);
    let out = Command::new("systemctl").args(&show_args).output();

    println!(
        "QuixiGate OS Service (Linux systemd {})",
        if system { "system" } else { "user" }
    );
    println!("  Unit      : {SYSTEMD_UNIT_NAME}");
    println!(
        "  Installed : {} ({})",
        if installed { "yes" } else { "no" },
        unit_path.display()
    );
    if let Ok(o) = out
        && o.status.success()
    {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            if !line.trim().is_empty() {
                println!("  {line}");
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn logs_platform_service(
    data_dir: &Path,
    system: bool,
    lines: usize,
    follow: bool,
) -> anyhow::Result<()> {
    let mut args = Vec::new();
    if !system {
        args.push("--user".to_owned());
    }
    args.push("-u".to_owned());
    args.push(SYSTEMD_UNIT_NAME.to_owned());
    args.push("-n".to_owned());
    args.push(lines.to_string());
    args.push("--no-pager".to_owned());
    if follow {
        args.push("-f".to_owned());
    }
    let status = tokio::process::Command::new("journalctl")
        .args(&args)
        .status()
        .await;
    match status {
        Ok(s) if s.success() => Ok(()),
        _ => {
            // Fallback to file logs if journalctl isn't available.
            cmd_logs(&default_log_file(data_dir), lines, follow).await
        }
    }
}

// ============================================================================
// Windows (Per-user Task Scheduler — zero UAC required)
// ============================================================================

#[cfg(windows)]
fn windows_task_xml_path(data_dir: &Path) -> PathBuf {
    data_dir.join("quixigate-task.xml")
}

#[cfg(windows)]
fn write_utf16_le_with_bom(path: &Path, content: &str) -> anyhow::Result<()> {
    let mut bytes = Vec::with_capacity(2 + content.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in content.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(windows)]
fn run_schtasks(args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new("schtasks.exe")
        .args(args)
        .output()
        .context("failed to execute `schtasks.exe`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "`schtasks {}` failed ({}): {}{}",
            args.join(" "),
            out.status,
            stderr.trim(),
            if stdout.trim().is_empty() {
                String::new()
            } else {
                format!(" {}", stdout.trim())
            }
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
async fn install_platform_service(
    data_dir: &Path,
    serve: &ServeArgs,
    system: bool,
    no_start: bool,
) -> anyhow::Result<()> {
    if system {
        eprintln!(
            "Note: `--system` on Windows registers a per-user Task Scheduler logon task (no UAC needed)."
        );
    }
    let spec = build_service_spec(data_dir, serve, false, true, true)?;
    fs::create_dir_all(&spec.data_dir)?;
    if let Some(log_parent) = spec.log_file.parent() {
        fs::create_dir_all(log_parent)?;
    }

    let xml_path = windows_task_xml_path(&spec.data_dir);
    write_utf16_le_with_bom(&xml_path, &render_windows_task_xml(&spec))?;
    let xml_str = xml_path.to_string_lossy().into_owned();
    run_schtasks(&["/Create", "/TN", WINDOWS_TASK_NAME, "/XML", &xml_str, "/F"])?;

    if !no_start {
        run_schtasks(&["/Run", "/TN", WINDOWS_TASK_NAME])?;
        for _ in 0..40 {
            if probe_liveness(&spec.host, spec.port).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    println!("Installed Windows Task Scheduler service `{WINDOWS_TASK_NAME}`.");
    println!("  Task XML : {}", xml_path.display());
    println!("  Data Dir : {}", spec.data_dir.display());
    println!("  Log File : {}", spec.log_file.display());
    println!(
        "  Status   : {}",
        if no_start {
            "installed (run `quixigate service start` to launch)"
        } else {
            "running (starts automatically at logon)"
        }
    );
    Ok(())
}

#[cfg(windows)]
fn uninstall_platform_service(data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    let _ = run_schtasks(&["/End", "/TN", WINDOWS_TASK_NAME]);
    let _ = run_schtasks(&["/Delete", "/TN", WINDOWS_TASK_NAME, "/F"]);
    let xml_path = windows_task_xml_path(data_dir);
    if xml_path.exists() {
        let _ = fs::remove_file(&xml_path);
    }
    println!("Uninstalled Windows Task Scheduler service `{WINDOWS_TASK_NAME}`.");
    Ok(())
}

#[cfg(windows)]
async fn start_platform_service(_data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    run_schtasks(&["/Run", "/TN", WINDOWS_TASK_NAME])?;
    println!("Started Windows Task Scheduler service `{WINDOWS_TASK_NAME}`.");
    Ok(())
}

#[cfg(windows)]
fn stop_platform_service(_data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    run_schtasks(&["/End", "/TN", WINDOWS_TASK_NAME])?;
    println!("Stopped Windows Task Scheduler service `{WINDOWS_TASK_NAME}`.");
    Ok(())
}

#[cfg(windows)]
async fn restart_platform_service(_data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    let _ = run_schtasks(&["/End", "/TN", WINDOWS_TASK_NAME]);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    run_schtasks(&["/Run", "/TN", WINDOWS_TASK_NAME])?;
    println!("Restarted Windows Task Scheduler service `{WINDOWS_TASK_NAME}`.");
    Ok(())
}

#[cfg(windows)]
async fn status_platform_service(data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    let out = Command::new("schtasks.exe")
        .args(["/Query", "/TN", WINDOWS_TASK_NAME, "/FO", "LIST"])
        .output();
    println!("QuixiGate OS Service (Windows Task Scheduler)");
    println!("  Task Name : {WINDOWS_TASK_NAME}");
    match out {
        Ok(o) if o.status.success() => {
            println!("  Installed : yes");
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                if line.starts_with("Status:") || line.starts_with("Next Run Time:") {
                    println!("  {line}");
                }
            }
        }
        _ => {
            println!("  Installed : no");
        }
    }
    println!("  Log File  : {}", default_log_file(data_dir).display());
    Ok(())
}

#[cfg(windows)]
async fn logs_platform_service(
    data_dir: &Path,
    _system: bool,
    lines: usize,
    follow: bool,
) -> anyhow::Result<()> {
    cmd_logs(&default_log_file(data_dir), lines, follow).await
}

// ============================================================================
// Other OS fallback
// ============================================================================

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
async fn install_platform_service(
    _data_dir: &Path,
    _serve: &ServeArgs,
    _system: bool,
    _no_start: bool,
) -> anyhow::Result<()> {
    bail!(
        "native OS service installation is supported on macOS, Linux, and Windows; use `quixigate start` / `quixigate stop` on this platform"
    )
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn uninstall_platform_service(_data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    bail!("native OS service management is unsupported on this platform")
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
async fn start_platform_service(_data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    bail!("native OS service management is unsupported on this platform")
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn stop_platform_service(_data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    bail!("native OS service management is unsupported on this platform")
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
async fn restart_platform_service(_data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    bail!("native OS service management is unsupported on this platform")
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
async fn status_platform_service(_data_dir: &Path, _system: bool) -> anyhow::Result<()> {
    bail!("native OS service management is unsupported on this platform")
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
async fn logs_platform_service(
    data_dir: &Path,
    _system: bool,
    lines: usize,
    follow: bool,
) -> anyhow::Result<()> {
    cmd_logs(&default_log_file(data_dir), lines, follow).await
}

// ============================================================================
// Lightweight detection for `quixigate status` & `quixigate doctor`
// ============================================================================

pub fn detect_installed_service(data_dir: &Path) -> Option<InstalledServiceSummary> {
    #[cfg(target_os = "macos")]
    {
        let _ = data_dir;
        for (system, scope) in [(false, "user"), (true, "system")] {
            if let Ok(path) = launchd_plist_path(system)
                && path.exists()
            {
                let active = launchd_service_target(system)
                    .ok()
                    .and_then(|t| Command::new("launchctl").args(["print", &t]).output().ok())
                    .map(|o| {
                        o.status.success()
                            && String::from_utf8_lossy(&o.stdout).contains("state = running")
                    })
                    .unwrap_or(false);
                return Some(InstalledServiceSummary {
                    manager: "launchd",
                    scope,
                    definition_path: path,
                    active,
                });
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let _ = data_dir;
        for (system, scope) in [(false, "user"), (true, "system")] {
            if let Ok(path) = systemd_unit_path(system)
                && path.exists()
            {
                let mut args = Vec::new();
                if !system {
                    args.push("--user");
                }
                args.extend_from_slice(&["is-active", "--quiet", SYSTEMD_UNIT_NAME]);
                let active = Command::new("systemctl")
                    .args(&args)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                return Some(InstalledServiceSummary {
                    manager: "systemd",
                    scope,
                    definition_path: path,
                    active,
                });
            }
        }
        None
    }
    #[cfg(windows)]
    {
        let path = windows_task_xml_path(data_dir);
        let out = Command::new("schtasks.exe")
            .args(["/Query", "/TN", WINDOWS_TASK_NAME, "/FO", "LIST"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let active = stdout.lines().any(|l| l.contains("Running"));
        Some(InstalledServiceSummary {
            manager: "Task Scheduler",
            scope: "user",
            definition_path: path,
            active,
        })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = data_dir;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(system_scope: bool) -> ServiceSpec {
        ServiceSpec {
            binary: PathBuf::from("/usr/local/bin/quixigate"),
            data_dir: PathBuf::from("/home/alice/.quixigate"),
            log_file: PathBuf::from("/home/alice/.quixigate/logs/quixigate.log"),
            env_file: Some(PathBuf::from("/home/alice/.quixigate/service.env")),
            serve_argv: vec![
                "--host".to_owned(),
                "127.0.0.1".to_owned(),
                "--port".to_owned(),
                "4000".to_owned(),
                "--env-file".to_owned(),
                "/home/alice/.quixigate/service.env".to_owned(),
            ],
            system_scope,
            host: "127.0.0.1".to_owned(),
            port: 4000,
        }
    }

    #[test]
    fn renders_valid_launchd_plist() {
        let plist = render_launchd_plist(&sample_spec(false));
        assert!(plist.contains("<string>ai.quixi.quixigate</string>"));
        assert!(plist.contains("<string>/usr/local/bin/quixigate</string>"));
        assert!(plist.contains("<string>serve</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(plist.contains("<key>SuccessfulExit</key>"));
        assert!(plist.contains("/home/alice/.quixigate/logs/quixigate.log"));
    }

    #[test]
    fn renders_valid_systemd_user_and_system_units() {
        let user_unit = render_systemd_unit(&sample_spec(false));
        assert!(user_unit.contains(
            "ExecStart=/usr/local/bin/quixigate --data-dir /home/alice/.quixigate serve"
        ));
        assert!(user_unit.contains("EnvironmentFile=-/home/alice/.quixigate/service.env"));
        assert!(user_unit.contains("WantedBy=default.target"));
        assert!(user_unit.contains("Restart=on-failure"));

        let sys_unit = render_systemd_unit(&sample_spec(true));
        assert!(sys_unit.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn renders_valid_windows_task_xml_with_escaping() {
        let mut spec = sample_spec(false);
        spec.binary = PathBuf::from(r"C:\Program Files\QuixiGate\bin\quixigate.exe");
        spec.data_dir = PathBuf::from(r"C:\Users\Alice & Bob\.quixigate");
        let xml = render_windows_task_xml(&spec);
        assert!(xml.contains("<LogonTrigger>"));
        assert!(xml.contains("<Hidden>true</Hidden>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("Alice &amp; Bob"));
        assert!(xml.contains("&quot;C:\\Users\\Alice &amp; Bob\\.quixigate&quot;"));
    }

    #[test]
    fn systemd_quoting_handles_spaces_and_specials() {
        assert_eq!(
            systemd_quote("/usr/local/bin/quixigate"),
            "/usr/local/bin/quixigate"
        );
        assert_eq!(
            systemd_quote("/Users/Alice Smith/.quixigate"),
            "\"/Users/Alice Smith/.quixigate\""
        );
        assert_eq!(systemd_quote("a$b%c"), "\"a$$b%%c\"");
    }
}
