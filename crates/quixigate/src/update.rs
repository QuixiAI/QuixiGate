//! Self-updater (`qg update`) for both the `qg` CLI binary (GitHub Releases with SHA-256
//! verification) and a running QuixiGate Docker container or local daemon/OS service.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Args;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{daemon, service};

const DEFAULT_REPO: &str = "QuixiAI/QuixiGate";
const DEFAULT_IMAGE: &str = "ghcr.io/quixiai/quixigate:latest";

#[derive(Args, Debug, Clone)]
pub struct UpdateArgs {
    /// Release tag to install (defaults to `latest`, e.g. `v0.2.7`).
    #[arg(long, default_value = "latest")]
    pub version: String,

    /// Check whether a newer release is available without modifying anything.
    #[arg(long)]
    pub check: bool,

    /// Only update the `qg` CLI binary (skip Docker container / daemon restart).
    #[arg(long, conflicts_with = "docker_only")]
    pub cli_only: bool,

    /// Only update the running Docker container (skip `qg` CLI binary update).
    #[arg(long, conflicts_with = "cli_only")]
    pub docker_only: bool,

    /// Force reinstall even if the current version/image already matches.
    #[arg(long)]
    pub force: bool,

    /// Docker container name to inspect and recreate when present.
    #[arg(long, default_value = "quixigate", env = "QUIXIGATE_CONTAINER_NAME")]
    pub container: String,

    /// Docker image to pull when updating a Docker container.
    #[arg(long, env = "QUIXIGATE_IMAGE")]
    pub image: Option<String>,
}

pub fn current_release_target() -> Option<&'static str> {
    match (std::env::consts::ARCH, std::env::consts::OS) {
        ("aarch64", "macos") => Some("aarch64-apple-darwin"),
        ("x86_64", "macos") => Some("x86_64-apple-darwin"),
        ("x86_64", "linux") => Some("x86_64-unknown-linux-gnu"),
        ("aarch64", "linux") => Some("aarch64-unknown-linux-gnu"),
        ("x86_64", "windows") => Some("x86_64-pc-windows-msvc"),
        _ => None,
    }
}

fn verify_sha256(bytes: &[u8], expected_file_text: &str) -> anyhow::Result<()> {
    let expected = expected_file_text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if expected.is_empty() {
        return Ok(());
    }
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        bail!("SHA-256 mismatch: expected {expected}, got {actual}");
    }
    Ok(())
}

pub async fn cmd_update(data_dir: &Path, args: &UpdateArgs) -> anyhow::Result<()> {
    let repo = std::env::var("QUIXIGATE_REPO")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_REPO.to_owned());
    let current_ver = env!("CARGO_PKG_VERSION");

    let http = reqwest::Client::builder()
        .user_agent(format!("qg/{current_ver}"))
        .timeout(Duration::from_secs(60))
        .build()?;

    let target_tag = if args.version == "latest" {
        let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
        let resp: Value = http
            .get(&api_url)
            .send()
            .await
            .with_context(|| format!("failed to query {api_url}"))?
            .error_for_status()
            .context("GitHub Releases API returned an error")?
            .json()
            .await?;
        resp.get("tag_name")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
            .context("GitHub release response missing tag_name")?
    } else if args.version.starts_with('v') {
        args.version.clone()
    } else {
        format!("v{}", args.version)
    };

    let target_ver = target_tag.trim_start_matches('v');
    let cli_up_to_date = target_ver == current_ver;

    if args.check {
        if cli_up_to_date {
            println!("qg v{current_ver} is up to date (latest: {target_tag}).");
        } else {
            println!("Update available: v{current_ver} -> {target_tag}");
            println!("  Run `qg update` to upgrade.");
        }
        return Ok(());
    }

    let mut updated_cli = false;
    if !args.docker_only {
        if cli_up_to_date && !args.force {
            println!("==> qg CLI is already at {target_tag}.");
        } else {
            update_cli_binary(&http, &repo, &target_tag).await?;
            updated_cli = true;
        }
    }

    let mut updated_docker = false;
    if !args.cli_only {
        updated_docker =
            update_docker_container(&args.container, args.image.as_deref(), args.force)?;
    }

    // If no Docker container was updated and we updated the CLI binary, restart any active
    // local background daemon or OS service so it runs the new binary immediately.
    if updated_cli && !updated_docker && !args.cli_only {
        if matches!(
            daemon::inspect_daemon(data_dir).await,
            daemon::DaemonInspection::Running { .. }
        ) {
            println!("==> Restarting local QuixiGate background daemon...");
            let exe = std::env::current_exe().context("failed to locate updated qg binary")?;
            let status = Command::new(&exe)
                .arg("--data-dir")
                .arg(data_dir)
                .arg("restart")
                .status()?;
            if !status.success() {
                bail!("`qg restart` exited with {status}");
            }
        } else if let Some(svc) = service::detect_installed_service(data_dir)
            && svc.active
        {
            println!(
                "==> Restarting QuixiGate OS service ({} {})...",
                svc.manager, svc.scope
            );
            let exe = std::env::current_exe().context("failed to locate updated qg binary")?;
            let mut cmd = Command::new(&exe);
            cmd.arg("--data-dir")
                .arg(data_dir)
                .arg("service")
                .arg("restart");
            if svc.scope == "system" {
                cmd.arg("--system");
            }
            let status = cmd.status()?;
            if !status.success() {
                bail!("`qg service restart` exited with {status}");
            }
        }
    }

    Ok(())
}

async fn update_cli_binary(http: &reqwest::Client, repo: &str, tag: &str) -> anyhow::Result<()> {
    let target = current_release_target().with_context(|| {
        format!(
            "no prebuilt release binary for {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;
    let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
    let archive_name = format!("quixigate-{target}.{ext}");
    let base_url = format!("https://github.com/{repo}/releases/download/{tag}");
    let archive_url = format!("{base_url}/{archive_name}");
    let sha_url = format!("{archive_url}.sha256");

    println!("==> Downloading {archive_name} ({tag})...");
    let archive_bytes = http
        .get(&archive_url)
        .send()
        .await
        .with_context(|| format!("failed to download {archive_url}"))?
        .error_for_status()
        .with_context(|| format!("release asset not found at {archive_url}"))?
        .bytes()
        .await?;

    if let Ok(sha_resp) = http.get(&sha_url).send().await
        && sha_resp.status().is_success()
        && let Ok(sha_text) = sha_resp.text().await
    {
        verify_sha256(&archive_bytes, &sha_text)?;
    }

    let tmp_dir = std::env::temp_dir().join(format!("qg-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;

    let res = (|| -> anyhow::Result<()> {
        let archive_path = tmp_dir.join(&archive_name);
        fs::write(&archive_path, &archive_bytes)?;

        let bin_name = if cfg!(windows) { "qg.exe" } else { "qg" };
        if cfg!(windows) {
            let status = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-Command",
                    &format!(
                        "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                        archive_path.display(),
                        tmp_dir.display()
                    ),
                ])
                .status()
                .context("failed to invoke PowerShell Expand-Archive")?;
            if !status.success() {
                bail!("Expand-Archive failed with {status}");
            }
        } else {
            let status = Command::new("tar")
                .arg("-xzf")
                .arg(&archive_path)
                .arg("-C")
                .arg(&tmp_dir)
                .status()
                .context("failed to invoke `tar` to extract release archive")?;
            if !status.success() {
                bail!("`tar -xzf` failed with {status}");
            }
        }

        let extracted = tmp_dir.join(bin_name);
        if !extracted.exists() {
            bail!("archive {archive_name} did not contain `{bin_name}`");
        }

        let current_exe = std::env::current_exe().context("failed to locate current qg binary")?;
        replace_executable(&extracted, &current_exe)?;
        println!("==> Updated qg CLI to {tag} at {}", current_exe.display());
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

fn replace_executable(new_bin: &Path, dest: &Path) -> anyhow::Result<()> {
    let parent = dest
        .parent()
        .context("current executable has no parent directory")?;
    let stage = parent.join(format!(".qg.update.{}.tmp", std::process::id()));
    fs::copy(new_bin, &stage).with_context(|| {
        format!(
            "failed to write staged binary to {} (check directory permissions)",
            stage.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o755))?;
        fs::rename(&stage, dest).with_context(|| {
            let _ = fs::remove_file(&stage);
            format!("failed to replace {}", dest.display())
        })?;
    }

    #[cfg(windows)]
    {
        let backup = parent.join(format!("qg.old.{}.exe", std::process::id()));
        let _ = fs::remove_file(&backup);
        fs::rename(dest, &backup)?;
        if let Err(err) = fs::rename(&stage, dest) {
            let _ = fs::rename(&backup, dest);
            let _ = fs::remove_file(&stage);
            return Err(err).with_context(|| format!("failed to replace {}", dest.display()));
        }
        let _ = fs::remove_file(&backup);
    }

    Ok(())
}

/// Parses `docker inspect <container>` JSON and reconstructs the `docker run` arguments needed
/// to recreate the container with the exact same ports, volumes, env vars, restart policy,
/// extra hosts, and command arguments.
fn build_docker_recreate_args(
    inspect: &Value,
    container_name: &str,
    target_image: &str,
) -> Vec<String> {
    let mut args = vec![
        "run".to_owned(),
        "-d".to_owned(),
        "--name".to_owned(),
        container_name.to_owned(),
    ];

    let restart_name = inspect
        .pointer("/HostConfig/RestartPolicy/Name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "no")
        .unwrap_or("unless-stopped");
    args.push("--restart".to_owned());
    args.push(restart_name.to_owned());

    if let Some(port_bindings) = inspect
        .pointer("/HostConfig/PortBindings")
        .and_then(|v| v.as_object())
    {
        for (container_port_proto, bindings) in port_bindings {
            let container_port = container_port_proto.trim_end_matches("/tcp");
            if let Some(arr) = bindings.as_array() {
                for b in arr {
                    let host_port = b
                        .get("HostPort")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if host_port.is_empty() {
                        continue;
                    }
                    let host_ip = b
                        .get("HostIp")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    let mapping = if host_ip.is_empty() || host_ip == "0.0.0.0" {
                        format!("{host_port}:{container_port}")
                    } else {
                        format!("{host_ip}:{host_port}:{container_port}")
                    };
                    args.push("-p".to_owned());
                    args.push(mapping);
                }
            }
        }
    }

    if let Some(mounts) = inspect.get("Mounts").and_then(|v| v.as_array()) {
        for m in mounts {
            let dest = m
                .get("Destination")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if dest.is_empty() {
                continue;
            }
            let mount_type = m.get("Type").and_then(|v| v.as_str()).unwrap_or("");
            let src = if mount_type == "volume" {
                m.get("Name").and_then(|v| v.as_str()).unwrap_or("").trim()
            } else {
                m.get("Source")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
            };
            if src.is_empty() {
                continue;
            }
            let rw = m.get("RW").and_then(|v| v.as_bool()).unwrap_or(true);
            let spec = if rw {
                format!("{src}:{dest}")
            } else {
                format!("{src}:{dest}:ro")
            };
            args.push("-v".to_owned());
            args.push(spec);
        }
    }

    let mut has_host_gateway = false;
    if let Some(extra_hosts) = inspect
        .pointer("/HostConfig/ExtraHosts")
        .and_then(|v| v.as_array())
    {
        for h in extra_hosts.iter().filter_map(|v| v.as_str()) {
            if h.starts_with("host.docker.internal:") {
                has_host_gateway = true;
            }
            args.push(format!("--add-host={h}"));
        }
    }
    if !has_host_gateway {
        args.push("--add-host=host.docker.internal:host-gateway".to_owned());
    }

    if let Some(envs) = inspect.pointer("/Config/Env").and_then(|v| v.as_array()) {
        for kv in envs.iter().filter_map(|v| v.as_str()) {
            // Preserve user-supplied QuixiGate / LiteLLM / provider env vars; skip system/image defaults.
            let key = kv.split('=').next().unwrap_or("");
            let is_image_default = matches!(
                key,
                "PATH"
                    | "SSL_CERT_FILE"
                    | "QUIXIGATE_DATA_DIR"
                    | "QUIXIGATE_HOST"
                    | "QUIXIGATE_PORT"
                    | "QUIXIGATE_NO_BROWSER"
            );
            if !is_image_default
                && (key.starts_with("QUIXIGATE_")
                    || key.starts_with("LITELLM_")
                    || key.ends_with("_API_KEY")
                    || key == "OLLAMA_HOST"
                    || key == "LLAMA_SERVER_URL"
                    || key == "DISABLE_ADMIN_UI")
            {
                args.push("-e".to_owned());
                args.push(kv.to_owned());
            }
        }
    }

    args.push(target_image.to_owned());

    if let Some(cmd) = inspect.pointer("/Config/Cmd").and_then(|v| v.as_array()) {
        for c in cmd.iter().filter_map(|v| v.as_str()) {
            args.push(c.to_owned());
        }
    }

    args
}

fn update_docker_container(
    container_name: &str,
    image_override: Option<&str>,
    force: bool,
) -> anyhow::Result<bool> {
    let inspect_out = match Command::new("docker")
        .args(["inspect", container_name])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return Ok(false),
    };

    let parsed: Vec<Value> = serde_json::from_slice(&inspect_out.stdout)
        .context("failed to parse `docker inspect` output")?;
    let Some(info) = parsed.first() else {
        return Ok(false);
    };

    let old_image_id = info
        .get("Image")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let target_image = image_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| info.pointer("/Config/Image").and_then(|v| v.as_str()))
        .unwrap_or(DEFAULT_IMAGE)
        .to_owned();

    println!("==> Pulling Docker image {target_image}...");
    let pull_status = Command::new("docker")
        .args(["pull", &target_image])
        .status()
        .context("failed to run `docker pull`")?;
    if !pull_status.success() {
        bail!("`docker pull {target_image}` failed with {pull_status}");
    }

    let new_image_id = Command::new("docker")
        .args(["image", "inspect", "--format", "{{.Id}}", &target_image])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();

    if !force && !old_image_id.is_empty() && old_image_id == new_image_id {
        println!("==> Docker container '{container_name}' is already running the latest image.");
        return Ok(false);
    }

    let run_args = build_docker_recreate_args(info, container_name, &target_image);
    println!("==> Recreating Docker container '{container_name}' (preserving volumes & port)...");
    let rm_status = Command::new("docker")
        .args(["rm", "-f", container_name])
        .status()
        .context("failed to stop existing Docker container")?;
    if !rm_status.success() {
        bail!("`docker rm -f {container_name}` failed with {rm_status}");
    }

    let run_out = Command::new("docker")
        .args(&run_args)
        .output()
        .context("failed to start updated Docker container")?;
    if !run_out.status.success() {
        let stderr = String::from_utf8_lossy(&run_out.stderr);
        bail!("`docker run` failed: {stderr}");
    }

    println!("==> Updated Docker container '{container_name}' to {target_image}.");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn verifies_sha256_checksum_line() {
        let payload = b"hello quixigate";
        let mut hasher = Sha256::new();
        hasher.update(payload);
        let hex_hash = hex::encode(hasher.finalize());
        let line = format!("{hex_hash}  quixigate-aarch64-apple-darwin.tar.gz\n");
        verify_sha256(payload, &line).expect("matching sha256 should pass");
        assert!(verify_sha256(b"tampered", &line).is_err());
    }

    #[test]
    fn preserves_ports_volumes_env_and_cmd_on_docker_recreate() {
        let inspect = json!({
            "Image": "sha256:old",
            "Config": {
                "Image": "ghcr.io/quixiai/quixigate:latest",
                "Env": [
                    "PATH=/usr/local/bin:/usr/bin",
                    "QUIXIGATE_DATA_DIR=/data",
                    "QUIXIGATE_MASTER_KEY=sk-qx-secret",
                    "OPENROUTER_API_KEY=sk-or-123"
                ],
                "Cmd": ["serve", "--ui"]
            },
            "HostConfig": {
                "RestartPolicy": { "Name": "unless-stopped" },
                "PortBindings": {
                    "4000/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8420" }]
                },
                "ExtraHosts": ["host.docker.internal:host-gateway"]
            },
            "Mounts": [
                {
                    "Type": "volume",
                    "Name": "quixigate-data",
                    "Destination": "/data",
                    "RW": true
                }
            ]
        });

        let args =
            build_docker_recreate_args(&inspect, "quixigate", "ghcr.io/quixiai/quixigate:latest");
        assert!(args.windows(2).any(|w| w == ["-p", "127.0.0.1:8420:4000"]));
        assert!(args.windows(2).any(|w| w == ["-v", "quixigate-data:/data"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["-e", "QUIXIGATE_MASTER_KEY=sk-qx-secret"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-e", "OPENROUTER_API_KEY=sk-or-123"])
        );
        assert!(!args.iter().any(|a| a.starts_with("PATH=")));
        assert_eq!(
            &args[args.len() - 3..],
            ["ghcr.io/quixiai/quixigate:latest", "serve", "--ui"]
        );
    }
}
