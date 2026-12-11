//! Core domain types, exact `NanoUsd(i64)` accounting, model specifier parser,
//! and structured gateway errors for QuixiGate.

pub mod brand;
pub mod error;
pub mod model_spec;
pub mod money;
pub mod types;

pub use error::{QuixigateError, Result};
pub use model_spec::ModelSpec;
pub use money::{NANOS_PER_USD, NanoUsd};
pub use types::*;

/// If `url` targets a loopback host (`localhost`, `127.0.0.1`, or `[::1]`), returns the
/// equivalent URL rewritten to `host.docker.internal` so containerized QuixiGate instances can
/// automatically reach host-side services (Arize Phoenix OTLP, Ollama, llama.cpp, LM Studio, etc.)
/// after a loopback connection fails.
pub fn docker_host_fallback_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (prefix, rest) = match trimmed.find("://") {
        Some(idx) => (&trimmed[..idx + 3], &trimmed[idx + 3..]),
        None => ("", trimmed),
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(authority_end);

    let (userinfo, hostport) = match authority.rfind('@') {
        Some(idx) => (&authority[..idx + 1], &authority[idx + 1..]),
        None => ("", authority),
    };

    let (host, port_part) = if let Some(after_open) = hostport.strip_prefix('[') {
        let close = after_open.find(']')?;
        let bracketed = &hostport[..close + 2];
        (bracketed, &hostport[close + 2..])
    } else if let Some(colon) = hostport.find(':') {
        (&hostport[..colon], &hostport[colon..])
    } else {
        (hostport, "")
    };

    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]" {
        Some(format!(
            "{prefix}{userinfo}host.docker.internal{port_part}{suffix}"
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::docker_host_fallback_url;

    #[test]
    fn rewrites_loopback_urls_to_host_docker_internal() {
        assert_eq!(
            docker_host_fallback_url("http://localhost:6006/v1/traces").as_deref(),
            Some("http://host.docker.internal:6006/v1/traces")
        );
        assert_eq!(
            docker_host_fallback_url("http://127.0.0.1:11434/v1").as_deref(),
            Some("http://host.docker.internal:11434/v1")
        );
        assert_eq!(
            docker_host_fallback_url("https://[::1]:8080/v1?x=1").as_deref(),
            Some("https://host.docker.internal:8080/v1?x=1")
        );
        assert_eq!(
            docker_host_fallback_url("http://user:pass@LOCALHOST:4317/v1/traces").as_deref(),
            Some("http://user:pass@host.docker.internal:4317/v1/traces")
        );
        assert_eq!(
            docker_host_fallback_url("localhost:4317").as_deref(),
            Some("host.docker.internal:4317")
        );
        assert_eq!(
            docker_host_fallback_url("http://host.docker.internal:6006"),
            None
        );
        assert_eq!(
            docker_host_fallback_url("http://localhost.evil.com:6006"),
            None
        );
        assert_eq!(docker_host_fallback_url("https://api.openai.com/v1"), None);
    }
}
