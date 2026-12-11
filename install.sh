#!/bin/sh
# QuixiGate installer (https://github.com/QuixiAI/QuixiGate)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/QuixiAI/QuixiGate/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/QuixiAI/QuixiGate/main/install.sh | sh -s -- --docker --port 8420 --ui
set -eu

REPO="${QUIXIGATE_REPO:-QuixiAI/QuixiGate}"
VERSION="${QUIXIGATE_VERSION:-latest}"
DOCKER_MODE="${QUIXIGATE_DOCKER:-0}"
DOCKER_PORT="${QUIXIGATE_PORT:-4000}"
DOCKER_BIND="${QUIXIGATE_BIND:-127.0.0.1}"
DOCKER_UI="${QUIXIGATE_UI:-0}"
DOCKER_MASTER_KEY="${QUIXIGATE_MASTER_KEY:-}"
DOCKER_IMAGE="${QUIXIGATE_IMAGE:-ghcr.io/quixiai/quixigate:latest}"
DOCKER_NAME="${QUIXIGATE_CONTAINER_NAME:-quixigate}"
SYSTEM_INSTALL=0

log() {
  printf '==> %s\n' "$*"
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --docker)
      DOCKER_MODE=1
      shift
      ;;
    --port)
      [ "$#" -ge 2 ] || err "--port requires a value"
      DOCKER_PORT="$2"
      shift 2
      ;;
    --port=*)
      DOCKER_PORT="${1#*=}"
      shift
      ;;
    --bind)
      [ "$#" -ge 2 ] || err "--bind requires a value"
      DOCKER_BIND="$2"
      shift 2
      ;;
    --bind=*)
      DOCKER_BIND="${1#*=}"
      shift
      ;;
    --ui)
      DOCKER_UI=1
      shift
      ;;
    --master-key)
      [ "$#" -ge 2 ] || err "--master-key requires a value"
      DOCKER_MASTER_KEY="$2"
      shift 2
      ;;
    --master-key=*)
      DOCKER_MASTER_KEY="${1#*=}"
      shift
      ;;
    --image)
      [ "$#" -ge 2 ] || err "--image requires a value"
      DOCKER_IMAGE="$2"
      shift 2
      ;;
    --image=*)
      DOCKER_IMAGE="${1#*=}"
      shift
      ;;
    --system)
      SYSTEM_INSTALL=1
      shift
      ;;
    -h|--help)
      printf 'Usage: install.sh [--docker] [--port PORT] [--bind HOST] [--ui] [--master-key KEY] [--system]\n'
      exit 0
      ;;
    *)
      err "Unknown option: $1"
      ;;
  esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin) OS_TRIPLE="apple-darwin" ;;
  Linux)  OS_TRIPLE="unknown-linux-gnu" ;;
  *)      OS_TRIPLE="" ;;
esac

case "$ARCH" in
  arm64|aarch64) ARCH_TRIPLE="aarch64" ;;
  x86_64|amd64)  ARCH_TRIPLE="x86_64" ;;
  *)             ARCH_TRIPLE="" ;;
esac

# Resolve user-scoped install target (never prompts for root/sudo unless --system is passed):
# 1. Explicit QUIXIGATE_INSTALL_DIR override if set
# 2. /usr/local/bin when running as root or when --system is explicitly requested
# 3. $HOME/.local/bin by default (standard XDG per-user bin directory, zero sudo)
USE_SUDO=0
if [ -n "${QUIXIGATE_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$QUIXIGATE_INSTALL_DIR"
elif [ "$(id -u)" -eq 0 ]; then
  INSTALL_DIR="/usr/local/bin"
elif [ "$SYSTEM_INSTALL" -eq 1 ]; then
  INSTALL_DIR="/usr/local/bin"
  if [ ! -d "/usr/local/bin" ] || [ ! -w "/usr/local/bin" ]; then
    command -v sudo >/dev/null 2>&1 || err "--system requires root or sudo to write to /usr/local/bin"
    USE_SUDO=1
  fi
else
  INSTALL_DIR="$HOME/.local/bin"
fi

install_binary() {
  src="$1"
  chmod 0755 "$src"
  if [ "$USE_SUDO" -eq 1 ]; then
    log "Installing quixigate to ${INSTALL_DIR}/quixigate (sudo required)..."
    sudo mkdir -p "$INSTALL_DIR"
    sudo install -m 0755 "$src" "${INSTALL_DIR}/quixigate"
  else
    mkdir -p "$INSTALL_DIR"
    cp "$src" "${INSTALL_DIR}/quixigate.tmp.$$"
    chmod 0755 "${INSTALL_DIR}/quixigate.tmp.$$"
    mv "${INSTALL_DIR}/quixigate.tmp.$$" "${INSTALL_DIR}/quixigate"
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

installed_prebuilt=0
if [ -n "$OS_TRIPLE" ] && [ -n "$ARCH_TRIPLE" ] && command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
  TARGET="${ARCH_TRIPLE}-${OS_TRIPLE}"
  ARCHIVE="quixigate-${TARGET}.tar.gz"
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  if curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}" 2>/dev/null; then
    if curl -fsSL "${BASE_URL}/${ARCHIVE}.sha256" -o "${TMP_DIR}/${ARCHIVE}.sha256" 2>/dev/null; then
      EXPECTED="$(awk '{print $1}' "${TMP_DIR}/${ARCHIVE}.sha256")"
      if command -v shasum >/dev/null 2>&1; then
        ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
      elif command -v sha256sum >/dev/null 2>&1; then
        ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
      else
        ACTUAL="$EXPECTED"
      fi
      [ "$EXPECTED" = "$ACTUAL" ] || err "SHA-256 checksum mismatch for ${ARCHIVE}"
    fi

    tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
    [ -f "${TMP_DIR}/quixigate" ] || err "Archive ${ARCHIVE} did not contain quixigate binary"
    install_binary "${TMP_DIR}/quixigate"
    installed_prebuilt=1
    log "Installed prebuilt quixigate (${TARGET}) to ${INSTALL_DIR}/quixigate"
  fi
fi

if [ "$installed_prebuilt" -eq 0 ]; then
  if ! command -v cargo >/dev/null 2>&1; then
    err "No prebuilt release found for ${OS}/${ARCH} and 'cargo' is not installed. Install Rust via https://rustup.rs first."
  fi
  log "Building quixigate from source via cargo (https://github.com/${REPO})..."
  CARGO_STAGE="${TMP_CARGO_ROOT:-$TMP_DIR/cargo-root}"
  cargo install --git "https://github.com/${REPO}.git" --locked --root "$CARGO_STAGE" quixigate
  [ -f "${CARGO_STAGE}/bin/quixigate" ] || err "cargo install did not produce quixigate binary"
  install_binary "${CARGO_STAGE}/bin/quixigate"
  log "Installed quixigate to ${INSTALL_DIR}/quixigate"
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf '\nAdd %s to your PATH if needed:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac

if [ "$DOCKER_MODE" = "1" ] || [ "$DOCKER_MODE" = "true" ]; then
  command -v docker >/dev/null 2>&1 || err "'docker' is not installed or not in PATH"
  log "Pulling ${DOCKER_IMAGE}..."
  docker pull "$DOCKER_IMAGE"

  if docker ps -a --format '{{.Names}}' | grep -qx "$DOCKER_NAME"; then
    log "Replacing existing container '${DOCKER_NAME}' (preserving quixigate-data volume)..."
    docker rm -f "$DOCKER_NAME" >/dev/null
  fi

  log "Starting QuixiGate Docker daemon on ${DOCKER_BIND}:${DOCKER_PORT}..."
  set -- -d --name "$DOCKER_NAME" --restart unless-stopped \
    -p "${DOCKER_BIND}:${DOCKER_PORT}:4000" \
    -v quixigate-data:/data \
    --add-host=host.docker.internal:host-gateway
  if [ -n "$DOCKER_MASTER_KEY" ]; then
    set -- "$@" -e "QUIXIGATE_MASTER_KEY=${DOCKER_MASTER_KEY}"
  fi
  if [ "$DOCKER_UI" = "1" ] || [ "$DOCKER_UI" = "true" ]; then
    set -- "$@" "$DOCKER_IMAGE" serve --ui
  else
    set -- "$@" "$DOCKER_IMAGE"
  fi
  docker run "$@" >/dev/null

  PROBE_HOST="$DOCKER_BIND"
  if [ "$PROBE_HOST" = "0.0.0.0" ] || [ "$PROBE_HOST" = "::" ]; then
    PROBE_HOST="127.0.0.1"
  fi
  GW_URL="http://${PROBE_HOST}:${DOCKER_PORT}"
  DATA_DIR="${QUIXIGATE_DATA_DIR:-$HOME/.quixigate}"
  mkdir -p "$DATA_DIR"
  printf '%s\n' "$GW_URL" > "${DATA_DIR}/gateway.url"

  printf '\nQuixiGate CLI installed and Docker daemon running at %s\n' "$GW_URL"
  if [ "$DOCKER_UI" = "1" ] || [ "$DOCKER_UI" = "true" ]; then
    printf '  Web UI  : %s/ui\n' "$GW_URL"
  else
    printf '  Web UI  : quixigate ui\n'
  fi
  printf '  Logs    : docker logs -f %s\n' "$DOCKER_NAME"
  printf '  Status  : docker exec -it %s quixigate status\n' "$DOCKER_NAME"
else
  printf '\nQuickstart:\n  quixigate serve\n  quixigate ui\n  quixigate login openrouter\n'
fi
