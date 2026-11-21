#!/usr/bin/env bash
set -Eeuo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

INSTALL_DIR="${AICR_INSTALL_DIR:-/opt/aicr}"
HTTP_PORT_OVERRIDE=""
HTTP_BIND_OVERRIDE=""
LICENSE_SOURCE=""
LICENSE_PUBLIC_KEY_OVERRIDE=""
SKIP_DOCKER_INSTALL=false
NO_START=false

log() { printf '[AICR] %s\n' "$*"; }
warn() { printf '[AICR] WARNING: %s\n' "$*" >&2; }
die() { printf '[AICR] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: sudo ./install.sh [options]

Options:
  --install-dir DIR       Installation directory (default: /opt/aicr)
  --port PORT             Published HTTP port (default on first install: 80)
  --bind ADDRESS          Published bind address (default: 0.0.0.0)
  --license FILE          Install a license file and enable strict mode
  --license-public-key K  License verification public key
  --skip-docker-install   Fail instead of installing Docker when it is missing
  --no-start              Install and validate, but do not start the stack
  -h, --help              Show this help

The package contains all AICR application images. Docker installation still
requires an OS package repository unless Docker Engine and Compose are already
installed on the target server.
EOF
}

while (($#)); do
  case "$1" in
    --install-dir)
      [[ $# -ge 2 ]] || die "--install-dir requires a value"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --port)
      [[ $# -ge 2 ]] || die "--port requires a value"
      HTTP_PORT_OVERRIDE="$2"
      shift 2
      ;;
    --bind)
      [[ $# -ge 2 ]] || die "--bind requires a value"
      HTTP_BIND_OVERRIDE="$2"
      shift 2
      ;;
    --license)
      [[ $# -ge 2 ]] || die "--license requires a value"
      LICENSE_SOURCE="$2"
      shift 2
      ;;
    --license-public-key)
      [[ $# -ge 2 ]] || die "--license-public-key requires a value"
      LICENSE_PUBLIC_KEY_OVERRIDE="$2"
      shift 2
      ;;
    --skip-docker-install)
      SKIP_DOCKER_INSTALL=true
      shift
      ;;
    --no-start)
      NO_START=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
done

[[ "$(uname -s)" == "Linux" ]] || die "this installer only supports Linux"
[[ $EUID -eq 0 ]] || die "run the installer as root: sudo ./install.sh"
[[ "$INSTALL_DIR" == /* ]] || die "--install-dir must be an absolute path"
[[ "$INSTALL_DIR" != "/" && ${#INSTALL_DIR} -ge 6 ]] || die "unsafe installation directory: $INSTALL_DIR"

if [[ -n "$HTTP_PORT_OVERRIDE" ]]; then
  [[ "$HTTP_PORT_OVERRIDE" =~ ^[0-9]+$ ]] || die "port must be numeric"
  ((HTTP_PORT_OVERRIDE >= 1 && HTTP_PORT_OVERRIDE <= 65535)) || die "port must be between 1 and 65535"
fi
if [[ -n "$HTTP_BIND_OVERRIDE" ]]; then
  [[ "$HTTP_BIND_OVERRIDE" != *$'\n'* && "$HTTP_BIND_OVERRIDE" != *$'\r'* ]] || die "invalid bind address"
fi
if [[ -n "$LICENSE_SOURCE" ]]; then
  LICENSE_SOURCE="$(readlink -f -- "$LICENSE_SOURCE")"
  [[ -s "$LICENSE_SOURCE" ]] || die "license file does not exist or is empty"
fi

for file in docker-compose.yml .env.example aicrctl; do
  [[ -f "$SCRIPT_DIR/$file" ]] || die "incomplete package: missing $file"
done
[[ -f "$SCRIPT_DIR/deploy/init-db.sql" ]] || die "incomplete package: missing deploy/init-db.sql"
[[ -d "$SCRIPT_DIR/sandbox-build" ]] || die "incomplete package: missing sandbox-build"

PACKAGE_ARCH="amd64"
[[ ! -f "$SCRIPT_DIR/ARCH" ]] || PACKAGE_ARCH="$(tr -d '[:space:]' < "$SCRIPT_DIR/ARCH")"
case "$(uname -m)" in
  x86_64|amd64) HOST_ARCH=amd64 ;;
  aarch64|arm64) HOST_ARCH=arm64 ;;
  *) die "unsupported CPU architecture: $(uname -m)" ;;
esac
[[ "$HOST_ARCH" == "$PACKAGE_ARCH" ]] || die "package architecture is $PACKAGE_ARCH, host architecture is $HOST_ARCH"

install_docker_debian() {
  local distro codename arch key_tmp
  # shellcheck disable=SC1091
  . /etc/os-release
  distro="$ID"
  codename="${VERSION_CODENAME:-}"
  [[ -n "$codename" ]] || die "cannot determine distribution codename"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  key_tmp="$(mktemp)"
  curl -fsSL "https://download.docker.com/linux/${distro}/gpg" | gpg --dearmor > "$key_tmp"
  install -m 0644 "$key_tmp" /etc/apt/keyrings/docker.gpg
  rm -f "$key_tmp"
  arch="$(dpkg --print-architecture)"
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/%s %s stable\n' \
    "$arch" "$distro" "$codename" > /etc/apt/sources.list.d/docker.list
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

install_docker_rpm() {
  local package_manager
  if command -v dnf >/dev/null 2>&1; then
    package_manager=dnf
  elif command -v yum >/dev/null 2>&1; then
    package_manager=yum
  else
    die "dnf/yum was not found"
  fi
  "$package_manager" -y install ca-certificates curl
  install -m 0755 -d /etc/yum.repos.d
  curl -fsSL https://download.docker.com/linux/centos/docker-ce.repo \
    -o /etc/yum.repos.d/docker-ce.repo
  "$package_manager" -y install \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

install_docker() {
  [[ -r /etc/os-release ]] || die "/etc/os-release was not found"
  # shellcheck disable=SC1091
  . /etc/os-release
  log "Installing Docker Engine from Docker's official package repository..."
  case "$ID" in
    ubuntu|debian)
      install_docker_debian
      ;;
    centos|rhel|rocky|almalinux|ol)
      install_docker_rpm
      ;;
    *)
      die "unsupported distribution: $ID. Install Docker Engine + Compose manually, then rerun with --skip-docker-install"
      ;;
  esac
}

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  $SKIP_DOCKER_INSTALL && die "Docker Engine with the Compose plugin is required"
  install_docker
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now docker
else
  service docker start
fi
docker info >/dev/null 2>&1 || die "Docker daemon is not available"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 plugin is not available"

mkdir -p "$INSTALL_DIR"
INSTALL_DIR="$(readlink -f -- "$INSTALL_DIR")"

copy_payload() {
  if [[ "$(readlink -f -- "$SCRIPT_DIR")" == "$INSTALL_DIR" ]]; then
    return
  fi
  install -m 0755 "$SCRIPT_DIR/install.sh" "$INSTALL_DIR/install.sh"
  install -m 0755 "$SCRIPT_DIR/aicrctl" "$INSTALL_DIR/aicrctl"
  install -m 0644 "$SCRIPT_DIR/docker-compose.yml" "$INSTALL_DIR/docker-compose.yml"
  install -m 0644 "$SCRIPT_DIR/.env.example" "$INSTALL_DIR/.env.example"
  install -m 0755 -d "$INSTALL_DIR/deploy" "$INSTALL_DIR/sandbox-build"
  install -m 0644 "$SCRIPT_DIR/deploy/init-db.sql" "$INSTALL_DIR/deploy/init-db.sql"
  install -m 0644 "$SCRIPT_DIR/deploy/build_maven_license_catalog.py" "$INSTALL_DIR/deploy/build_maven_license_catalog.py"
  cp -a "$SCRIPT_DIR/sandbox-build/." "$INSTALL_DIR/sandbox-build/"
  [[ ! -f "$SCRIPT_DIR/VERSION" ]] || install -m 0644 "$SCRIPT_DIR/VERSION" "$INSTALL_DIR/VERSION"
  [[ ! -f "$SCRIPT_DIR/ARCH" ]] || install -m 0644 "$SCRIPT_DIR/ARCH" "$INSTALL_DIR/ARCH"
  [[ ! -f "$SCRIPT_DIR/README.md" ]] || install -m 0644 "$SCRIPT_DIR/README.md" "$INSTALL_DIR/README.md"
}

copy_payload
install -m 0755 -d \
  "$INSTALL_DIR/data/logs" \
  "$INSTALL_DIR/data/uploads" \
  "$INSTALL_DIR/data/reports" \
  "$INSTALL_DIR/license-data" \
  "$INSTALL_DIR/workspace" \
  "$INSTALL_DIR/backups"

ENV_FILE="$INSTALL_DIR/.env"
if [[ ! -f "$ENV_FILE" ]]; then
  install -m 0600 "$INSTALL_DIR/.env.example" "$ENV_FILE"
else
  chmod 0600 "$ENV_FILE"
fi

set_env() {
  local key="$1" value="$2" tmp
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || die "environment value for $key contains a newline"
  tmp="$(mktemp "$INSTALL_DIR/.env.tmp.XXXXXX")"
  awk -v key="$key" -v value="$value" '
    BEGIN { found=0 }
    $0 ~ "^" key "=" { print key "=" value; found=1; next }
    { print }
    END { if (!found) print key "=" value }
  ' "$ENV_FILE" > "$tmp"
  chmod 0600 "$tmp"
  mv -f "$tmp" "$ENV_FILE"
}

get_env() {
  local key="$1"
  awk -F= -v key="$key" '$1 == key { sub(/^[^=]*=/, ""); print; exit }' "$ENV_FILE"
}

random_hex() {
  local bytes="${1:-32}"
  od -An -N "$bytes" -tx1 /dev/urandom | tr -d ' \n'
}

ensure_secret() {
  local key="$1" placeholder="$2" bytes="$3" current
  current="$(get_env "$key")"
  if [[ -z "$current" || "$current" == "$placeholder" ]]; then
    set_env "$key" "$(random_hex "$bytes")"
  fi
}

VERSION=latest
[[ ! -f "$INSTALL_DIR/VERSION" ]] || VERSION="$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION")"
[[ -n "$VERSION" ]] || VERSION=latest

set_env COMPOSE_PROJECT_NAME aicr
set_env AICR_VERSION "$VERSION"
set_env APP_VERSION "$VERSION"
set_env SANDBOX_IMAGE "aicr/sandbox:$VERSION"
set_env SANDBOX_HOST_WORKSPACE_ROOT "$INSTALL_DIR/workspace"
[[ -z "$HTTP_PORT_OVERRIDE" ]] || set_env HTTP_PORT "$HTTP_PORT_OVERRIDE"
[[ -z "$HTTP_BIND_OVERRIDE" ]] || set_env HTTP_BIND_ADDRESS "$HTTP_BIND_OVERRIDE"
ensure_secret DB_PASSWORD change-this-database-password 32
ensure_secret REDIS_PASSWORD change-this-redis-password 32
ensure_secret NEO4J_PASSWORD change-this-neo4j-password 32
ensure_secret JWT_SECRET replace-with-at-least-32-random-characters 48

if [[ -n "$LICENSE_PUBLIC_KEY_OVERRIDE" ]]; then
  set_env LICENSE_PUBLIC_KEY "$LICENSE_PUBLIC_KEY_OVERRIDE"
fi
if [[ -n "$LICENSE_SOURCE" ]]; then
  install -m 0600 "$LICENSE_SOURCE" "$INSTALL_DIR/license-data/license.lic"
fi

[[ -n "$(get_env LICENSE_PUBLIC_KEY)" ]] || \
  die "LICENSE_PUBLIC_KEY is missing; rebuild the package with --license-public-key or pass --license-public-key during installation"
set_env LICENSE_STRICT_MODE true

HTTP_PORT="$(get_env HTTP_PORT)"
[[ -n "$HTTP_PORT" ]] || HTTP_PORT=80

AVAILABLE_KB="$(df -Pk "$INSTALL_DIR" | awk 'NR==2 {print $4}')"
if [[ "$AVAILABLE_KB" =~ ^[0-9]+$ ]] && ((AVAILABLE_KB < 10485760)); then
  warn "less than 10 GiB is free in $INSTALL_DIR; sandbox images and scan data may require more space"
fi

IMAGE_ARCHIVE=""
for candidate in "$SCRIPT_DIR/images.tar" "$SCRIPT_DIR/images.tar.gz"; do
  if [[ -f "$candidate" ]]; then
    IMAGE_ARCHIVE="$candidate"
    break
  fi
done
if [[ -n "$IMAGE_ARCHIVE" ]]; then
  log "Loading packaged Docker images (this can take several minutes)..."
  if [[ "$IMAGE_ARCHIVE" == *.gz ]]; then
    gzip -dc "$IMAGE_ARCHIVE" | docker load
  else
    docker load -i "$IMAGE_ARCHIVE"
  fi
fi

for image in \
  "aicr/backend:$VERSION" \
  "aicr/frontend:$VERSION" \
  "aicr/sandbox:$VERSION" \
  "pgvector/pgvector:pg16" \
  "redis:7-alpine" \
  "neo4j:5"; do
  docker image inspect "$image" >/dev/null 2>&1 || \
    die "required image is missing: $image (the release package may be incomplete)"
done

ln -sfn "$INSTALL_DIR/aicrctl" /usr/local/bin/aicrctl
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != root ]] && getent group docker >/dev/null 2>&1; then
  usermod -aG docker "$SUDO_USER" || true
fi

compose() {
  docker compose \
    --project-name aicr \
    --project-directory "$INSTALL_DIR" \
    --env-file "$ENV_FILE" \
    -f "$INSTALL_DIR/docker-compose.yml" \
    "$@"
}

log "Validating deployment configuration..."
compose config --quiet

if $NO_START; then
  log "Installation prepared in $INSTALL_DIR; start it with: sudo aicrctl start"
  exit 0
fi

log "Starting AICR $VERSION..."
if ! compose up -d; then
  compose ps || true
  compose logs --tail=100 || true
  die "the stack failed to start"
fi

wait_for_stack() {
  local backend_id frontend_id backend_health frontend_state
  for _ in {1..120}; do
    backend_id="$(compose ps -q backend 2>/dev/null || true)"
    frontend_id="$(compose ps -q frontend 2>/dev/null || true)"
    backend_health=""
    frontend_state=""
    [[ -z "$backend_id" ]] || backend_health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$backend_id" 2>/dev/null || true)"
    [[ -z "$frontend_id" ]] || frontend_state="$(docker inspect -f '{{.State.Status}}' "$frontend_id" 2>/dev/null || true)"
    if [[ "$backend_health" == healthy && "$frontend_state" == running ]]; then
      return 0
    fi
    if [[ "$backend_health" == unhealthy || "$frontend_state" == exited || "$frontend_state" == dead ]]; then
      return 1
    fi
    sleep 2
  done
  return 1
}

license_is_valid() {
  local backend_id
  backend_id="$(compose ps -q backend 2>/dev/null || true)"
  [[ -n "$backend_id" ]] || return 1
  docker exec "$backend_id" wget -q -O- http://localhost:8080/api/v1/license/status 2>/dev/null | \
    grep -q '"valid":true'
}

if ! wait_for_stack; then
  compose ps || true
  compose logs --tail=150 backend frontend postgres redis neo4j || true
  die "services did not become healthy in time"
fi

if [[ -s "$INSTALL_DIR/license-data/license.lic" ]] && ! license_is_valid; then
  if [[ -n "$LICENSE_SOURCE" ]]; then
    compose logs --tail=100 backend || true
    die "the supplied license is invalid for this server"
  fi
  warn "the existing license is invalid or expired; the service is running in restricted activation mode"
fi

SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[[ -n "$SERVER_IP" ]] || SERVER_IP="SERVER_IP"
log "Installation completed successfully."
log "Web address: http://${SERVER_IP}:${HTTP_PORT}/"
log "Management: sudo aicrctl status | logs | backup | restart"
if [[ ! -s "$INSTALL_DIR/license-data/license.lic" ]]; then
  warn "no license is installed; protected APIs remain locked in activation mode"
  warn "obtain the machine code with 'sudo aicrctl license machine-code', then install the license"
fi
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != root ]]; then
  log "The user '$SUDO_USER' was added to the docker group; a new login is required before using Docker without sudo."
fi
