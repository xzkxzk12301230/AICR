#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
OUTPUT_DIR="$PROJECT_ROOT/release"
VERSION=""
REUSE_IMAGES=false
LICENSE_PUBLIC_KEY_VALUE="${LICENSE_PUBLIC_KEY:-}"
PACKAGE_TMPDIR="${AICR_PACKAGE_TMPDIR:-}"

log() { printf '[AICR package] %s\n' "$*"; }
die() { printf '[AICR package] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: ./scripts/build-linux-package.sh VERSION [options]

Options:
  --output DIR              Output directory (default: ./release)
  --reuse-images            Do not build/pull; package existing local images
  --license-public-key KEY  Put the verification public key in .env.example
  --tmp-dir DIR             Temporary staging directory (or set AICR_PACKAGE_TMPDIR)
  -h, --help                Show this help

The generated linux-amd64 package contains the backend, frontend, sandbox,
PostgreSQL, Redis, and Neo4j images and can deploy the application without
access to an image registry. Docker itself must already be installed on a fully
air-gapped target server.
EOF
}

while (($#)); do
  case "$1" in
    --output)
      [[ $# -ge 2 ]] || die "--output requires a value"
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --reuse-images)
      REUSE_IMAGES=true
      shift
      ;;
    --license-public-key)
      [[ $# -ge 2 ]] || die "--license-public-key requires a value"
      LICENSE_PUBLIC_KEY_VALUE="$2"
      shift 2
      ;;
    --tmp-dir)
      [[ $# -ge 2 ]] || die "--tmp-dir requires a value"
      PACKAGE_TMPDIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -* ) die "unknown option: $1" ;;
    *)
      [[ -z "$VERSION" ]] || die "unexpected argument: $1"
      VERSION="$1"
      shift
      ;;
  esac
done

[[ -n "$VERSION" ]] || { usage >&2; exit 2; }
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "invalid version: $VERSION"
if [[ -z "$LICENSE_PUBLIC_KEY_VALUE" && -s "$PROJECT_ROOT/keys/license_public_key.txt" ]]; then
  LICENSE_PUBLIC_KEY_VALUE="$(tr -d '[:space:]' < "$PROJECT_ROOT/keys/license_public_key.txt")"
fi
[[ -n "$LICENSE_PUBLIC_KEY_VALUE" ]] || \
  die "license public key is required; use --license-public-key or set LICENSE_PUBLIC_KEY"
command -v docker >/dev/null 2>&1 || die "Docker is required on the build machine"
docker info >/dev/null 2>&1 || die "Docker daemon is not available"
command -v tar >/dev/null 2>&1 || die "tar is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"

if [[ "$OUTPUT_DIR" != /* ]]; then
  OUTPUT_DIR="$PROJECT_ROOT/$OUTPUT_DIR"
fi
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd -- "$OUTPUT_DIR" && pwd -P)"

BACKEND_IMAGE="aicr/backend:$VERSION"
FRONTEND_IMAGE="aicr/frontend:$VERSION"
SANDBOX_IMAGE="aicr/sandbox:$VERSION"
POSTGRES_IMAGE="pgvector/pgvector:pg16"
REDIS_IMAGE="redis:7-alpine"
NEO4J_IMAGE="neo4j:5"
BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if ! $REUSE_IMAGES; then
  log "Building backend image $BACKEND_IMAGE"
  docker build --pull --platform linux/amd64 \
    --build-arg "VERSION=$VERSION" \
    --build-arg "BUILD_TIME=$BUILD_TIME" \
    -t "$BACKEND_IMAGE" \
    -f "$PROJECT_ROOT/backend/Dockerfile" \
    "$PROJECT_ROOT"

  log "Building frontend image $FRONTEND_IMAGE"
  docker build --pull --platform linux/amd64 \
    -t "$FRONTEND_IMAGE" \
    -f "$PROJECT_ROOT/frontend/Dockerfile" \
    "$PROJECT_ROOT"

  log "Building sandbox image $SANDBOX_IMAGE (this is the largest image)"
  docker build --pull --platform linux/amd64 \
    --build-arg "GO_DOWNLOAD_BASE=${GO_DOWNLOAD_BASE:-https://golang.google.cn/dl}" \
    --build-arg "INSTALL_JOERN=${INSTALL_JOERN:-false}" \
    -t "$SANDBOX_IMAGE" \
    "$PROJECT_ROOT/docker/sandbox"

  log "Pulling runtime dependency images"
  docker pull --platform linux/amd64 "$POSTGRES_IMAGE"
  docker pull --platform linux/amd64 "$REDIS_IMAGE"
  docker pull --platform linux/amd64 "$NEO4J_IMAGE"
fi

IMAGES=(
  "$BACKEND_IMAGE"
  "$FRONTEND_IMAGE"
  "$SANDBOX_IMAGE"
  "$POSTGRES_IMAGE"
  "$REDIS_IMAGE"
  "$NEO4J_IMAGE"
)

for image in "${IMAGES[@]}"; do
  docker image inspect "$image" >/dev/null 2>&1 || die "required local image is missing: $image"
  arch="$(docker image inspect -f '{{.Architecture}}' "$image")"
  [[ "$arch" == amd64 ]] || die "$image has architecture $arch, expected amd64"
done

if [[ -z "$PACKAGE_TMPDIR" ]]; then
  PACKAGE_TMPDIR="$OUTPUT_DIR"
elif [[ "$PACKAGE_TMPDIR" != /* ]]; then
  PACKAGE_TMPDIR="$PROJECT_ROOT/$PACKAGE_TMPDIR"
fi
mkdir -p "$PACKAGE_TMPDIR"
PACKAGE_TMPDIR="$(cd -- "$PACKAGE_TMPDIR" && pwd -P)"
STAGING_ROOT="$(mktemp -d "$PACKAGE_TMPDIR/.aicr-package.XXXXXX")"
trap 'rm -rf -- "$STAGING_ROOT"' EXIT
PACKAGE_DIR="$STAGING_ROOT/aicr-$VERSION"
mkdir -p "$PACKAGE_DIR/deploy" "$PACKAGE_DIR/sandbox-build"

install -m 0755 "$PROJECT_ROOT/deploy/linux/install.sh" "$PACKAGE_DIR/install.sh"
install -m 0755 "$PROJECT_ROOT/deploy/linux/aicrctl" "$PACKAGE_DIR/aicrctl"
install -m 0644 "$PROJECT_ROOT/deploy/linux/docker-compose.yml" "$PACKAGE_DIR/docker-compose.yml"
install -m 0644 "$PROJECT_ROOT/deploy/linux/.env.example" "$PACKAGE_DIR/.env.example"
install -m 0644 "$PROJECT_ROOT/deploy/linux/README.md" "$PACKAGE_DIR/README.md"
install -m 0644 "$PROJECT_ROOT/deploy/init-db.sql" "$PACKAGE_DIR/deploy/init-db.sql"
install -m 0644 "$PROJECT_ROOT/deploy/build_maven_license_catalog.py" "$PACKAGE_DIR/deploy/build_maven_license_catalog.py"
cp -a "$PROJECT_ROOT/docker/sandbox/." "$PACKAGE_DIR/sandbox-build/"
printf '%s\n' "$VERSION" > "$PACKAGE_DIR/VERSION"
printf 'amd64\n' > "$PACKAGE_DIR/ARCH"

if [[ -n "$LICENSE_PUBLIC_KEY_VALUE" ]]; then
  tmp_env="$(mktemp "$PACKAGE_DIR/.env.example.tmp.XXXXXX")"
  awk -v value="$LICENSE_PUBLIC_KEY_VALUE" '
    /^LICENSE_PUBLIC_KEY=/ { print "LICENSE_PUBLIC_KEY=" value; next }
    { print }
  ' "$PACKAGE_DIR/.env.example" > "$tmp_env"
  mv -f "$tmp_env" "$PACKAGE_DIR/.env.example"
  chmod 0644 "$PACKAGE_DIR/.env.example"
fi

log "Exporting and compressing Docker images"
# Stream directly into gzip. docker save -o first creates a second large
# uncompressed temporary archive, which commonly exhausts /tmp quotas.
docker save "${IMAGES[@]}" | gzip -c > "$PACKAGE_DIR/images.tar.gz"

PACKAGE_FILE="$OUTPUT_DIR/aicr-$VERSION-linux-amd64-offline.tar.gz"
CHECKSUM_FILE="$PACKAGE_FILE.sha256"
rm -f -- "$PACKAGE_FILE" "$CHECKSUM_FILE"
tar -C "$STAGING_ROOT" -czf "$PACKAGE_FILE" "aicr-$VERSION"
(
  cd -- "$OUTPUT_DIR"
  sha256sum "$(basename -- "$PACKAGE_FILE")" > "$(basename -- "$CHECKSUM_FILE")"
)

log "Package: $PACKAGE_FILE"
log "Checksum: $CHECKSUM_FILE"
log "Target install command: sudo ./install.sh"
