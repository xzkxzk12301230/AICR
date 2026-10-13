#!/usr/bin/env bash
set -euo pipefail
VERSION=${1:?"Usage: $0 <version> [output-dir]"}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PROJECT_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
OUTPUT_ARG=${2:-release}
if [[ "$OUTPUT_ARG" = /* ]]; then OUTPUT_DIR="$OUTPUT_ARG"; else OUTPUT_DIR="$PROJECT_ROOT/$OUTPUT_ARG"; fi
RELEASE_DIR="$OUTPUT_DIR/aicr-$VERSION"
BUILD_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
USE_GARBLE=${USE_GARBLE:-true}
mkdir -p "$RELEASE_DIR/bin" "$RELEASE_DIR/config"
if [[ "$USE_GARBLE" == "true" ]] && ! go install mvdan.cc/garble@latest; then USE_GARBLE=false; fi
LDFLAGS="-s -w -X main.Version=$VERSION -X main.BuildTime=$BUILD_TIME"
cd "$PROJECT_ROOT/backend"
for target in linux/amd64 linux/arm64 windows/amd64; do
  GOOS=${target%/*}; GOARCH=${target#*/}; SUFFIX="$GOOS-$GOARCH"; [[ "$GOOS" == windows ]] && SUFFIX="$SUFFIX.exe"
  OUTPUT="$RELEASE_DIR/bin/aicr-server-$SUFFIX"
  if [[ "$USE_GARBLE" == true ]]; then GOOS=$GOOS GOARCH=$GOARCH garble build -buildvcs=false -ldflags="$LDFLAGS" -o "$OUTPUT" ./cmd/server
  else GOOS=$GOOS GOARCH=$GOARCH go build -buildvcs=false -ldflags="$LDFLAGS" -o "$OUTPUT" ./cmd/server; fi
done
# CI client (no secrets or server code inside; built without garble so users can verify it).
for target in linux/amd64 linux/arm64 darwin/arm64 windows/amd64; do
  GOOS=${target%/*}; GOARCH=${target#*/}; SUFFIX="$GOOS-$GOARCH"; [[ "$GOOS" == windows ]] && SUFFIX="$SUFFIX.exe"
  CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH go build -buildvcs=false -ldflags="-s -w" -o "$RELEASE_DIR/bin/aicr-$SUFFIX" ./cmd/aicr
done
cd "$PROJECT_ROOT/license-gen"
for target in linux/amd64 windows/amd64; do
  GOOS=${target%/*}; GOARCH=${target#*/}; SUFFIX="$GOOS-$GOARCH"; [[ "$GOOS" == windows ]] && SUFFIX="$SUFFIX.exe"
  OUTPUT="$RELEASE_DIR/bin/license-gen-$SUFFIX"
  if [[ "$USE_GARBLE" == true ]]; then GOOS=$GOOS GOARCH=$GOARCH garble build -buildvcs=false -ldflags="-s -w" -o "$OUTPUT" ./cmd/licensegen
  else GOOS=$GOOS GOARCH=$GOARCH go build -buildvcs=false -ldflags="-s -w" -o "$OUTPUT" ./cmd/licensegen; fi
done
cd "$PROJECT_ROOT/frontend"
npm ci --registry=https://registry.npmmirror.com || npm install
npm run build
cp -R dist "$RELEASE_DIR/frontend-dist"
cp "$PROJECT_ROOT/.env.example" "$RELEASE_DIR/config/.env.example"
cp "$PROJECT_ROOT/docker-compose.yml" "$RELEASE_DIR/docker-compose.yml"
cp -R "$PROJECT_ROOT/deploy" "$RELEASE_DIR/deploy"
mkdir -p "$OUTPUT_DIR"
tar -czf "$OUTPUT_DIR/aicr-$VERSION.tar.gz" -C "$OUTPUT_DIR" "aicr-$VERSION"
sha256sum "$OUTPUT_DIR/aicr-$VERSION.tar.gz" > "$OUTPUT_DIR/aicr-$VERSION.tar.gz.sha256"
echo "Release: $RELEASE_DIR"