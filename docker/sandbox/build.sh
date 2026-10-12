#!/bin/bash
# 构建 AICR 沙箱镜像
# 用法: ./build.sh [镜像名:标签]

set -e

IMAGE_NAME="${1:-aicr/sandbox:latest}"

echo "🔨 构建 AICR 沙箱镜像: $IMAGE_NAME"
echo "   Tools: Semgrep, Bandit, Gitleaks, TruffleHog, OSV-Scanner, Trivy, npm audit"
echo "   支持语言: Python, PHP, JavaScript, Java, Go, Ruby, Rust, C/C++"
echo ""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

docker build -t "$IMAGE_NAME" "$SCRIPT_DIR"

echo "Verifying Trivy in $IMAGE_NAME..."
docker run --rm --entrypoint /usr/local/bin/trivy "$IMAGE_NAME" --version

echo ""
echo "✅ 沙箱镜像构建完成: $IMAGE_NAME"
echo ""
echo "使用方法:"
echo "  1. 在 .env 中设置 SANDBOX_IMAGE=$IMAGE_NAME"
echo "  2. 重启后端服务"
echo "  3. 在系统设置 > 沙箱配置 中测试沙箱可用性"
