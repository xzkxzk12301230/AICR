# ===========================================
# AICR 后端 Dockerfile
# 多阶段构建：编译 + 运行
# ===========================================

# ---- 阶段1: 编译 ----
FROM golang:1.25-alpine AS builder

# 安装依赖
RUN apk add --no-cache git gcc musl-dev

WORKDIR /build

ARG VERSION=dev
ARG BUILD_TIME=unknown

# 复制 go.mod 和 go.sum，利用缓存
COPY backend/go.mod backend/go.sum ./
RUN go mod download

# 复制源代码
COPY backend/ ./

# 编译（使用 CGO 禁用以获得静态二进制）
# 发布时可通过 garble 进行代码混淆
RUN EFFECTIVE_BUILD_TIME="${BUILD_TIME}" && \
    if [ -z "${EFFECTIVE_BUILD_TIME}" ] || [ "${EFFECTIVE_BUILD_TIME}" = "unknown" ]; then \
      EFFECTIVE_BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
    fi && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
      -ldflags="-s -w -X main.Version=${VERSION} -X main.BuildTime=${EFFECTIVE_BUILD_TIME}" \
      -o /aicr-server \
      ./cmd/server && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /scancheck ./cmd/scancheck

# ---- 阶段2: 运行 ----
FROM alpine:3.19

# 安装必要依赖
RUN apk add --no-cache ca-certificates tzdata docker-cli git openssh-client && \
    cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime && \
    echo "Asia/Shanghai" > /etc/timezone

WORKDIR /app

# 复制二进制
COPY --from=builder /aicr-server /app/aicr-server
# 扫描自检与检索回放（离线诊断工具，见 docs/guides/SCAN_HEALTH.md）
COPY --from=builder /scancheck /app/scancheck

# 创建必要目录
RUN mkdir -p /app/logs /app/uploads /app/reports

# 暴露端口
EXPOSE 8080

# 健康检查
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD wget -q -O- http://localhost:8080/health || exit 1

# 运行
ENTRYPOINT ["/app/aicr-server"]
