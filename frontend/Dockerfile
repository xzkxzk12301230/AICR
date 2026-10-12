# ===========================================
# AICR 前端 Dockerfile
# ===========================================

# ---- 阶段1: 构建 ----
FROM node:20-alpine AS builder

WORKDIR /build

# 复制 package.json
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --registry=https://registry.npmmirror.com

# 复制源代码并构建
COPY frontend/ ./
RUN npm run build

# ---- 阶段2: Nginx 运行 ----
FROM nginx:alpine

# 复制构建产物
COPY --from=builder /build/dist /usr/share/nginx/html

# 复制 Nginx 配置
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
