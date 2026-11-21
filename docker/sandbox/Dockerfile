# AICR Sandbox
# 瀹夊叏娌欑鐜鐢ㄤ簬婕忔礊楠岃瘉鍜?PoC 鎵ц
# 闆嗘垚鍚勭被瀹夊叏鎵弿宸ュ叿 (Semgrep, Bandit, Gitleaks, TruffleHog, OSV-Scanner, npm audit)

FROM docker.m.daocloud.io/python:3.12-bookworm

LABEL maintainer="AICR Team"
LABEL description="Secure sandbox environment for vulnerability verification and security scanning"

# Install base sandbox tools.
RUN unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY && \
    (sed -i 's/deb.debian.org/mirrors.aliyun.com/g; s/security.debian.org/mirrors.aliyun.com/g' /etc/apt/sources.list 2>/dev/null || true) && \
    (sed -i 's/deb.debian.org/mirrors.aliyun.com/g; s/security.debian.org/mirrors.aliyun.com/g' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true) && \
    apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    netcat-openbsd \
    dnsutils \
    iputils-ping \
    ca-certificates \
    git \
    unzip \
    jq \
    php-cli \
    openjdk-17-jdk-headless \
    ruby-full \
    build-essential \
    cmake \
    clang \
    llvm \
    && rm -rf /var/lib/apt/lists/*

# 瀹夎 Node.js (鐢ㄤ簬 JavaScript/TypeScript 浠ｇ爜鎵ц 鍜?npm audit)
ARG NODE_MAJOR=24
ARG NPM_VERSION=""
RUN unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY && \
    curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash - \
    && apt-get install -y nodejs \
    && if [ -n "${NPM_VERSION}" ]; then npm install --global "npm@${NPM_VERSION}"; fi \
    && npm config set registry https://registry.npmmirror.com \
    && node --version \
    && npm --version \
    && rm -rf /var/lib/apt/lists/*

# 瀹夎 Go (浣跨敤闃块噷浜戦暅鍍?
ARG GO_VERSION=1.26.4
ARG GO_DOWNLOAD_BASE=https://golang.google.cn/dl
ENV PATH=$PATH:/usr/local/go/bin
ENV GOPROXY=https://goproxy.cn,direct
RUN set -eux; \
    archive=/tmp/go.tar.gz; \
    downloaded=false; \
    for base in "${GO_DOWNLOAD_BASE}" "https://go.dev/dl"; do \
      rm -f "$archive"; \
      for attempt in 1 2 3 4 5; do \
        if [ -s "$archive" ]; then \
          curl --http1.1 -fL --retry 3 --retry-all-errors --retry-delay 5 \
            --connect-timeout 30 --max-time 1800 -C - \
            "${base}/go${GO_VERSION}.linux-amd64.tar.gz" -o "$archive" && downloaded=true && break; \
        else \
          curl --http1.1 -fL --retry 3 --retry-all-errors --retry-delay 5 \
            --connect-timeout 30 --max-time 1800 \
            "${base}/go${GO_VERSION}.linux-amd64.tar.gz" -o "$archive" && downloaded=true && break; \
        fi; \
        sleep 2; \
      done; \
      [ "$downloaded" = true ] && break; \
    done; \
    [ "$downloaded" = true ]; \
    tar -C /usr/local -xzf "$archive"; \
    rm -f "$archive"; \
    go version

# Go SAST for module-aware source analysis.
RUN if ! go install github.com/securego/gosec/v2/cmd/gosec@v2.21.4; then \
      echo "WARNING: gosec installation failed; the sandbox image will continue without gosec" >&2; \
    fi

# 瀹夎 Rust (浣跨敤 rsproxy 闀滃儚)
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    RUSTUP_DIST_SERVER=https://rsproxy.cn \
    RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup
RUN unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY && \
    curl --proto '=https' --tlsv1.2 -sSf https://rsproxy.cn/rustup-init.sh | sh -s -- -y --default-toolchain stable --profile minimal && \
    chmod -R a+w /usr/local/cargo

# 瀹夎 Python 瀹夊叏宸ュ叿
ARG BANDIT_VERSION=""
RUN unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY && \
    pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple \
    requests \
    httpx \
    aiohttp \
    beautifulsoup4 \
    lxml \
    pycryptodome \
    paramiko \
    pyjwt \
    python-jose \
    sqlparse \
    "bandit${BANDIT_VERSION:+==${BANDIT_VERSION}}" \
    safety \
    pip-audit

# 鍗曠嫭瀹夎 semgrep锛堜娇鐢ㄥ浗鍐呴暅鍍忓姞閫燂紝纭繚鍖呭惈 semgrep-core 鍘熺敓浜岃繘鍒讹級
ARG SEMGREP_VERSION=1.164.0
RUN unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY && \
    (pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple "semgrep==${SEMGREP_VERSION}" || \
     pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}") && \
    semgrep --version

# 瀹夎 Gitleaks
ARG GITLEAKS_VERSION=8.18.2
RUN unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY && \
    curl -fL --retry 3 "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o gitleaks.tar.gz && \
    tar -xzf gitleaks.tar.gz && \
    mv gitleaks /usr/local/bin/ && \
    rm gitleaks.tar.gz

# 瀹夎 TruffleHog銆備粨搴撲腑鍘嗗彶閬楃暀鐨?trufflehog.tar.gz 宸叉崯鍧忎笖缂哄皯
# Dockerfile previously referenced a missing local archive; fetch a pinned release.
ARG TRUFFLEHOG_VERSION=3.95.7
RUN unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY && \
    curl -fL --retry 3 \
      "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" \
      -o /tmp/trufflehog.tar.gz && \
    tar -xzf /tmp/trufflehog.tar.gz -C /usr/local/bin trufflehog && \
    chmod +x /usr/local/bin/trufflehog && \
    rm -f /tmp/trufflehog.tar.gz
# OSV-Scanner is a required runtime dependency; fail the build if installation fails.
ARG OSV_SCANNER_VERSION=2.4.0
RUN go install "github.com/google/osv-scanner/v2/cmd/osv-scanner@v${OSV_SCANNER_VERSION}" && \
    install -m 0755 "$(go env GOPATH)/bin/osv-scanner" /usr/local/bin/osv-scanner && \
    osv-scanner --version

# Install Trivy for cross-language SCA, IaC, secret, and license scanning.
ARG TRIVY_VERSION=0.70.0
RUN unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY && \
    curl -fL --retry 3 \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
      -o /tmp/trivy.tar.gz && \
    mkdir -p /tmp/trivy-extract && \
    tar -xzf /tmp/trivy.tar.gz -C /tmp/trivy-extract trivy && \
    install -m 0755 /tmp/trivy-extract/trivy /usr/local/bin/trivy && \
    rm -rf /tmp/trivy.tar.gz /tmp/trivy-extract && \
    command -v trivy && \
    trivy --version

# Vulnerability data is maintained in a named Docker volume by a trusted
# one-shot updater. Scan containers mount the volume read-only.
RUN mkdir -p /opt/trivy-cache && chmod a+rX /opt/trivy-cache

# Trivy reads the effective POM from the local Maven repository during an
# offline scan. Populate trusted parent/BOM metadata at image build time.
COPY maven-poms.manifest /opt/sbom-maven/maven-poms.manifest
RUN set -eu; mkdir -p /opt/sbom-maven/.m2/repository; cd /opt/sbom-maven/.m2/repository; \
    tr -d '\r' < /opt/sbom-maven/maven-poms.manifest | while read -r digest pom || [ -n "$pom" ]; do \
      mkdir -p "$(dirname "$pom")"; \
      curl -fsSL --retry 3 "https://repo.maven.apache.org/maven2/$pom" -o "$pom"; \
      echo "$digest  $pom" | sha256sum -c -; \
    done

# Optional: Joern code property graph for interprocedural taint candidates.
# Off by default (adds ~1 GB). Build with --build-arg INSTALL_JOERN=true and
# enable per deployment with AICR_JOERN_ENABLED=true. Joern needs JDK 21, so
# it gets its own JRE and a wrapper; the image's JDK 17 is untouched.
ARG INSTALL_JOERN=false
ARG JOERN_VERSION=""
RUN if [ "${INSTALL_JOERN}" = "true" ]; then \
      set -eux; \
      unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY; \
      mkdir -p /opt/joern-jre /opt/joern; \
      curl -fL --retry 3 "https://api.adoptium.net/v3/binary/latest/21/ga/linux/x64/jre/hotspot/normal/eclipse" -o /tmp/jre.tar.gz; \
      tar -xzf /tmp/jre.tar.gz -C /opt/joern-jre --strip-components=1; \
      if [ -n "${JOERN_VERSION}" ]; then joern_url="https://github.com/joernio/joern/releases/download/v${JOERN_VERSION}/joern-cli.zip"; \
      else joern_url="https://github.com/joernio/joern/releases/latest/download/joern-cli.zip"; fi; \
      curl -fL --retry 3 "${joern_url}" -o /tmp/joern-cli.zip; \
      unzip -q /tmp/joern-cli.zip -d /opt/joern; \
      rm -f /tmp/jre.tar.gz /tmp/joern-cli.zip; \
      printf '#!/bin/sh\nexport JAVA_HOME=/opt/joern-jre\nexport PATH=/opt/joern-jre/bin:$PATH\nexec /opt/joern/joern-cli/joern "$@"\n' > /usr/local/bin/joern; \
      chmod 0755 /usr/local/bin/joern; \
      chmod -R a+rX /opt/joern /opt/joern-jre; \
    fi

COPY rules /opt/aicr-rules
RUN semgrep --test --config /opt/aicr-rules/semgrep/aicr-security.yml /opt/aicr-rules/semgrep/tests

# 鍒涘缓闈?root 鐢ㄦ埛
RUN groupadd -g 1000 sandbox && \
    useradd -u 1000 -g sandbox -m -s /bin/bash sandbox

# 鍒涘缓宸ヤ綔鐩綍
RUN mkdir -p /workspace /tmp/sandbox && \
    chown -R sandbox:sandbox /workspace /tmp/sandbox

# 璁剧疆鐜鍙橀噺
ENV HOME=/home/sandbox
ENV PATH=/home/sandbox/.local/bin:$PATH
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# 闄愬埗 Python 瀵煎叆璺緞
ENV PYTHONPATH=/workspace

# 鍒囨崲鍒伴潪 root 鐢ㄦ埛
USER sandbox

# Fail the image build if any scanner/runtime is missing for the unprivileged user.
RUN command -v semgrep && semgrep --version && \
    command -v bandit && bandit --version && \
    command -v gitleaks && gitleaks version && \
    command -v trufflehog && trufflehog --version && \
    command -v osv-scanner && osv-scanner --version && \
    command -v jq && jq --version && \
    command -v trivy && trivy --version && \
    command -v go && go version && \
    command -v java && java -version && \
    command -v node && node --version && \
    command -v npm && npm --version

WORKDIR /workspace

# 榛樿鍛戒护
CMD ["/bin/bash"]
