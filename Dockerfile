
FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    pkg-config \
    git \
    ca-certificates \
    libssl-dev \
    libsqlite3-dev \
    nlohmann-json3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY backend ./backend

RUN cmake -S backend -B backend/build \
    -DCMAKE_BUILD_TYPE=Release \
    -DMASS_BUILD_TESTS=OFF \
    -DMASS_REPRODUCIBLE_BUILD=ON \
    && cmake --build backend/build -j"$(nproc)"

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 \
    libsqlite3-0 \
    ca-certificates \
    curl \
    openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 mast \
    && useradd -u 10001 -g mast -d /var/lib/mast -m -s /usr/sbin/nologin mast

WORKDIR /opt/mast
COPY --from=builder /src/backend/build/mass_master /opt/mast/mass_master
COPY --from=builder /src/backend/build/mass-cli /opt/mast/mass-cli
COPY --from=builder /src/backend/webui /opt/mast/webui
COPY scripts/bootstrap_master.sh /opt/mast/bootstrap_master.sh
RUN chmod 755 /opt/mast/mass_master /opt/mast/mass-cli /opt/mast/bootstrap_master.sh \
    && chown -R mast:mast /opt/mast /var/lib/mast

ENV MAST_DATA_DIR=/var/lib/mast \
    MAST_BIND_HOST=0.0.0.0 \
    MAST_PORTAL_PORT=6277 \
    MAST_WEBUI_PORT=6280 \
    MAST_MTLS_PORT=8444 \
    MAST_TUNNEL_PORT=0

VOLUME ["/var/lib/mast"]
EXPOSE 6277 6280 8444

USER mast
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -kfsS "https://127.0.0.1:${MAST_WEBUI_PORT}/api/auth/status" || curl -fsS "http://127.0.0.1:${MAST_WEBUI_PORT}/api/auth/status" || exit 1

ENTRYPOINT ["/opt/mast/bootstrap_master.sh", "--docker"]
