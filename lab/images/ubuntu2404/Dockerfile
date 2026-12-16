FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl openssl jq iproute2 procps systemd \
 && rm -rf /var/lib/apt/lists/*
COPY --from=safe-endpoint-lab:local /usr/local/bin/agent /usr/local/bin/agent
COPY --from=safe-endpoint-lab:local /usr/local/bin/keyctl /usr/local/bin/keyctl
WORKDIR /app
CMD ["sleep", "infinity"]
