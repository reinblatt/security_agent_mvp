FROM rockylinux:9
RUN dnf -y install ca-certificates curl openssl jq iproute procps-ng systemd && dnf clean all
COPY --from=safe-endpoint-lab:local /usr/local/bin/agent /usr/local/bin/agent
COPY --from=safe-endpoint-lab:local /usr/local/bin/keyctl /usr/local/bin/keyctl
WORKDIR /app
CMD ["sleep", "infinity"]
