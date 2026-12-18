FROM rockylinux:10.3.20261112
RUN dnf -y install ca-certificates openssl jq iproute procps-ng systemd && dnf clean all
COPY --from=safe-endpoint-lab:local /usr/local/bin/agent /usr/local/bin/agent
COPY --from=safe-endpoint-lab:local /usr/local/bin/keyctl /usr/local/bin/keyctl
WORKDIR /app
CMD ["sleep", "infinity"]
