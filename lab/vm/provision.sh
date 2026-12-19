#!/usr/bin/env bash
set -euo pipefail

if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y ca-certificates curl openssl jq iproute2 procps systemd
elif command -v dnf >/dev/null 2>&1; then
  dnf -y install ca-certificates openssl jq iproute procps-ng systemd
  if ! command -v curl >/dev/null 2>&1; then
    dnf -y install curl-minimal
  fi
  dnf clean all
else
  echo "unsupported package manager" >&2
  exit 1
fi

if [ -r /etc/os-release ] && grep -q '^ID=ubuntu$' /etc/os-release; then
  systemctl disable --now ssh.socket || true
  systemctl enable --now ssh.service
fi
