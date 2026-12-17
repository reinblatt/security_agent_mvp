#!/usr/bin/env bash
set -euo pipefail

if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y ca-certificates curl openssl jq iproute2 procps systemd
elif command -v dnf >/dev/null 2>&1; then
  dnf -y install ca-certificates curl-minimal openssl jq iproute procps-ng systemd
  dnf clean all
else
  echo "unsupported package manager" >&2
  exit 1
fi
