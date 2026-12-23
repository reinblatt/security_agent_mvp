#!/bin/sh
# Assemble a .deb from prebuilt binaries.
#
# Usage: build-deb.sh <bindir> <version> <output.deb>
#   bindir must contain: agent api casvc ckptsvc ingest keyctl signer
# Runs on Debian/Ubuntu (needs dpkg-deb). See Dockerfile.deb for a
# reproducible containerized build.
set -eu

if [ $# -ne 3 ]; then
    echo "usage: build-deb.sh <bindir> <version> <output.deb>" >&2
    exit 2
fi
BINDIR=$1
VERSION=$2
OUT=$3
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PKGROOT=$(mktemp -d)
trap 'rm -rf "$PKGROOT"' EXIT

PKG=safe-endpoint-agent

# --- control ---
mkdir -p "$PKGROOT/DEBIAN"
cat > "$PKGROOT/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Architecture: amd64
Maintainer: Safe Endpoint Agent <noreply@localhost>
Installed-Size: 40000
Depends: libc6, ca-certificates, openssl,
 libtss2-esys-3.0.2-0 | libtss2-esys-3.0.2-0t64,
 libtss2-mu-4.0.1-0 | libtss2-mu-4.0.1-0t64 | libtss2-mu0,
 libtss2-tctildr0 | libtss2-tctildr0t64,
 libtss2-tcti-device0 | libtss2-tcti-device0t64
Section: admin
Priority: optional
Homepage: https://github.com/reinblatt/security_agent_mvp
Description: Security-focused endpoint agent and control plane for Linux hosts
 Executes typed, permissioned actions on remote machines without a shell.
 Mutating jobs require human WebAuthn approval verified by the agent;
 the control plane is untrusted for mutations. Ships the ingest, api,
 signer, casvc, ckptsvc, keyctl and agent binaries plus hardened
 systemd units.
EOF

cp "$ROOT/debian/postinst" "$PKGROOT/DEBIAN/postinst"
chmod 0755 "$PKGROOT/DEBIAN/postinst"

# --- binaries ---
mkdir -p "$PKGROOT/usr/bin"
for b in agent api casvc ckptsvc ingest keyctl signer; do
    install -m 0755 "$BINDIR/$b" "$PKGROOT/usr/bin/$b"
done

# --- systemd units ---
mkdir -p "$PKGROOT/lib/systemd/system"
for u in "$ROOT"/systemd/*.service; do
    install -m 0644 "$u" "$PKGROOT/lib/systemd/system/$(basename "$u")"
done

# --- env examples ---
mkdir -p "$PKGROOT/usr/share/doc/$PKG/examples"
for e in "$ROOT"/env/*.example; do
    install -m 0644 "$e" "$PKGROOT/usr/share/doc/$PKG/examples/$(basename "$e")"
done

# --- runtime dirs ---
for d in ingest api signer ca ckpt agent; do
    install -d -m 0750 "$PKGROOT/var/lib/safe-endpoint/$d"
done
install -d -m 0750 "$PKGROOT/etc/safe-endpoint/keys"

dpkg-deb --root-owner-group --build "$PKGROOT" "$OUT"
echo "built $OUT"
dpkg-deb --info "$OUT" | head -8
