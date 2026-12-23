# Packaging & Deployment

Safe Endpoint Agent ships as a single Debian package
(`safe-endpoint-agent`) containing all service binaries and hardened
systemd units. Supported target: Debian 12+/Ubuntu 22.04+ on amd64.

## Building the .deb

```sh
docker build -f packaging/Dockerfile.deb -t safe-endpoint-deb .
docker create --name debout safe-endpoint-deb
docker cp debout:/out/safe-endpoint-agent_0.1.0_amd64.deb .
docker rm debout
```

`VERSION` is a build arg (`--build-arg VERSION=x.y.z`). To build from
prebuilt binaries on a Debian host instead:

```sh
packaging/build-deb.sh /path/to/binaries x.y.z /tmp/safe-endpoint-agent_x.y.z_amd64.deb
```

## Package contents

| Path | Contents |
|---|---|
| `/usr/bin/{agent,api,casvc,ckptsvc,ingest,keyctl,signer}` | Service binaries |
| `/lib/systemd/system/safe-endpoint-*.service` | Hardened units |
| `/usr/share/doc/safe-endpoint-agent/examples/*.env.example` | Config templates |
| `/var/lib/safe-endpoint/{ingest,api,signer,ca,ckpt,agent}` | State dirs (0750, `safe-endpoint` user) |
| `/etc/safe-endpoint/keys/` | TLS key material drop point (root:safe-endpoint 0750) |

The `postinst` creates the unprivileged `safe-endpoint` system user and
state directories, then reloads systemd. Nothing is enabled automatically.

## First-time configuration

1. Install the package: `dpkg -i safe-endpoint-agent_*.deb`.
2. Provision the private PKI and role keys **offline** per
   [RUNBOOKS.md](RUNBOOKS.md#root-key-ceremony-offline-2-of-3). Install:
   - CA cert/key → `/etc/safe-endpoint/pki/`
   - `root.json`, `policy.signed.json`, `approvers.signed.json` →
     `/etc/safe-endpoint/trust/`
   - SPKI pins → `/etc/safe-endpoint/pki/spki-pins.txt`
   - Role seed files (job-signer, audit-checkpoint) →
     `/etc/safe-endpoint/keys/<role>/seed.json`
   - Server/client TLS certs → `/etc/safe-endpoint/keys/<svc>-server|client/`
3. Copy each `*.env.example` to `/etc/safe-endpoint/<svc>.env`, set
   `chmod 0640`, `chown root:safe-endpoint`. **Every** variable referenced
   by a unit must be set — unset `${VAR}` expands empty and can swallow the
   following flag.
4. Create the API key registry (`api-keys.json`) or configure OIDC — the api
   refuses to start without an auth mode. Never set `LAB_AUTH=true` outside
   the lab.
5. `systemctl enable --now` the services in dependency order:
   `casvc` → `signer` → `ckptsvc` → `ingest` → `api` → `agent`.

## Agent enrollment

On each endpoint host:

```sh
# one-time, as root (or via your provisioning channel)
agent enroll --token-file /secure/enroll.token \
    --ingest-addr ingest.example.internal:9443 \
    --server-name ingest.example.internal \
    --ca /etc/safe-endpoint/pki/ca.crt \
    --state-dir /var/lib/safe-endpoint/agent \
    --tls-cert-out /var/lib/safe-endpoint/agent/tls.crt \
    --tls-key-out /var/lib/safe-endpoint/agent/tls.key
chown -R safe-endpoint:safe-endpoint /var/lib/safe-endpoint/agent
systemctl enable --now safe-endpoint-agent
```

Mint the single-use token first via `POST /api/admin/enrollment-tokens`.

## Repeatable flags

`--control-plane-san` (ingest) and `--client-san` (casvc, ckptsvc) accept
multiple values. systemd units carry one `${VAR}` each; for additional
identities install a drop-in that replaces `ExecStart`, e.g.:

```ini
# /etc/systemd/system/safe-endpoint-ingest.service.d/sans.conf
[Service]
ExecStart=
ExecStart=/usr/bin/ingest --enroll-addr ${INGEST_ENROLL_ADDR} ... \
    --control-plane-san spiffe://safe-endpoint.local/service/control-plane \
    --control-plane-san spiffe://safe-endpoint.local/service/dr-site
```

## Backups

See [RUNBOOKS.md](RUNBOOKS.md#backup-and-restore) — state that must be backed
up: Postgres databases (`safe_endpoint` ingest state, `safe_endpoint_api`),
`/etc/safe-endpoint/` (PKI, trust docs, keys), and
`/var/lib/safe-endpoint/agent/` per host (identity key, audit chain, replay
set). The audit-checkpoint publish dir is append-only — back it up but never
modify it.

## TPM-backed agent identity (step 5)

The `.deb` agent is compiled with `tpm-keystore`: `AGENT_KEY_BACKEND=auto`
(default) selects the TPM-sealed [`KeyStore`](../crates/crypto/src/tpm.rs) —
the 64-byte identity seed is sealed into a TPM 2.0 sealed-data object under a
deterministic SRK and only the sealed blob is persisted at
`$AGENT_KEY_FILE` (0600). The seed never exists on disk in cleartext, and the
blob is useless on any other TPM. Set `AGENT_KEY_BACKEND=file` for hosts
without a TPM (lab/dev only).

Requirements on the host:

- a TPM 2.0 device (`/dev/tpmrm0`, kernel `tpm_tis`/`tpm_crb`),
- the `safe-endpoint` user in the `tss` group (postinst does this when the
  group exists; otherwise `usermod -aG tss safe-endpoint`), and
- the unit must see AND be allowed the device node — `PrivateDevices=true`
  hides it and the device cgroup denies it, so on TPM hosts install a
  drop-in (verified on Ubuntu 24.04 + VirtualBox vTPM 2.0):

  ```ini
  # /etc/systemd/system/safe-endpoint-agent.service.d/tpm.conf
  [Service]
  BindPaths=/dev/tpmrm0
  DeviceAllow=/dev/tpmrm0 rw
  ```

  (`BindPaths` keeps the rest of the private `/dev`; `DeviceAllow` opens the
  device cgroup for that node only. If your systemd/kernel combination
  refuses it, `PrivateDevices=false` is the weaker fallback.)
- runtime libs ship as package dependencies (`libtss2-esys`, `libtss2-mu`,
  `libtss2-tcti-device`).

Enroll with the TPM backend once (`agent enroll --key-backend tpm`), then the
daemon re-derives the same identity across reboots — verify with
`agent id --key <path> --key-backend tpm` before/after a restart.

PCR-bound policies (e.g. seal to measured boot state) are a documented
extension point — the on-disk blob format does not change.

## Real-host verification (Dec 23)

Installed on the VirtualBox Ubuntu 24.04 VM against the live lab stack:
`dpkg -i` clean, postinst created the `safe-endpoint` user, unit enabled,
`agent enroll` over mTLS → cert issued by casvc, daemon polled/heartbeat/
reported inventory, live trust refresh adopted policy v2, an
`inventory` job dispatched via the API executed on the VM and returned a
real result. The run caught two real bugs, both fixed: postinst left
`/var/lib/safe-endpoint` root-owned `0700` (service user couldn't
traverse — now `install -d`'d to `safe-endpoint:0750`), and the agent env
example pointed at the enroll port 9443 instead of the mTLS port 9444.

## Monitoring

- `GET /healthz` on every service (ingest mTLS listener, signer, casvc,
  ckptsvc; api on its bind address).
- ingest: watch Postgres `ingest_state` write failures (service exits
  fail-closed on persist errors) and `pending_jobs` depth.
- agent: audit-log chain verification on startup detects tampering;
  `/agent/module-report` and inventory heartbeats show fleet liveness.
- ckptsvc publish dir growth = checkpoint cadence; alert if a tenant's
  `checkpoint_versions` stops advancing (see RUNBOOKS.md).
