# Lab requirements

The MVP lab is intentionally bounded: Postgres, init, ingest, signer, API,
mirror, and one enrollment agent.

## Host requirements

- Docker Engine or Docker Desktop with Compose v2.
- 8 GiB Docker memory allocated (16 GiB host RAM recommended).
- 4 host CPUs allocated to Docker (2 minimum).
- At least 20 GiB free disk for the Rust/build and runtime images.
- Linux containers for `lab/compose.lab.yml`.

The launcher checks for at least 6 GiB Docker memory and fails with an
actionable message below that threshold. Docker Desktop memory settings should
be configured to at least 8 GiB for reliable builds.

## Start

From the repository root on Windows:

```powershell
.\lab\scripts\run-lab.ps1
```

This builds the shared lab image, starts the core stack, and runs
`lab-e2e.sh`.

## Core-stack resource profile

On the verified Docker Desktop host (7.62 GiB Docker memory, 32 CPUs), the
core application containers were approximately:

| Container | Resident memory |
|---|---:|
| Postgres | 29.6 MiB |
| API | 3.3 MiB |
| ingest | 3.2 MiB |
| signer | 3.0 MiB |
| enrolled agent | 3.4 MiB |
| nginx mirror | 24.1 MiB |

These are runtime observations, not limits. The Rust lab image build is the
dominant resource consumer; allocated Docker memory matters more than the
steady-state profile.
