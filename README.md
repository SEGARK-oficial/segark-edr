<p align="center">
  <img src="docs/assets/segark-edr-banner.svg" alt="SEGARK EDR" width="100%">
</p>

<p align="center">
  <a href="https://github.com/SEGARK-oficial/segark-edr/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/SEGARK-oficial/segark-edr?display_name=tag&sort=semver&color=0ea5e9"></a>
  <a href="https://github.com/SEGARK-oficial/segark-edr/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/SEGARK-oficial/segark-edr/ci.yml?branch=main&label=ci"></a>
  <a href="LICENSE"><img alt="License: Elastic License 2.0" src="https://img.shields.io/badge/license-Elastic%20License%202.0-0f2742"></a>
  <a href="https://docs.segark.com/en/edr"><img alt="Docs" src="https://img.shields.io/badge/docs-docs.segark.com-1e3a5f"></a>
</p>

<p align="center">
  <a href="https://docs.segark.com/en/edr"><b>Documentation</b></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security">Security</a> ·
  <a href="#license">License</a> ·
  <a href="#português">Português</a>
</p>

---

SEGARK EDR is an endpoint detection and response platform that you install on your own infrastructure.
This repository holds the platform: the web console, the management API, the gateway the endpoint agents
connect to, and the telemetry store. The Linux and Windows agents are distributed separately as signed
packages.

## Documentation

**Administrators: start at [docs.segark.com/edr](https://docs.segark.com/en/edr)** (English, Português,
Español). It covers requirements, installation, first access, ports and firewall, agent installation, day-to-day
operation and troubleshooting.

This repository keeps the technical reference for operators and contributors:

| Topic | Where |
|---|---|
| Install, secrets, TLS, backup and restore, upgrades | [`docs/OPERATIONS.md`](docs/OPERATIONS.md) |
| PostgreSQL and ClickHouse on your own servers (Portuguese) | [`docs/BANCO-EXTERNO.md`](docs/BANCO-EXTERNO.md) |
| Components, trust boundaries, data flow | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| Security model and how each control is tested | [`docs/SECURITY.md`](docs/SECURITY.md) |
| Console API and API v1 for SOAR/SIEM | [`docs/API_CONSOLE.md`](docs/API_CONSOLE.md), [`docs/features/api-v1.md`](docs/features/api-v1.md) |
| Telemetry the platform ingests from the agent | [`docs/AGENT_FEEDS.md`](docs/AGENT_FEEDS.md) |
| Platform and agent versions tested together | [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) |
| One page per feature | [`docs/features/`](docs/features/README.md) |
| Release notes | [`CHANGELOG.md`](CHANGELOG.md) |

## Features

- **Detection and response:** alerts with process, file and network context, cases, detection exceptions,
  ransomware protection with file rollback, file reputation and hash blocklists.
- **Behavioural rules** with a shadow mode that counts what each rule would have matched on your hosts before
  it is allowed to alert.
- **Investigation:** process trees with the files, connections and DNS of each process, prevalence across
  hosts, data lake searches, SQL hunting over stable views, and live queries on online endpoints.
- **Response actions:** remote shell, kill process, delete and collect files, quarantine and restore, host and
  container network isolation, optional approval by a second administrator.
- **Fleet management:** one-line installer, release rings, signed update catalogs per architecture, detection
  content rings with automatic rollback.
- **Policies** for servers and workstations, device groups, versioned publishing, desired and applied state per
  host.
- **Agent protection:** uninstall token, certificate pinning, tamper and silenced-sensor alerts, device identity
  with clone detection.
- **Integrations:** REST API `/api/v1` with service accounts, scopes and rate limits.

## Quick start

Requirements: a Linux x86_64 server with Docker Engine and the Compose plugin, a DNS name for the agent
gateway, and a SEGARK license (the [free tier](https://www.segark.com/en/signup) covers up to 50 endpoints).
The step-by-step guide is
[docs.segark.com/en/edr/instalacao/plataforma](https://docs.segark.com/en/edr/instalacao/plataforma).

```bash
git clone --branch v1.0.0 https://github.com/SEGARK-oficial/segark-edr.git
cd segark-edr/deploy

docker build -t openedr/backend:dev ../backend
cp .env.example .env && chmod 600 .env
SIGNER_IMAGE=ghcr.io/segark-oficial/segark-edr-signer:1.0.0     # pin it by digest in production
docker pull "$SIGNER_IMAGE" && echo "SIGNER_IMAGE=$SIGNER_IMAGE" >> .env
docker run --rm --network none openedr/backend:dev python -m openedr.cli gen-secrets >> .env
docker run --rm --network none "$SIGNER_IMAGE" gen-keys | grep -E '^OPENEDR_SIGNER_' >> .env
#   gen-keys also prints "# KEEP OFFLINE" reserve seeds: store them offline, never in .env

./pki/gen-server-cert.sh pki/out edr.example.com
#   copy the two printed pins and the gateway URL into .env:
#   OPENEDR_PUBLIC_GATEWAY_URL=https://edr.example.com:9080
#   OPENEDR_SPKI_PINS=["<spki_pin_primary>","<spki_pin_reserve>"]

docker compose up -d
docker compose run --rm migrate python -m openedr.cli bootstrap \
    --tenant-slug <slug> --tenant-name "<Company>" --admin-username <admin>
```

Open `https://<server>:9443` (the console listens on `127.0.0.1` by default: use an SSH tunnel or see
[ports and firewall](https://docs.segark.com/en/edr/rede/portas-e-firewall)). Sign in with the one-time password
printed by `bootstrap`, choose a new password and enrol an authenticator app (required), then add your license
and install the first agent from **Install**. Secrets, certificates, backups, upgrades, external databases and
high availability are covered in [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

Agents connect on port 9080 by default. To use 443, set `OPENEDR_AGENT_PORT=443` and a gateway URL without a
port before installing agents; see [`docs/OPERATIONS.md`](docs/OPERATIONS.md#agent-port).

## Architecture

```mermaid
flowchart LR
  subgraph Endpoints
    A1[Linux agent]
    A2[Windows agent]
  end
  subgraph Stack["SEGARK EDR stack (Docker Compose)"]
    NG["nginx<br/>:9080 agents · :9443 console"]
    GW[agent-gateway]
    API[management API]
    WEB[console]
    SG["signer<br/>(private keys, no socket)"]
    PG[(PostgreSQL)]
    CH[(ClickHouse<br/>telemetry)]
  end
  Analyst((Analyst)) -- TLS --> NG
  A1 & A2 -- "TLS, pinned certificate" --> NG
  NG --> GW
  NG --> WEB
  NG --> API
  GW --> PG
  GW -- durable ingest --> CH
  API --> PG
  API -- row policy per tenant --> CH
  SG <-- LISTEN/NOTIFY --> PG
```

| Component | Path | Role |
|---|---|---|
| agent-gateway | `backend/openedr/gateway` | The only service agents reach: enrollment, sessions, status, telemetry, commands and acknowledgements. Holds no signing key. |
| management API | `backend/openedr/api` | Console API under `/api`: authentication, roles, tenant isolation, audit trail. Never talks to agents. |
| signer | prebuilt image (`SIGNER_IMAGE`) | Holds the private keys and signs action envelopes, policy manifests and update catalogs. Distributed as a signed container image. |
| data lake | `backend/datalake` | ClickHouse, the telemetry store. A batch is acknowledged only after it is written. |
| database | `backend/migrations` | PostgreSQL (Alembic): tenants, users, devices, sessions, actions, audit. |
| console | `web/` | React and TypeScript. |
| deploy | `deploy/` | Docker Compose, nginx, PKI, backup and restore, rollout, observability and HA overlays. |
| e2e | `e2e/` | End-to-end tests of the whole stack, including disaster recovery. |

Trust boundaries and data flow: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Development

```bash
cd backend
uv sync --frozen
./tests/services.sh up          # throwaway PostgreSQL + ClickHouse on 127.0.0.1
uv run pytest
uv run ruff check openedr tests migrations

cd ../web
npm ci && npm test && npm run build
```

Internal identifiers keep their historical `openedr` names (Python package, `OPENEDR_*` variables,
container, service and database names) for compatibility with existing installations.

## Security

Do not open a public issue for a vulnerability. Use GitHub's
[private vulnerability reporting](https://github.com/SEGARK-oficial/segark-edr/security/advisories/new) or
write to **support@segark.com** with the subject `SECURITY`. See [`SECURITY.md`](SECURITY.md).

## License

The platform is licensed under the [Elastic License 2.0](LICENSE). You may run it on your own infrastructure
for your organization and modify it; you may not provide it to third parties as a hosted or managed service,
or circumvent the license key. Managed service providers need a partner license. The endpoint agent and the
signer are distributed as signed binaries under the SEGARK agent EULA. Summary of the terms:
[`LICENSING.md`](LICENSING.md). Third-party components: [`NOTICE`](NOTICE) and
[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).

## Contributing

Issues and pull requests are welcome; see [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md).

---

## Português

O SEGARK EDR é uma plataforma de detecção e resposta para endpoints que você instala na sua própria
infraestrutura. Este repositório contém a plataforma (console, API, gateway dos agentes e armazenamento da
telemetria). Os agentes para Linux e Windows são distribuídos à parte, como pacotes assinados.

- Documentação para administradores: **[docs.segark.com/edr](https://docs.segark.com/edr)** (instalação, primeiro
  acesso, portas, agentes, operação e solução de problemas).
- Referência técnica de operação: [`docs/OPERATIONS.md`](docs/OPERATIONS.md); bancos em servidores próprios:
  [`docs/BANCO-EXTERNO.md`](docs/BANCO-EXTERNO.md).
- Licença: Elastic License 2.0, uso gratuito até 50 endpoints com a licença do
  [cadastro](https://www.segark.com/pt-br/signup). Resumo dos termos: [`LICENSING.md`](LICENSING.md).
- Vulnerabilidades: [reporte privado](https://github.com/SEGARK-oficial/segark-edr/security/advisories/new) ou
  **support@segark.com** (assunto `SECURITY`).

<p align="center"><sub>© 2026 Segark Consulting LTDA · <a href="https://www.segark.com">segark.com</a></sub></p>
