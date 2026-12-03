<p align="center">
  <img src="docs/assets/segark-edr-banner.svg" alt="SEGARK EDR" width="100%">
</p>

<p align="center">
  <a href="https://github.com/SEGARK-oficial/segark-edr/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/SEGARK-oficial/segark-edr?display_name=tag&sort=semver&color=0ea5e9"></a>
  <a href="https://github.com/SEGARK-oficial/segark-edr/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/SEGARK-oficial/segark-edr/ci.yml?branch=main&label=ci"></a>
  <a href="LICENSING.md"><img alt="License: Elastic License 2.0" src="https://img.shields.io/badge/license-Elastic%20License%202.0-0f2742"></a>
  <img alt="Self-hosted" src="https://img.shields.io/badge/deploy-self--hosted-1e3a5f">
  <img alt="Agents: Linux and Windows" src="https://img.shields.io/badge/agents-Linux%20%7C%20Windows-334155">
</p>

<p align="center">
  <b>The open, self-hosted control plane for the SEGARK endpoint agent.</b><br>
  Console, management API, agent gateway and telemetry data lake: your detections, your hosts, your data.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#highlights">Highlights</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#security">Security</a> ·
  <a href="#licensing">Licensing</a> ·
  <a href="#em-português">Português</a>
</p>

---

## Why SEGARK EDR

- **Runs where you run it.** One stack per company, on your own hosts. Telemetry, detections and evidence
  never leave your infrastructure.
- **Signed end to end.** Every command, policy and update an agent receives is signed with Ed25519 by an
  isolated signer that holds the only private keys and has no listening socket.
- **Built for analysts.** Triage, incident story, process trees, live response and SQL hunting in one
  console, with an audit trail of everything that changes.
- **Source-available.** Read every line of the platform, run it, change it for your own use
  ([Elastic License 2.0](LICENSING.md)).

## Highlights

| | Capability | What you get |
|---|---|---|
| 🛡️ | **Detection & response** | Alerts with full context, triage in three actions, cases, exceptions with a reason, ransomware protection with rollback, file reputation and hash blocklists |
| 🧬 | **Behavioural engine** | Rule-based behaviour detection with a shadow mode that measures each rule on your fleet before it ever alerts |
| 🌳 | **Incident story** | Multi-level process trees with files, network and DNS per process, prevalence across the fleet and integrity of the evidence |
| 🔎 | **Threat hunting** | Ready-made data lake searches, saved searches, free SQL over stable views with typed `$$variables$$`, and Live Discover queries on live endpoints |
| 🖥️ | **Live & remote response** | Remote shell, kill, delete, file collection, quarantine and restore, host and container network isolation, with approval by a second administrator when you want it |
| 📦 | **Fleet operations** | One-line installer, release rings, controlled downgrades, per-arch signed update catalogs, content rings with kill-switch and automatic rollback |
| 🧾 | **Policies** | Server and workstation policies, device groups, versioned publishing, desired vs. applied state per device, secure defaults |
| 🔐 | **Self-protection** | Uninstall token, TLS/SPKI pinning, tamper and silenced-sensor alerts, device identity with proof of possession and clone detection |
| 🔌 | **Integrations** | Versioned REST API (`/api/v1`) for SOAR and SIEM, scoped API tokens, rate limits |

Every feature has its own guide in [`docs/features/`](docs/features/README.md).

## Architecture

```mermaid
flowchart LR
  subgraph Endpoints
    A1[Linux agent]
    A2[Windows agent]
  end
  subgraph Stack["Your SEGARK EDR stack (Docker Compose)"]
    NG["nginx<br/>:8443 agents · :9443 console"]
    GW[agent-gateway]
    API[management API]
    WEB[console SPA]
    SG["signer<br/>(private keys, no socket)"]
    PG[(PostgreSQL)]
    CH[(ClickHouse<br/>telemetry)]
  end
  Analyst((Analyst)) -- TLS --> NG
  A1 & A2 -- "TLS, SPKI-pinned" --> NG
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
| agent-gateway | `backend/openedr/gateway` | The only service agents reach: enrollment, sessions, status, telemetry, commands and acks. Holds no signing key. |
| management API | `backend/openedr/api` | Console API under `/api`. Deny-by-default authentication, RBAC, tenant isolation, audit trail. Never talks to agents. |
| signer | prebuilt image (`SIGNER_IMAGE`) | The only holder of private keys: signs action envelopes, policy manifests and update catalogs. Distributed as a signed container image. |
| data lake | `backend/datalake` | ClickHouse, the single telemetry store. A batch is acknowledged only after it is durably written. |
| database | `backend/migrations` | PostgreSQL (Alembic): tenants, users, devices, sessions, actions, audit. |
| console | `web/` | React + TypeScript single-page app. |
| deploy | `deploy/` | Docker Compose, nginx, PKI, backup/restore, rollout, observability and HA overlays. |
| e2e | `e2e/` | The whole stack end to end, including disaster recovery. |

Trust boundaries and data flow are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quick start

**You need:** a Linux host with Docker Engine and the Compose plugin, a DNS name for the agent gateway,
and a SEGARK license: [sign up](https://www.segark.com/pt-br/signup) for the free tier (up to 50 endpoints).

```bash
git clone https://github.com/SEGARK-oficial/segark-edr.git
cd segark-edr/deploy

docker build -t openedr/backend:dev ../backend
cp .env.example .env && chmod 600 .env
SIGNER_IMAGE=ghcr.io/segark-oficial/segark-edr-signer:1.0.0     # pin it by digest in production
docker pull "$SIGNER_IMAGE" && echo "SIGNER_IMAGE=$SIGNER_IMAGE" >> .env
docker run --rm --network none openedr/backend:dev python -m openedr.cli gen-secrets >> .env
docker run --rm --network none "$SIGNER_IMAGE" gen-keys | grep -E '^OPENEDR_SIGNER_' >> .env
#   gen-keys also prints "# KEEP OFFLINE" reserve seeds: store them offline, never in .env
./pki/gen-server-cert.sh pki/out <gateway-dns-name>             # prints the SPKI pins for .env

docker compose up -d
docker compose run --rm migrate python -m openedr.cli bootstrap \
    --tenant-slug <slug> --tenant-name "<Company>" --admin-username <admin>
```

Open `https://<host>:9443`, sign in with the one-time password `bootstrap` printed, add your license and
install your first agent from **Install**. The full guide (secrets, TLS pins, backups, upgrades, external
databases, high availability) is [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

## Documentation

| Topic | Where |
|---|---|
| Install, secrets, TLS, backup/restore, upgrades | [`docs/OPERATIONS.md`](docs/OPERATIONS.md) |
| PostgreSQL and ClickHouse on your own servers (Portuguese) | [`docs/BANCO-EXTERNO.md`](docs/BANCO-EXTERNO.md) |
| Components, trust boundaries, data flow | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| Security model and how each control is tested | [`docs/SECURITY.md`](docs/SECURITY.md) |
| Console API and API v1 for SOAR/SIEM | [`docs/API_CONSOLE.md`](docs/API_CONSOLE.md), [`docs/features/api-v1.md`](docs/features/api-v1.md) |
| Telemetry feeds ingested from the agent | [`docs/AGENT_FEEDS.md`](docs/AGENT_FEEDS.md) |
| Platform × agent compatibility | [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) |
| One guide per feature | [`docs/features/`](docs/features/README.md) |
| What changed in each release | [`CHANGELOG.md`](CHANGELOG.md) |

## Development

```bash
cd backend
uv sync --frozen
./tests/services.sh up          # throwaway PostgreSQL + ClickHouse on 127.0.0.1
uv run pytest                   # runs against the real stores
uv run ruff check openedr tests migrations

cd ../web
npm ci && npm test && npm run build
```

Internal identifiers keep their historical `openedr` names (Python package, `OPENEDR_*` variables,
container, service and database names) for compatibility with existing installations.

## Security

Please **do not open a public issue for a vulnerability**. Use GitHub's
[private vulnerability reporting](https://github.com/SEGARK-oficial/segark-edr/security/advisories/new) or
write to **support@segark.com** with the subject `SECURITY`. See [`SECURITY.md`](SECURITY.md).

## Licensing

The platform in this repository is licensed under the **[Elastic License 2.0](LICENSE)**: you may run it on
your own infrastructure for your organization, read it and modify it; you may not offer it to third parties
as a hosted or managed service, nor circumvent the license key. Managed service providers need a partner
license. The endpoint agent and the signer are distributed separately as signed binaries under the SEGARK
agent EULA. Plain-language summary in [`LICENSING.md`](LICENSING.md); third-party components in
[`NOTICE`](NOTICE) and [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).

## Contributing

Issues, questions and pull requests are welcome; see [`CONTRIBUTING.md`](CONTRIBUTING.md) and our
[Code of Conduct](CODE_OF_CONDUCT.md).

---

## Em português

O **SEGARK EDR** é a plataforma self-hosted (console, API, gateway dos agentes e data lake de telemetria) do
agente de endpoint da SEGARK para Linux e Windows. Você instala na sua infraestrutura e os dados ficam com
você. O código da plataforma é aberto para leitura e uso próprio sob a **Elastic License 2.0**; o uso é
**gratuito até 50 endpoints** com a licença obtida no [cadastro](https://www.segark.com/pt-br/signup).

- Instalação e operação: [`docs/OPERATIONS.md`](docs/OPERATIONS.md) · bancos externos: [`docs/BANCO-EXTERNO.md`](docs/BANCO-EXTERNO.md)
- Funcionalidades, uma página cada: [`docs/features/`](docs/features/README.md)
- Licença em linguagem simples: [`LICENSING.md`](LICENSING.md)
- Vulnerabilidades: [reporte privado](https://github.com/SEGARK-oficial/segark-edr/security/advisories/new) ou **support@segark.com** (assunto `SECURITY`)

<p align="center"><sub>© 2026 Segark Consulting LTDA · <a href="https://www.segark.com">segark.com</a></sub></p>
