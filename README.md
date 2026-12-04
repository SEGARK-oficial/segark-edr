<p align="center">
  <img src="docs/assets/segark-edr-banner.svg" alt="SEGARK EDR" width="100%">
</p>

<p align="center">
  <a href="https://github.com/SEGARK-oficial/segark-edr/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/SEGARK-oficial/segark-edr?display_name=tag&sort=semver&color=0ea5e9"></a>
  <a href="https://github.com/SEGARK-oficial/segark-edr/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/SEGARK-oficial/segark-edr/ci.yml?branch=main&label=ci"></a>
  <a href="LICENSE"><img alt="License: Elastic License 2.0" src="https://img.shields.io/badge/license-Elastic%20License%202.0-0f2742"></a>
  <a href="https://docs.segark.com/en/edr"><img alt="Docs" src="https://img.shields.io/badge/docs-docs.segark.com-1e3a5f"></a>
  <a href="https://www.segark.com/en/edr"><img alt="Website" src="https://img.shields.io/badge/website-segark.com%2Fedr-1e3a5f"></a>
</p>

<p align="center">
  <a href="https://www.segark.com/en/edr"><b>Website</b></a> ·
  <a href="https://docs.segark.com/en/edr"><b>Documentation</b></a> ·
  <a href="#how-it-compares">Comparison</a> ·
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

Product overview, plans and sign-up: [segark.com/edr](https://www.segark.com/en/edr)
([Português](https://www.segark.com/pt-br/edr), [Español](https://www.segark.com/es/edr)).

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
  content rings that pause and ask an administrator to roll back a rule that misbehaves.
- **Policies** for servers and workstations, device groups, versioned publishing, desired and applied state per
  host.
- **Agent protection:** uninstall token, certificate pinning, tamper and silenced-sensor alerts, device identity
  with clone detection.
- **Integrations:** REST API `/api/v1` with service accounts, scopes and rate limits.

<!-- comparison:start -->
## How it compares

Four widely used EDRs, compared on what decides where your data lives and what you pay.
Their columns come from each vendor's own pages, read on 2026-12-03 (sources below); prices and plans change, so check
them before deciding.

| | SEGARK EDR | Sophos Endpoint / EDR | CrowdStrike Falcon | Microsoft Defender for Endpoint | Kaspersky Next EDR |
|---|---|---|---|---|---|
| Management console | Your servers (Docker Compose) | Vendor cloud only [1] | Vendor cloud only [5] | Vendor cloud only [8] | Vendor cloud, or on-premises with Kaspersky Security Center [12] |
| Where telemetry is stored | Your servers | Sophos data centers; São Paulo region available [2] | CrowdStrike cloud (US, EU, government and some national regions; no Brazil region listed) [5] | Microsoft Azure (EU, UK, US, Australia, Switzerland, India, UAE; no Brazil) [9] | Kaspersky cloud (Brazil region for EDR Expert) or your servers [13] |
| Platform source code | Public, Elastic License 2.0 | Not published | Not published | Not published | Not published; reviewable in Transparency Centers [14] |
| Entry price with EDR (list) | Free up to 50 endpoints, then US$2 per endpoint/month | Not published [3] | Falcon Enterprise: US$184.99 per device/year (Go and Pro do not include EDR) [6] | Defender for Business: US$3 per user/month, up to 300 users; servers licensed separately [10] | Not published [15] |
| Telemetry kept at entry tier | 90 days of telemetry, 365 days of detections, on your storage | Up to 30 days (EDR), 90 days (XDR) [4] | 7 days (Insight XDR) [7] | 30 days of advanced hunting (Plan 2) [11] | 30 days (EDR Expert, cloud) [16] |
| Threat hunting | SQL over the data lake, plus live SQL queries on endpoints | Live SQL on endpoints; own query language on the data lake [4] | CrowdStrike Query Language [7] | KQL [11] | Own query syntax [16] |
| Agents | Windows, Linux | Windows, Linux, macOS | Windows, Linux, macOS | Windows, Linux, macOS, mobile | Windows, Linux, macOS |

**Where SEGARK EDR fits.** Teams that need the console and every byte of telemetry inside their own network (LGPD,
contracts, regulated sectors, isolated networks), that want to read the code they run, and that want a price they can
plan without a sales call.

**Where the others are ahead today.** macOS and mobile agents, managed detection and response services, long
independent test records and large threat intelligence teams. On Windows, SEGARK EDR runs alongside the built-in
antivirus. If you need those, evaluate them side by side with us.

<details>
<summary>Sources (read 2026-12-03)</summary>

1. Sophos, cloud management console: https://www.sophos.com/en-us/products/endpoint-antivirus/it-security-operations ; Sophos Enterprise Console retired on 2023-07-20: https://www.sophos.com/en-us/content/product-lifecycle
2. Sophos Central regions: https://docs.sophos.com/central/customer/help/en-US/LicensingGuide/RegionSpecificProducts/ ; Brazil data center: https://www.sophos.com/en-us/press/press-releases/2022/05/sophos-opens-data-center-in-brazil
3. Sophos, how to buy (quote only): https://www.sophos.com/en-us/products/endpoint-security/how-to-buy
4. Sophos Data Lake storage limits: https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/ThreatAnalysisCenter/LiveDiscover/DataLakeStorageLimits/index.html ; Data Lake search: https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Search/DataLakeSearch/ ; live endpoint search: https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Search/LiveEndpointSearch/
5. CrowdStrike FAQ ("no on-premises equipment"): https://www.crowdstrike.com/en-us/products/faq/ ; regions in the official SDK: https://github.com/CrowdStrike/gofalcon/blob/main/falcon/cloud.go ; regional clouds: https://www.crowdstrike.com/en-us/press-releases/crowdstrike-announces-new-regional-clouds-to-expand-secure-data-sovereignty/
6. CrowdStrike pricing: https://www.crowdstrike.com/en-us/pricing/
7. Falcon Next-Gen SIEM data sheet (Insight XDR retention): https://www.crowdstrike.com/content/dam/crowdstrike/marketing/en-us/documents/pdfs/data-sheets/Transform-your-SOC-with-Falcon-Next-Gen-SIEM.pdf ; CQL course syllabus: https://www.crowdstrike.com/content/dam/crowdstrike/marketing/en-us/documents/pdfs/crowdstrike-university/csu-cql-201-course-syllabus.pdf
8. Defender for Endpoint minimum requirements: https://learn.microsoft.com/en-us/defender-endpoint/minimum-requirements
9. Defender for Endpoint data storage: https://learn.microsoft.com/en-us/defender-endpoint/data-storage-privacy
10. Defender for Business: https://www.microsoft.com/en-us/security/business/endpoint-security/microsoft-defender-business ; server licenses: https://learn.microsoft.com/en-us/defender-business/mdb-faq
11. Advanced hunting: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview
12. Kaspersky Next EDR Optimum management: https://support.kaspersky.com/KEDR_Optimum/4.0/en-US/216855.htm ; EDR Expert on-premises: https://support.kaspersky.com/help/KEDR_Expert_on_prem/8.0/en-US/249211.htm
13. Kaspersky EDR Expert cloud regions: https://support.kaspersky.com/kedr-expert/298546
14. Kaspersky Global Transparency Initiative: https://www.kaspersky.com/about/transparency
15. Kaspersky Next: https://www.kaspersky.com/next
16. Kaspersky EDR Expert retention: https://support.kaspersky.com/KEDR_Expert/en-US/228505.htm ; query syntax: https://support.kaspersky.com/kedr-expert/229881

Product names are trademarks of their owners, used only to identify the products compared. SEGARK prices:
[LICENSING.md](LICENSING.md).
</details>
<!-- comparison:end -->

## Quick start

Requirements: a Linux server (x86_64 or arm64) with Docker Engine and the Compose plugin, a DNS name for the agent
gateway, and a SEGARK license (the [free tier](https://www.segark.com/en/signup) covers up to 50 endpoints).
The step-by-step guide is
[docs.segark.com/en/edr/instalacao/plataforma](https://docs.segark.com/en/edr/instalacao/plataforma).

```bash
git clone --branch v1.0.1 https://github.com/SEGARK-oficial/segark-edr.git
cd segark-edr/deploy

docker build -t openedr/backend:dev ../backend
cp .env.example .env && chmod 600 .env

# Signer image, secrets and signing keys
SIGNER_IMAGE=ghcr.io/segark-oficial/segark-edr-signer:1.0.1     # pin it by digest in production
docker pull "$SIGNER_IMAGE" && echo "SIGNER_IMAGE=$SIGNER_IMAGE" >> .env
docker run --rm --network none openedr/backend:dev python -m openedr.cli gen-secrets >> .env
(umask 077; docker run --rm --network none "$SIGNER_IMAGE" gen-keys > signer-keys.offline)
grep -E '^OPENEDR_SIGNER_' signer-keys.offline >> .env
#   signer-keys.offline also holds the "# KEEP OFFLINE" reserve seeds: move it to offline storage
#   (it is the only copy) and delete it from the server.

# Gateway certificate and pins: edit the existing lines of .env
./pki/gen-server-cert.sh pki/out edr.example.com > pins.txt
PRIMARY=$(sed -n 's/^spki_pin_primary=//p' pins.txt); RESERVE=$(sed -n 's/^spki_pin_reserve=//p' pins.txt)
sed -i "s|^OPENEDR_PUBLIC_GATEWAY_URL=.*|OPENEDR_PUBLIC_GATEWAY_URL=https://edr.example.com:9080|" .env
sed -i "s|^OPENEDR_SPKI_PINS=.*|OPENEDR_SPKI_PINS=[\"$PRIMARY\",\"$RESERVE\"]|" .env
sed -i "s|^OPENEDR_NGINX_USER=.*|OPENEDR_NGINX_USER=$(id -u):$(id -g)|" .env    # nginx reads server.key (0600)
#   back up pki/out with .env: agents pin server.key, losing it disconnects them all

docker compose up -d
docker compose run --rm migrate python -m openedr.cli bootstrap \
    --tenant-slug <slug> --tenant-name "<Company>" --admin-username <admin>
#   prints the login (<admin>@<slug>) and a one-time password, shown only once
```

Open `https://<server>:9443` (the console listens on `127.0.0.1` by default: use an SSH tunnel or see
[ports and firewall](https://docs.segark.com/en/edr/rede/portas-e-firewall)). Sign in as `<admin>@<slug>` with the
one-time password, choose a new password and enrol an authenticator app (required). Then import your license in
**Administração › Licença** (the console is in Portuguese): without it no agent can enrol and no agent release is
downloaded. Agent and detection content releases come from the SEGARK distribution server with that license,
nothing to configure. Install the first agent from **Implantação** (deployment).

Upgrades, backups, certificate renewal, external databases and high availability:
[`docs/OPERATIONS.md`](docs/OPERATIONS.md).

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
[Code of Conduct](CODE_OF_CONDUCT.md). Pull requests need the [Contributor License Agreement](CLA.md), signed once
through the CLA bot.

---

## Português

O SEGARK EDR é uma plataforma de detecção e resposta para endpoints que você instala na sua própria
infraestrutura. Este repositório contém a plataforma (console, API, gateway dos agentes e armazenamento da
telemetria). Os agentes para Linux e Windows são distribuídos à parte, como pacotes assinados.

- Página do produto, planos e cadastro: **[segark.com/pt-br/edr](https://www.segark.com/pt-br/edr)**.
- Comparação com outros EDRs de mercado (onde ficam o console e os dados, código, preço,
  retenção): [tabela](#how-it-compares), com as fontes de cada informação.
- Documentação para administradores: **[docs.segark.com/edr](https://docs.segark.com/edr)** (instalação, primeiro
  acesso, portas, agentes, operação e solução de problemas).
- Referência técnica de operação: [`docs/OPERATIONS.md`](docs/OPERATIONS.md); bancos em servidores próprios:
  [`docs/BANCO-EXTERNO.md`](docs/BANCO-EXTERNO.md).
- Licença: Elastic License 2.0, uso gratuito até 50 endpoints com a licença do
  [cadastro](https://www.segark.com/pt-br/signup). Resumo dos termos: [`LICENSING.md`](LICENSING.md).
- Vulnerabilidades: [reporte privado](https://github.com/SEGARK-oficial/segark-edr/security/advisories/new) ou
  **support@segark.com** (assunto `SECURITY`).

<p align="center"><sub>© 2026 Segark Consulting LTDA · <a href="https://www.segark.com">segark.com</a></sub></p>
