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

✅ documented · ◐ partial · ❌ the vendor's documentation states the limitation · — not found in public documentation

**Agent protection on Linux servers** (SEGARK EDR Linux agent: **beta**)

| | SEGARK EDR | Sophos | CrowdStrike | Microsoft Defender | Kaspersky |
|---|:---:|:---:|:---:|:---:|:---:|
| Behavioural detection | ✅ | ✅ | ✅ | ✅ | ✅ |
| Dedicated ransomware protection (blocks file-encryption behaviour) | ✅ | ❌ | — | ❌ | ◐ |
| Rollback of encrypted files | ✅ | — | — | — | — |
| Self-protection that blocks tampering | ✅ | ❌ | ✅ | ❌ | — |
| Token or password to uninstall the agent | ✅ | ❌ | ✅ | — | — |
| Host network isolation | ✅ | ✅ | ✅ | ✅ | ✅ |
| Network isolation of a single container (Docker, LXC) | ✅ | — | — | ◐ | ◐ |
| Quarantine and restore files | ✅ | ◐ | ◐ | ◐ | ✅ |
| Kill process, delete and collect files | ✅ | ◐ | ✅ | ✅ | ✅ |
| Remote shell | ✅ | ✅ | ✅ | ✅ | ✅ |
| Live queries on endpoints | ✅ | ✅ | ✅ | — | — |
| Incident tree with files and network per process | ✅ | ◐ | ✅ | ◐ | ◐ |
| Container and image inventory | ✅ | — | ✅ | ✅ | ✅ |
| Alert when an agent goes silent | ✅ | — | — | — | ✅ |

**Platform**

| | SEGARK EDR | Sophos | CrowdStrike | Microsoft Defender | Kaspersky |
|---|:---:|:---:|:---:|:---:|:---:|
| Console and data on your own infrastructure | ✅ | ❌ | ❌ | ❌ | ✅ |
| Platform source code public | ✅ | — | ❌ | — | — |
| Free plan for businesses with no time limit (up to 50 endpoints) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Every feature in every plan, no higher edition | ✅ | ❌ | ❌ | ❌ | ❌ |
| Threat hunting in SQL | ✅ | ✅ | ❌ | ❌ | ❌ |

Criteria chosen by SEGARK; each vendor's public documentation read on 2026-12-04 (sources below). The agent rows
compare **Linux servers** only: on Windows, Sophos, CrowdStrike, Microsoft and Kaspersky offer self-protection,
uninstall protection and ransomware protection, and the SEGARK EDR Windows agent is still in development, so it is
not compared. SEGARK EDR has no macOS agent. The public source code is the platform's; the agent ships as a signed
binary. Prices: [segark.com/edr](https://www.segark.com/en/edr#pricing).

<details>
<summary>Sources (read 2026-12-04)</summary>

**Sophos**
- Behavioural detection, dedicated ransomware protection ("Protect document files from ransomware (CryptoGuard)… available for Windows servers only"), quarantine restore: [Server Threat Protection Policy](https://docs.sophos.com/central/Customer/help/en-us/ManageYourProducts/ServerProtection/ServerThreatProtectionPolicy/)
- Self-protection and uninstall protection ("Tamper protection is not available for Linux devices"): [Tamper protection](https://docs.sophos.com/central/Customer/help/en-us/ManageYourProducts/GlobalSettings/ProductsServices/Endpoint/TamperProtection/index.html)
- Host isolation, quarantine, remote shell and live queries on Linux: [Sophos Protection for Linux release notes](https://docs.sophos.com/releasenotes/output/en-us/esg/linux_protection_rn.html)
- Kill and delete through the shell; "Live Response can't copy files from a device": [Live Response](https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/ThreatAnalysisCenter/LiveResponse/)
- Incident tree: process lineage only ([Threat lineage](https://docs.sophos.com/central/customer/help/en-US/ManageYourProducts/ThreatAnalysisCenter/Detections/ThreatLineage/index.html), [Windows and Linux detections](https://community.sophos.com/sophos-xdr/b/release-notes-news/posts/introducing-threat-lineage-graphs-for-sophos-xdr))
- Cloud console; the on-premises Sophos Enterprise Console was retired: [product lifecycle](https://www.sophos.com/en-us/content/product-lifecycle)
- Trials only, price on quote: [how to buy](https://www.sophos.com/en-us/products/endpoint-security/how-to-buy); EDR and XDR editions keep different data: [data lake storage](https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/ThreatAnalysisCenter/LiveDiscover/DataLakeStorageLimits/index.html); SQL in Live Discover: [Live Discover](https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/ThreatAnalysisCenter/LiveDiscover/index.html)

**CrowdStrike**
- Behavioural detection, quarantine, file and network telemetry on Linux: [Linux prevention policy](https://developer.crowdstrike.com/cac/terraform/provider/prevention-policy/resources/prevention-policy-linux/)
- Tamper protection on Linux: [default Linux prevention policy](https://developer.crowdstrike.com/cac/terraform/provider/prevention-policy/resources/default-prevention-policy-linux/); uninstall token: [falcon-uninstall](https://developer.crowdstrike.com/falcon-sensor/ansible/roles/falcon-uninstall/)
- Host containment (whole host): [host_contain](https://developer.crowdstrike.com/falcon-sensor/ansible/modules/host-contain/); quarantine actions: [quarantine API](https://developer.crowdstrike.com/api-reference/collections/quarantine/)
- Kill, delete, remote shell: [Real Time Response](https://www.crowdstrike.com/en-us/resources/tech-hub/endpoint-security/the-power-of-real-time-response/); file collection: [response policy](https://developer.crowdstrike.com/cac/terraform/provider/host-setup-and-management/resources/response-policy/)
- Live queries (separate Falcon for IT module): [Falcon for IT](https://www.crowdstrike.com/en-us/platform/falcon-for-it/); Linux process tree: [Falcon Linux sensor](https://www.crowdstrike.com/en-us/blog/from-scanner-to-stealer-inside-the-trivy-action-supply-chain-compromise/); container inventory: [cloud module](https://developer.crowdstrike.com/falcon-mcp/modules/cloud/)
- "There is no on-premises equipment": [FAQ](https://www.crowdstrike.com/en-us/products/faq/); terms forbid deriving the source code: [software terms of use](https://www.crowdstrike.com/en-us/legal/software-terms-of-use/)
- 15-day trial without EDR, EDR only in Falcon Enterprise: [pricing](https://www.crowdstrike.com/en-us/pricing/); CrowdStrike Query Language: [CQL course](https://www.crowdstrike.com/content/dam/crowdstrike/marketing/en-us/documents/pdfs/crowdstrike-university/csu-cql-201-course-syllabus.pdf)

**Microsoft**
- Behavioural monitoring on Linux, device timeline: [Defender for Endpoint on Linux](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-endpoint-linux)
- Controlled Folder Access, the dedicated ransomware protection, "isn't available on Linux or macOS devices": [Controlled Folder Access](https://learn.microsoft.com/en-us/defender-endpoint/controlled-folder-access-overview)
- Tamper protection on Linux "available only in Audit mode": [tamper protection](https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview)
- Device isolation on Linux, Plan 2 response actions: [respond to device alerts](https://learn.microsoft.com/en-us/defender-endpoint/respond-machine-alerts); pod isolation in Kubernetes (preview): [container threats](https://learn.microsoft.com/en-us/defender-xdr/investigate-respond-container-threats)
- Quarantine from the portal on Windows only: [respond to file alerts](https://learn.microsoft.com/en-us/defender-endpoint/respond-file-alerts); restore with the local CLI on Linux: [Linux resources](https://learn.microsoft.com/en-us/defender-endpoint/linux-resources)
- Kill, delete, collect files and remote shell on Linux (Plan 2): [Live Response](https://learn.microsoft.com/en-us/defender-endpoint/live-response); container inventory: [Defender for Containers](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-containers-introduction)
- Internet required, data in Microsoft Azure: [requirements](https://learn.microsoft.com/en-us/defender-endpoint/minimum-requirements), [data storage](https://learn.microsoft.com/en-us/defender-endpoint/data-storage-privacy); 1-month trial: [Defender for Business](https://www.microsoft.com/en-us/security/business/endpoint-security/microsoft-defender-business); advanced hunting in KQL, Plan 2: [advanced hunting](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview), [Defender for Business overview](https://learn.microsoft.com/en-us/defender-business/mdb-overview)

**Kaspersky**
- Behavioural detection on Linux: [Behavior Detection](https://support.kaspersky.com/kes-for-linux/12.2.0/265714); ransomware protection for SMB/NFS shared folders only: [Anti-Cryptor](https://support.kaspersky.com/kes-for-linux/12.4.0/298649)
- Host isolation: [network isolation](https://support.kaspersky.com/kes-for-linux/12.4.0/292637); container inbound restriction by policy: [Kaspersky Container Security](https://support.kaspersky.com/container-security/1.2/264971)
- Quarantine restore: [Quarantine](https://support.kaspersky.com/kes-for-linux/12.2.0/291554); kill, delete, collect: [terminate process](https://support.kaspersky.com/kes-for-linux/12.4.0/272411), [delete file](https://support.kaspersky.com/kes-for-linux/12.4.0/272409), [get file](https://support.kaspersky.com/kes-for-linux/12.4.0/272408)
- Remote shell (EDR Expert): [remote terminal](https://support.kaspersky.com/kedr-expert-on-premise/8.0/315020); incident graph with processes and network on Linux: [EDR Optimum](https://support.kaspersky.com/kedr-optimum/3.0/220388), [graph contents](https://support.kaspersky.com/kedr-optimum/4.0/220583)
- Container inventory: [clusters](https://support.kaspersky.com/container-security/2.0/294418), [images](https://support.kaspersky.com/container-security/2.0/294300); silent device event: [Kaspersky Security Center](https://support.kaspersky.com/ksc/15.1/191051)
- On-premises Kaspersky Security Center: [EDR Optimum management](https://support.kaspersky.com/KEDR_Optimum/4.0/en-US/216855.htm); source reviewable only in Transparency Centers: [Global Transparency Initiative](https://www.kaspersky.com/about/transparency); 30-day trial, Optimum and Expert editions: [Kaspersky Next](https://www.kaspersky.com/next); own query syntax: [EDR Expert search](https://support.kaspersky.com/kedr-expert/229881)

Product names are trademarks of their owners, used only to identify the products compared.
</details>
<!-- comparison:end -->

## Quick start

Requirements: a Linux server (x86_64 or arm64) with Docker Engine and the Compose plugin, a DNS name for the agent
gateway, and a SEGARK license (the [free tier](https://www.segark.com/en/signup) covers up to 50 endpoints).
The step-by-step guide is
[docs.segark.com/en/edr/instalacao/plataforma](https://docs.segark.com/en/edr/instalacao/plataforma).

```bash
git clone --branch v1.7.1 https://github.com/SEGARK-oficial/segark-edr.git
cd segark-edr/deploy

docker build -t openedr/backend:dev ../backend
cp .env.example .env && chmod 600 .env

# Signer image, secrets and signing keys
SIGNER_IMAGE=ghcr.io/segark-oficial/segark-edr-signer:1.7.1     # pin it by digest in production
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

New activations enable portal sync by default. The server registers the installation with the license account,
checks the returned bundle locally and sends signed endpoint counts at activation and every six hours.
Clear the checkbox before saving for local-only validation. For an isolated installation, set
`OPENEDR_LICENSE_SYNC_ENABLED=false` before startup and use **Operações offline** to transfer files.
Agent releases and intelligence sharing have independent controls. Existing installations stay local until enabled.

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
- Comparação com outros EDRs de mercado: [tabela](#how-it-compares), com as fontes de cada informação.
- Documentação para administradores: **[docs.segark.com/edr](https://docs.segark.com/edr)** (instalação, primeiro
  acesso, portas, agentes, operação e solução de problemas).
- Referência técnica de operação: [`docs/OPERATIONS.md`](docs/OPERATIONS.md); bancos em servidores próprios:
  [`docs/BANCO-EXTERNO.md`](docs/BANCO-EXTERNO.md).
- Licença: Elastic License 2.0, uso gratuito até 50 endpoints com a licença do
  [cadastro](https://www.segark.com/pt-br/signup). Resumo dos termos: [`LICENSING.md`](LICENSING.md).
- Vulnerabilidades: [reporte privado](https://github.com/SEGARK-oficial/segark-edr/security/advisories/new) ou
  **support@segark.com** (assunto `SECURITY`).

<p align="center"><sub>© 2026 Segark Consulting LTDA · <a href="https://www.segark.com">segark.com</a></sub></p>
