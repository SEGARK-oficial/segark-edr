# Changelog

All notable changes to the SEGARK EDR platform are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Documentation

- The administrator guide at [docs.segark.com/edr](https://docs.segark.com/en/edr) (English, Portuguese,
  Spanish) is linked from the README, `docs/OPERATIONS.md`, CONTRIBUTING and the issue templates.
- Quick start: the gateway URL and certificate pins to copy into `.env`, and the authenticator enrolment
  required at first access.
- `docs/OPERATIONS.md`: running the agent port on 443, and what to do when changing the port of an existing
  installation.

### Build

- Release images for `linux/amd64` and `linux/arm64` (backend, console and signer).

## [1.0.0] - 2026-12-03

First public release of the SEGARK EDR platform source, under the Elastic License 2.0.

### Platform

- Self-hosted stack on Docker Compose: agent gateway, management API, console, signer, PostgreSQL and
  ClickHouse; one stack per company, with optional external databases, high-availability and observability
  overlays.
- Signed control plane: Ed25519 action envelopes, policy manifests and per-architecture update catalogs,
  signed by an isolated signer (`ghcr.io/segark-oficial/segark-edr-signer:1.0.0`, built with provenance and
  SBOM) that holds the only private keys.
- Durable telemetry ingest into ClickHouse, acknowledged to the agent only after it is written, with a tenant
  row policy on every read.
- Backup and restore tested end to end (disaster recovery in the CI), rollouts by digest with automatic
  restore of the previous images.

### Detection and response

- Alerts with full context, triage in three actions, cases, detection exceptions with a reason, logical
  deletion with restore and 90-day retention.
- Behavioural engine with a shadow mode that measures each rule on the fleet before it alerts.
- RansomGuard: ransomware detection, rollback and release.
- File reputation: hash lists, cloud lookup and blocklists, with the origin of each detection.
- Incident story: multi-level process trees with files, network and DNS per process, prevalence and evidence
  integrity; detailed processes (account, group, integrity level, hash).
- Live Response (remote shell), remote response (kill, delete, file collection), quarantine and restore,
  host and container network isolation; optional approval by a second administrator for sensitive actions.
- Silenced-sensor (dead-man's switch) and tamper alerts, self-protection with uninstall token and TLS/SPKI
  pinning, device identity with proof of possession and clone detection.

### Hunting

- Data lake searches: ready-made catalog, saved searches, `cidr` operator.
- SQL hunting over stable views with typed `$$variables$$`, asynchronous execution and a unified library.
- Live Discover queries on live endpoints.

### Fleet

- One-line installer for Linux and Windows (MSI), agent releases with channels, release rings and
  controlled downgrade, fleet update view, AV content rings with kill-switch and automatic rollback.
- Policies for servers and workstations with device groups, versioned publishing and desired vs. applied
  state per device; Windows Server file integrity monitoring.
- Inventory of containers, images, processes and logged-in users.

### Integrations and licensing

- Versioned REST API `/api/v1` for SOAR and SIEM with service accounts, scopes and rate limits.
- SEGARK license key with seats and usage reports; free tier up to 50 endpoints.

[1.0.0]: https://github.com/SEGARK-oficial/segark-edr/releases/tag/v1.0.0
