# Security policy

## Reporting a vulnerability

Please **do not open a public issue or pull request** for a security problem.

- Preferred: GitHub [private vulnerability reporting](https://github.com/SEGARK-oficial/segark-edr/security/advisories/new).
- Or e-mail **support@segark.com** with the subject `SECURITY`.

Include the affected version, the steps to reproduce and the impact. We acknowledge every report, agree on a
disclosure date with the reporter, and publish a GitHub security advisory with the fix and credit to the
reporter (unless you prefer to stay anonymous). Issues in the endpoint agent (Linux or Windows) or in the
signer image are handled through the same channels.

## Supported versions

| Version | Security fixes |
|---|---|
| 1.0.x | ✅ |
| < 1.0 | ❌ |

## Security model

How the platform is built and how each control is tested (trust boundaries, signing, authentication, tenant
isolation, secrets, supply chain): [`docs/SECURITY.md`](docs/SECURITY.md).
