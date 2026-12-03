# Contributing to SEGARK EDR

Thank you for helping. Bug reports, questions, documentation fixes and code are all welcome.

## How this repository works

This repository is the public source of the SEGARK EDR platform. Each release is published here from
SEGARK's internal repository as one commit per release. Pull requests are reviewed here in the open; when a
change is accepted, a maintainer applies it to the internal repository with your authorship preserved
(`Co-authored-by`), and it lands here with the next release. Your pull request is then closed with a link to
that release.

The endpoint agent and the signer are not part of this repository: issues about them are welcome here, but
their code is maintained separately.

## Before you start

- **Security issues:** never in a public issue or pull request. See [SECURITY.md](SECURITY.md).
- **Larger changes:** open an issue first, so we can agree on the approach before you invest time.
- **Questions:** check the administrator guide at [docs.segark.com/edr](https://docs.segark.com/en/edr) first, then
  open an issue with the *question* template.

## Development setup

```bash
# backend (Python 3.12, uv)
cd backend
uv sync --frozen
./tests/services.sh up              # throwaway PostgreSQL + ClickHouse on 127.0.0.1
uv run pytest
uv run ruff check openedr tests migrations && uv run ruff format --check openedr tests migrations

# console (Node 22)
cd web
npm ci
npm run lint && npm test && npm run build

# whole stack, end to end (Docker)
e2e/run.sh ci-smoke
```

## Pull requests

- Keep each pull request focused on one change, with tests for new behaviour and for every bug fix.
- Update the guide in `docs/features/` (or `docs/OPERATIONS.md`) when behaviour or operations change.
- The CI must pass: lint, tests against real PostgreSQL and ClickHouse, the console build and tests, the
  secret scan and the end-to-end stack.
- Never commit secrets, real hostnames, IP addresses, customer data or production logs, including in test
  fixtures: use synthetic names and the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`).

## Sign-off (DCO)

Every commit must carry a `Signed-off-by` line (`git commit -s`), certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the change or have
the right to submit it under this repository's license.

## License of contributions

By contributing, you agree that your contribution is licensed under the [Elastic License 2.0](LICENSE), the
license of this repository.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md). By participating you agree to uphold it.
