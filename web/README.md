# SEGARK EDR console (web)

Single-page console for the SEGARK EDR platform: React 18 + TypeScript + Vite + react-router, plain CSS,
UI in Brazilian Portuguese. It talks only to the management API under `/api`
(contract: [`docs/API_CONSOLE.md`](../docs/API_CONSOLE.md)).

In production nginx (`deploy/nginx`) serves `dist/` with `try_files $uri /index.html` and a strict CSP
(`script-src 'self'`, `connect-src 'self'`, no inline scripts, no CDN, no external fonts). The image
build runs `npm ci && npm run build` with Node 22.12.0.

## Develop

Requirements: Node ≥ 22.12 (npm 10+).

```sh
npm ci
# Vite on http://localhost:5173, proxying /api to a running API.
# Default target: the nginx console of a local stack (https://127.0.0.1:9443).
npm run dev
# Another target, e.g. the stack started by e2e/run.sh or the API process itself:
OPENEDR_API_URL=https://127.0.0.1:19443 npm run dev
OPENEDR_API_URL=http://127.0.0.1:8000 npm run dev
```

The dev proxy accepts the stack's self-signed certificate (`secure: false`); it is a development
convenience only. The refresh cookie is `Secure` and scoped to `/api/auth`: browsers accept it on
`http://localhost`, so log in through `http://localhost:5173` (not `127.0.0.1`).

## Scripts

| Command | What it does |
|---|---|
| `npm run dev` | Vite dev server with the `/api` proxy |
| `npm run build` | Type-check (`tsconfig.app.json`) and build to `dist/` |
| `npm test` | Unit and component tests (Vitest + Testing Library + jsdom, mocked `fetch`) |
| `npm run typecheck` | Type-check the app, the tests, the configs and the Playwright spec |
| `npm run lint` | ESLint (also forbids `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `console`) |
| `npm run test:e2e` | Playwright against a real stack (see below) |

## End-to-end test (real stack)

`tests/e2e/console.spec.ts` logs in, opens the device list and a device, the alerts, runs an event
search and opens the audit page. It needs a running stack (for example `e2e/run.sh`, console on
`https://127.0.0.1:19443`) and a tenant administrator with a definitive password; the tenant must
have at least one device. When the account has MFA, pass its TOTP secret (base32) in
`E2E_MFA_SECRET`: the spec computes the code itself (`tests/e2e/totp.ts`, RFC 6238 with
`node:crypto`) and never reuses the 30-second step of the last accepted code (it waits for the
next step, and remembers the last step in the OS temp directory between runs).

```sh
npx playwright install chromium        # once
E2E_BASE_URL=https://127.0.0.1:19443 E2E_USER=admin@acme E2E_PASSWORD='…' \
  E2E_MFA_SECRET='JBSW…' npm run test:e2e
```

Without `E2E_USER`/`E2E_PASSWORD` the spec is skipped. `npm test` also runs the unit tests of the
TOTP helper (RFC 6238 test vectors).

## Security notes

- The access token is kept only in memory (`src/api/client.ts`); after a reload the httpOnly refresh
  cookie gives a new one. On a 401 the client refreshes once (header `x-openedr-csrf: 1`) and retries
  once, otherwise it returns to the login. Refreshes are single-flight and serialised across tabs
  (Web Locks) because the server revokes the session when a rotated refresh token is reused.
- While `must_change_password` is true only the password change screen is shown; then, while
  `mfa_enrollment_required` is true, only the MFA enrollment screen.
- MFA (TOTP): the login has a second step (`/api/auth/mfa/verify`, code or recovery code) whose
  token stays in memory for at most 5 minutes. Enrollment shows the secret, the `otpauth://` URI and
  a QR code drawn as inline SVG (`uqr`, no network, CSP-safe); recovery codes are shown once.
  A 401 `invalid_credentials` from an authenticated form (e.g. disabling MFA with a wrong code) is
  not treated as an expired session.
- Secrets returned once by the server (enrollment tokens, temporary passwords) are shown once with a
  copy button and live only in component state until dismissed.
- The site bundle is downloaded with an authenticated `fetch` and saved through a Blob URL.
- The UI hides or disables what the role cannot do, but the server is the source of truth: every
  403 is shown as an error.

## Layout

```
src/api/         HTTP client (token, refresh, errors), endpoint functions, types
src/auth/        session context and role helpers
src/components/  layout, UI primitives, dialogs, time range, JSON editor
src/pages/       one folder per area (devices, alerts, investigation, actions, policies, admin, platform)
src/test/        Vitest setup, fetch mock, fixtures
tests/e2e/       Playwright spec (real stack)
```
