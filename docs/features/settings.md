# Settings hub and tenant security settings

The console's **Configurações** (`/settings`) gathers every setting outside the protection policies, by
area. Secure values come on by default;
weakening one is possible, but it is flagged, needs a confirmation and a reason, and lands in the audit chain.

## Pages

| Route | What | Role |
|---|---|---|
| `/settings` | Hub: one card per area (Segurança da conta, Acesso e usuários, Agentes e instalação, Atualizações, Dados e retenção, Integrações, Licença, Auditoria). Each card says where it applies ("Aplica-se a: console / agentes Linux e Windows / toda a organização / toda a instalação"), lists its settings with the value in use and a **Recomendado** or **Abaixo do recomendado** badge, and links to where each one changes. A banner lists what is below the recommended value | analyst (Licença and the users line: admin) |
| `/settings/security` | **Segurança da organização**: the tenant settings below, as choice cards with the recommended one tagged, a "Não salvo" state, a sticky save bar, "Usar o recomendado" (back to the default) and the values the installation fixes | analyst reads, admin changes |
| `/settings/intelligence` | Compartilhar inteligência com a SEGARK (docs/features/intel-sharing.md) | analyst reads, admin changes |

The settings pages reached from the hub (Usuários, Instalação, Reputação de arquivos, Licença, Plataforma,
Compartilhar inteligência) carry the trail "Configurações › …" and the same "Aplica-se a" badge
(`web/src/components/ScopeBadge.tsx`). *Minha conta* shows the organization's session and password rules.

Saving a change that goes below the recommended value opens **"Reduzir a proteção da organização?"**: the
dialog lists each weakened setting (old → new) with what it exposes and asks for a reason (10+ characters) that
the server stores in the audit event.

## Tenant settings (`openedr/tenant_settings.py`, migration 0044)

A row in `tenant_setting` is a value an administrator chose. Without a row the tenant follows the default in
code, so a stricter default reaches every tenant that never chose and never overrides one that did. MFA keeps its
enforced value in `tenant.mfa_min_role`; its row only marks the choice as explicit (also written by
`POST /api/tenants/{id}/mfa-policy`).

| Key | Choices (most → least protective) | Default | Enforced by |
|---|---|---|---|
| `mfa_min_role` | viewer, analyst, responder, admin (optional: platform admins only) | `viewer` (every user) | `api.security.mfa_enrollment_required` |
| `session_idle_minutes` | 30, 60, 120, 240, 0 (no limit) | 30 | `POST /api/auth/refresh`: a session not refreshed for longer ends (401 `session_idle_timeout`, audit `auth.session_idle_timeout`). The console refreshes when its 15-min access token runs out, so the session ends between 15 min and the limit after the last use |
| `session_max_hours` | 1, 4, 8, 12 | 8 | the refresh family's `expires_at` at login, never above `OPENEDR_CONSOLE_REFRESH_TTL_S` (12 h) |
| `enrollment_token_max_days` | 7, 30, 90, 180, 365 | 90 | `POST /api/enrollment-tokens` caps `expires_in_days` (the "Instalar com um clique" default token, asked for 365 days, gets 90 and is renewed by the console 30 days before it expires) |

`PATCH /api/settings {changes, reset, reason}` (admin): every entry is validated before anything is applied;
a change below the recommended value without a reason answers 400 `reason_required`. Audit: `tenant.settings`
with `[{key, old, new, explicit}]` and the reason.

### Migration 0044

1. Tenants whose MFA policy was an explicit choice (a `tenant.mfa_policy` audit event, or a value other than the
   old default `admin`) get a `tenant_setting` row: unchanged.
2. Every other tenant (`admin`, never chosen) moves to `viewer`: users without a second factor enrol at the next
   login (the console walks them through it; nobody is locked out).
3. The column default becomes `viewer`. Downgrade moves back only the tenants step 2 moved.

## Inventory (2026-11-06)

Every setting outside the protection policies, with its default before and after this change.

| Setting | Where | Applies to | Old default | New default | Why |
|---|---|---|---|---|---|
| MFA required for | Configurações › Segurança | console | administrators | **every user** | a leaked password alone must not open a console that sees every host and runs response actions |
| Session ends without use | Configurações › Segurança | console | no limit (only the 12 h maximum) | **30 min** | a browser left open does not keep access |
| Session maximum | Configurações › Segurança | console | 12 h | **8 h** (one shift) | shortens the life of a stolen session token |
| Enrollment token validity (max) | Configurações › Segurança | Linux and Windows agents | 365 days | **90 days** | a token leaked in a script or repository stops registering rogue hosts |
| Password policy | server (`check_password_policy`) | console | 12–256 chars, 3 classes, not the username | unchanged | already strong |
| Login lockout | `OPENEDR_LOGIN_*` | console | 5 failures / 15 min per user+address, 50 per user | unchanged | already strict |
| Access token | `OPENEDR_CONSOLE_ACCESS_TTL_S` | console | 15 min | unchanged | |
| Token session re-authentication | per token | agents | off | unchanged | already secure |
| Certificate pinning (`spki_pins`) | `deploy/.env` | agents | per installation (`gen-server-cert.sh`) | unchanged | shown in the hub, flagged when absent |
| Install links / onboarding file | Instalação | agents | 72 h (max 720 h / 7 days, uses required) | unchanged | bounded by the token |
| Uninstall/maintenance token, self-protection | Políticas | agents | policy | out of scope (protection policies) | |
| Release selection channel / mode | Plataforma | installation | stable, latest | unchanged | |
| Auto-promote imported releases | `OPENEDR_AGENT_RELEASE_AUTO_PROMOTE` | installation | on | unchanged | releases are signed and go through the rings' gates; off would stall security updates |
| Release rings auto-progress | Plataforma | installation | off | unchanged | already conservative |
| Content rings auto / auto-pause (rollback) | `OPENEDR_CONTENT_*` | installation | on / on | unchanged | |
| Cloud reputation / fleet verdict | `OPENEDR_REPUTATION_*` | agents / organization | on / on (2+ hosts) | unchanged | |
| Intel sharing with SEGARK | Configurações › Compartilhar inteligência | organization | level 0 (off) | unchanged | consent (LGPD): it cannot come on by default |
| Push channel | `OPENEDR_PUSH_ENABLED` | agents | on | unchanged | |
| Data retention | ClickHouse TTLs | organization | telemetry 90 d, detections/AV/IOC 365 d, FIM 365 d, audit anchors 400 d; alerts and audit chain kept | unchanged (read-only in the hub) | not configurable per tenant yet |
| Four-eyes independence | `OPENEDR_FOUR_EYES_INDEPENDENCE_S` | organization | 24 h | out of scope (policies/approvals) | |
| License | Licença | installation | free tier | unchanged | |
| Allowed console IPs, SSO/SAML, API tokens, critical-alert notifications | — | — | do not exist | — | follow-ups |

## Tests

`backend/tests/test_tenant_settings.py` (defaults, roles, reason, reset, invalid values, session maximum and
inactivity, token cap, platform policy as explicit, migration up/down on a scratch database);
`web/src/pages/settings/settings.test.tsx` (hub categories, scope and posture badges, banner, analyst view,
error state, navigation; editor save, weakening dialog with reason, reset/discard, server refusal, read-only).
