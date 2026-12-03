# Console design system

The SEGARK EDR console is a dense SOC tool used full screen at 1440–1920 px; it must also work at
1280 px and degrade to 1024 px. This page is the catalogue of its tokens, base components and page
patterns, with the rules that keep the screens consistent. Code: `web/src/styles.css` (tokens and base),
`web/src/styles/console.css` (console layout), `web/src/styles/design-system.css` (components and shell), `web/src/components/ui.tsx` (base
components), `web/src/components/DataTable.tsx`, `web/src/components/Notices.tsx` (toasts).

Constraints that shape everything below:

- **CSP** (`deploy/nginx/nginx.conf`): `default-src 'self'; script-src 'self'; style-src 'self'
  'unsafe-inline'; img-src 'self' data:`. No CDN, no web fonts, no inline script: system fonts, inline
  SVG icons (`components/icons.tsx`), the product mark is an inline SVG in `Layout.tsx`.
- **Dependencies**: react, react-router, xterm, uqr and CodeMirror 6 (the SQL editor of "Consultas", bundled in its own lazy chunk, never from a CDN). No UI kit, CSS framework or chart
  library; charts are plain DOM (`components/charts.tsx`).
- **Browser storage**: only per-viewer conveniences, always through `readPref`/`writePref`
  (`lib/theme.ts`, try/catch): theme, density, sidebar, filter panels, automatic refresh, hidden
  columns. Never data, never the session (the access token lives in memory, `api/client.ts`).

## Tokens

Defined on `:root` and redefined under `:root[data-theme='dark']` (`lib/theme.ts` sets the
attribute from the user's choice or the system's). The v2 scale is at the end of
`styles.css`; each token is declared once per theme. Pages use tokens only: **never a raw colour, size or
shadow in a page stylesheet.**

The three global sheets load in this order (`main.tsx`): `styles.css` → `styles/console.css` →
`styles/design-system.css`. A later sheet may add properties to a selector of an earlier one; it never
redefines one. `npm run lint` runs `web/scripts/css-dead.mjs`, which fails on a declaration that a later
rule with the same selector overrides (it could never apply), in the global sheets and inside each page
sheet; `npm run lint:css -- --fix` removes them.

| Group | Tokens | Notes |
|---|---|---|
| Spacing (4/8 grid, px) | `--space-1` 4 · `--space-2` 8 · `--space-3` 12 · `--space-4` 16 · `--space-5` 20 · `--space-6` 24 · `--space-8` 32 · `--space-10` 40 · `--space-12` 48 | px on purpose: the root font size is 14 px, so rem would land between pixels |
| Type | `--fs-2xs` 11 · `--fs-xs` 12 · `--fs-sm` 13 · `--fs-md` 14 (body) · `--fs-table` 13 · `--fs-lg` 16 (card titles) · `--fs-xl` 18 (dialog titles) · `--fs-2xl` 22 (page titles) · `--fs-3xl` 28 (KPI values); `--fw-regular/medium/semibold/bold`; `--lh-tight/snug/normal`; `--tracking-caps` | System font stack; `--mono` for ids, hashes, SQL, paths |
| Radius | `--radius-xs` 3 · `--radius-sm` 4 · `--radius` 6 (controls) · `--radius-md` 8 (cards, tables) · `--radius-lg` 12 (dialogs) · `--radius-pill` | |
| Elevation | `--shadow-xs` (cards) · `--shadow-sm` (primary buttons) · `--shadow-md` (menus, toasts, hovered KPI) · `--shadow-lg` (dialogs, drawers) | Dark theme uses deeper, neutral shadows |
| Controls | `--control-h` 32 · `--control-h-sm` 26 · `--control-h-lg` 38 · `--control-px` | Buttons, inputs and selects share the height so a toolbar lines up |
| States | `--hover-tint`, `--active-tint`, `--disabled-opacity`, `--focus`, `--focus-ring`, `--input-border`, `--danger-solid(-hover)`, `--row-hover`, `--row-selected`, `--row-highlight` | `--focus` is amber-700 in light (5:1 on white) and amber-400 in dark (8.4:1); field borders keep 3:1 against the surface; the solid danger button keeps 4.5:1 for its white label in both themes |
| Motion | `--dur-fast` 120 ms · `--dur` 180 ms · `--dur-slow` 260 ms · `--ease` | `prefers-reduced-motion: reduce` turns animation and transitions off globally |
| Layers | `--z-sticky` · `--z-topbar` · `--z-panel` · `--z-sidebar` · `--z-popover` · `--z-modal` · `--z-toast` | |
| Density | `--row-py`, `--row-px` | `data-density='compact'` on `<html>` (user menu) tightens table rows only |
| Tones | `--{neutral,info,success,warning,danger}-{bg,fg,border,soft}`, `--critical-bg`, `--pending-border` | Every bg/fg pair keeps ≥ 4.5:1 in both themes |
| Severity | `--sev-*-bg/fg` (badges), `--fill-*` (charts, row spines, swatches) | One colour per severity across badges, charts, spines and facets; badge pairs ≥ 5:1, fills ≥ 3:1 on the surface |
| Health | `--health-good/warning/bad/unknown` | Device health dots, spines, KPI accents |

## Base components (`components/ui.tsx` unless noted)

| Component | Use | Accessibility |
|---|---|---|
| `PageHeader` | Title (h1), optional `breadcrumbs`, `subtitle`, `meta` line (badges, "Atualizado às…") and `actions` | One h1 per page |
| `Breadcrumbs` | Detail pages: area › list › item; also rendered while the record loads or is not found | `nav` named "Trilha de navegação", last item `aria-current="page"` |
| `Card` | Section with optional title, `subtitle`, `actions`; `flush` for edge-to-edge tables | `section` labelled by its title |
| `Toolbar` | Filters and actions above a list; `end` is pushed right | `role="group"` with a name |
| `Button` | `variant`: default, primary, secondary, danger, ghost; `size`: sm, md, lg; `icon`; `loading` | `loading` disables and sets `aria-busy`, keeps the label |
| `IconButton` | Icon-only actions | `label` is required: accessible name and tooltip |
| `TextInput`, `Select`, `TextArea`, `SearchInput` | Form controls with the shared height and states | `SearchInput` takes its accessible name from `label` |
| `Field` | Label + one control + `hint` + `error`; `required` shows a CSS mark | Hint and error linked by `aria-describedby`; `error` sets `aria-invalid` |
| `Segmented` | Mutually exclusive options shown as a switch (density, modes) | A radio group in a `fieldset` |
| `Badge` and the state badges | `SeverityBadge`, `AlertStatusBadge`, `ActionStateBadge`, `DeviceStateBadge`, `OnlineBadge`, `IsolationBadge`, `VersionStateBadge` | Text, never colour alone |
| `StatTile` | Dashboard KPI that opens the filtered list; `tone`, `icon`, `hint` | A link whose name starts with the value ("8 Detecções abertas") |
| `Kbd` | Keys in help text | |
| `UpdatedAt` | "Atualizado às 14:03:12" with a live dot while automatic refresh is on | |
| `Loading` | Skeleton of the content (`kind`: lines, table, card, kpis, page); `inline` keeps a spinner for tight spots | `role="status"` with the text for screen readers |
| `Skeleton`, `SkeletonText`, `SkeletonTable` | Building blocks of loading states | Decorative (`aria-hidden`) |
| `EmptyState`, `Empty` | Empty lists: title, the next step, optional action (`compact` inside cards) | |
| `ErrorBox` | Errors of a list or a record: 403 explains the missing permission (no retry), 404 is neutral (it may be another tenant's), 429 and the rest offer "Tentar de novo"; the server's code and English message are folded under "Detalhes técnicos" | `role="alert"` |
| `InlineError` | Error next to the form or button that caused it (four eyes, validation) | `role="alert"` |
| `Loadable` | Loading (skeleton) → error → empty → content for one `useAsync` state; `skeleton` picks the shape | Content gets `aria-busy` while refreshing |
| `OffsetPager`, `CursorPager` | Paging | `nav` named "Paginação" |
| `DataTable` (`components/DataTable.tsx`) | Lists with `columns` (`align`, `sort`, `hideable`, `defaultHidden`), `rows`, `loading`/`error`/`empty`, `toolbar`, `footer`, `storageKey` (hidden columns per viewer), windowing above `virtualizeAbove` (500) rows | Named by `caption`; sortable headers carry `aria-sort` |
| `ColumnPicker`, `useColumnVisibility` | Hide columns of a hand-written table (devices) | Checkboxes in a menu; Esc closes and returns focus |
| Toasts (`components/Notices.tsx`) | `notify(kind, text, { action })`: success and information after an action | `role="status"` (`alert` for errors); they pause while hovered or focused (WCAG 2.2.1) |
| `Modal` (`components/Modal.tsx`), `ConfirmButton` | Dialogs with focus trap and return; confirmations with reason, typed name and MFA step-up | `aria-modal`, labelled by the title |
| `SidePanel` | Preview next to a list (detections) | Esc closes; focus moves to the title and back |
| `Tabs` | WAI-ARIA tabs; the caller keeps the tab in the URL | Arrows, Home, End |

`DataTable` lives outside `ui.tsx` on purpose: `ui.tsx` is part of the initial bundle (the shell uses
it) and the table is only needed by some pages.

## Shell

- **Sidebar** by area: Painel, Detecções, Dispositivos; Investigação (Data Lake, Live Discover,
  Processos); Resposta (Live Response, Ações, Reputação de arquivos); Configuração (Políticas,
  Instalação); Administração (Usuários, Auditoria, Plataforma). Entries are hidden by role (`RoleGate` rules; the
  server enforces the same). It collapses to icons (remembered); `[` toggles it.
- **Top bar**: global search (`/`), the tenant of the session, a light/dark switch, the shortcuts
  list (`?`) and the user menu (account and MFA, table density, sign out). The theme lives only in the
  top-bar switch.
- **Keyboard**: `/` search, `?` shortcuts, `Esc` closes panels, menus and dialogs, `[` sidebar.
  Shortcuts never fire while typing in a field or in the Live Response terminal, nor while a dialog
  is open.
- **404**: the requested path, the search hint and a way back.

## Page patterns

1. **Header → filters → content**, always in this order. One primary action per page (the
   `primary` button); everything else is default or ghost.
2. **Lists** (detections, devices, actions): facet column on the left (can be hidden on wide
   screens, remembered), a toolbar with the search, the applied filters as removable chips, a table
   whose header stays in view while it scrolls, numbers right-aligned, a pager. Filters live in the
   URL.
3. **Detail pages**: breadcrumbs, the entity in the header (icon, name, state badges in the meta
   line), tabs kept in the URL (`?tab=`), cards inside.
4. **States**: every list and panel has loading (skeleton), empty (with the next step), error (with
   "Tentar de novo") and no-permission states. 403 is never a broken page.
5. **Refresh**: no event stream exists for lists, so pages poll with `usePolling` (never under
   15 s, paused while the tab is hidden): dashboard every 60 s, detection queue every 30 s (the
   analyst can pause it; remembered). Polling state is page-local: no global re-render per tick.
6. **Feedback**: a toast after a successful action; errors inline next to the field or button;
   destructive and isolation actions go through `ConfirmButton` (reason where pattern 8 asks for
   one, typed host name only for irreversible steps such as revoking, MFA step-up where the server
   asks). Four eyes stays explicit: pending approvals are highlighted and one click away
   ("Aguardando aprovação").
7. **Severity and health** are the visual language: the same token colours in badges, row spines,
   facet swatches and charts.
8. **Reasons only where the impact is high** (`lib/actionReason.ts`): isolation and its release,
   quarantine restore/delete and named commands ask for a reason; scan, threat clean-up, agent
   update, LiveQuery, Live Discover and cancelling run after a plain confirmation with an optional
   comment. The API requires `reason` on every action, so routine steps send a descriptive one
   marked "(rotina, pelo console)". No typed hostname for isolation (the confirmation and the reason are enough); revoking a device keeps it (irreversible).
9. **Detection page**: one primary action, **Investigar** (or **Retomar investigação** when the detection is in
   progress or in a case); the case is one "Caso" menu (create or link) and the pivots (process tree, related events,
   block hash) are under "Mais". "O que aconteceu" first (process, user, hash, where, when, MITRE; ids folded); triage
   before "Resposta no dispositivo" (isolate, scan, Live Response, open the host), one-click classifications when closing (they fill the required
   resolution and stay editable). The queue preview steps through the page with ↑/↓ and `j`/`k`.
10. **Device page**: response buttons in the header
    (Varredura agora, Isolar/Liberar), a grid of key facts, compact health (one line per check,
    metrics folded unless the check needs attention), update summary; administration in its own
    tab.
11. **Policy order** is an explicit mode ("Editar ordem"); the base
    policy stays last.
12. **Live Response**: while the shell is open, a red "Sessão gravada e auditada" banner with the
   purpose stays above the terminal.
13. **Never promise more than the agent does**: no kill-process,
   no cancel-scan, RunCommands shown as unavailable.

## Do / don't

| Do | Don't |
|---|---|
| Use tokens (`var(--space-3)`, `var(--danger-fg)`) | Raw colours, px values or shadows in page CSS |
| Put page styles in the page's own CSS file, imported by the page | Add rules for one page to `styles.css` |
| Change a rule where it is declared; a later sheet only adds properties | Redefine in a later sheet what an earlier one declares for the same selector (`npm run lint` fails: `scripts/css-dead.mjs`) |
| Use `Button`/`IconButton`/`Field` and the state components | Hand-roll a spinner, an error box or an empty paragraph |
| Show the server's code only under "Detalhes técnicos" | Show the English `serverMessage` as the message |
| Keep labels on every control (`Field`, `aria-label` for icon buttons) | Rely on placeholder text or colour alone |
| Keep filters in the URL and preferences in `readPref`/`writePref` | Put data or tokens in `localStorage` |
| Poll with `usePolling` (≥ 15 s, paused when hidden) | `setInterval` without visibility handling |
| Hide what a role cannot do (`RoleGate`) and keep confirmations | Weaken RBAC or four eyes in the UI |
| Keep the policy form (`pages/policies/fields.tsx`) visual changes in `policies-theme.css` | Edit the form's markup or logic for looks |

## Accessibility (WCAG 2.2 AA)

Focus is always visible (`--focus`, 2 px outline, 3:1 or more against the background in both themes);
everything is reachable by keyboard; dialogs trap and return focus; tabs, menus, the column picker
and the combobox of the global search follow the WAI-ARIA patterns; tables have captions; toasts
pause while hovered or focused; `prefers-reduced-motion` disables animations. Required marks are CSS
(`::after`), so they never change a label's text or accessible name.

## Bundle

Pages are split per route (`App.tsx`); xterm stays in the Live Response chunk. The initial bundle
may grow at most 10 % per round; the round that introduced this system measured it (see the PR).
