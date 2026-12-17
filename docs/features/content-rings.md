# AV content by origin: slots, content track, rings, kill-switch and auto-rollback

Contract K3 of the agent (`docs/contratos/canais-conteudo-av.md` in the agent repository). Code:
`openedr/av_content.py`, `openedr/content_rings.py`, `openedr/api/routes_content.py`, `openedr/release_sync.py`,
`openedr/policy/compiler.py`; migration `0035`.

## 1. Channels and slots

| Wire name (manifest, `release.json`) | Slot | Family |
|---|---|---|
| `signatures` (legacy), `signatures-authored` | `signatures-authored` | signatures |
| `signatures-feeds` | `signatures-feeds` | signatures |
| `hashes` (legacy), `hashes-authored` | `hashes-authored` | hashes |
| `hashes-feeds` | `hashes-feeds` | hashes |
| `reputation`, `model`, `model-elf`, `model-pe` | themselves | reputation / model |
| `behavior-rules` | itself | behavior-rules (motor comportamental, §1.2) |

### 1.1 Requisitos de entrega por canal (`av_content.CHANNEL_REQUIREMENTS`)

Um agente K3 aceita `av_content_v2`, mas confere o nome do canal contra a própria tabela: um nome que ele não
conhece faz o host recusar o catálogo INTEIRO (o MSI ou o payload junto, então ele nem se atualiza para a versão
que conhece o canal). O `kind` não protege aí; cada canal novo declara a quem pode ir:

| Canal | Alvos | ABI mínima | Frota |
|---|---|---|---|
| `model-elf` | Linux (`x86_64`, `aarch64`) | (nenhuma: todo agente que lê `av_content_v2` conhece o nome) | não |
| `model-pe` | `windows-x86_64` | 4 (`store::WINDOWS_ENGINE_ABI` do agente) | sim |
| `behavior-rules` | Linux (`x86_64`, `aarch64`) | escala própria por pacote (`min_engine`, §1.2) | sim, pela escala |

- **ABI do payload**: o catálogo de um (alvo, anel) só lista o canal quando a release do anel publica
  `engine_abi` (release.json) maior ou igual à mínima.
- **Frota** (`agent_updates.fleet_engine_abi`): o catálogo é por (alvo, anel), não por host. Com "frota" o canal só
  entra no catálogo de um anel quando TODOS os hosts ativos do alvo que leem aquele anel (o mesmo
  `effective_ring_expr` do portão dos anéis) e mandaram status nos últimos 30 dias têm ABI maior ou igual à mínima.
  A ABI de um host é a que ele declara em `<capabilities engineAbi="N">`; sem isso, a `engine_abi` da release
  do alvo com a versão que ele roda (`<update agentVersion>`, senão a do status); sem isso, 0. Um host atrasado
  segura o canal para o anel inteiro até se atualizar (o catálogo sem o canal é o que ele consegue ler para
  isso); o reconcile de 15 s do release-sync refaz os catálogos quando a frota muda.
- **Saúde** (`device_health.av_content_check` e o gêmeo SQL): Linux cobra só as vagas de feeds publicadas; um host
  Windows entra no check quando declara `engineAbi` (e então lista em `<update content>` as vagas instaladas) e
  só é cobrado pelas vagas que o catálogo ativo do anel dele (`<update ring>`, senão o padrão) lista e que a ABI
  dele aceita (`av_model_missing` para `model-pe`). Um host ABI 3 nunca é cobrado por `model-pe`.

### 1.2 `behavior-rules`: escala própria do `min_engine` (`av_content.engine_satisfied`, `agent_updates.fleet_rules_abi`)

O pacote de regras do motor comportamental (agente `docs/contratos/comportamental.md` §2.1) chega pela trilha de
conteúdo como qualquer outro (`kind: av_content` no `release.json`, canal `behavior-rules`), vai no catálogo como
`av_content_v4` (um agente que conhece até o v3 ignora a entrada em vez de recusar o catálogo inteiro) e só a
catálogos Linux: o agente Windows não consome o canal.

- **Escala**: o `min_engine` do pacote não é a ABI do antimalware, e sim a do canal (`BEHAVIOR_RULES_ABI` do agente):
  `1` = o pacote de sempre (`*.yaml` e `vectors/*.json`); `2` = o pacote traz `weights.json` (pesos medidos das
  marcas). O agentd Linux anuncia a que entende em `<policy behaviorRulesAbi="N">`; **sem o atributo, 1**. Um agente
  na escala 1 recusa o pacote 2 com `engine_too_old` e fica no que tem: seguro, mas a recusa conta, segura o portão
  do anel (`content_rejected`) e o download foi à toa.
- **Filtro**: por (alvo, anel), vai o pacote **mais novo** (até o teto do anel de conteúdo, §3) cujo `min_engine` a
  **menor** escala anunciada pelos hosts ativos do alvo que leem aquele anel atende (os mesmos hosts e a mesma
  janela de 30 dias da "frota" acima; anúncio guardado no `status_snapshot`, `policy.behaviorRulesAbi`, sem coluna
  nova). Anel sem host conta como 1 (a release não publica a escala do payload). A `engine_abi` do payload nunca
  entra na conta. Nenhum pacote atende: o canal fica fora do catálogo do anel e cada host fica no pacote que tem.
- **Forma**: só vai pacote cujo manifesto tem ao menos um `*.yaml` e apenas `*.yaml`/`weights.json` na raiz e
  `vectors/*.json`, e cujo `weights.json`, se houver, vem com `min_engine` ≥ 2 (`av_content.behavior_files_ok`);
  cabeçalho ilegível nunca vai.
- **Motivo no dispositivo**: `GET /api/devices/{id}` traz `update.behavior_rules` (Linux, com algum pacote do canal
  guardado): `{ring, abi, offered: {sequence, min_engine} | null, held: {sequence, min_engine, reason} | null}`, com
  `reason` `agent` (este host anuncia escala abaixo do `min_engine` do pacote mais novo que o anel já pode receber)
  ou `ring` (outro host do anel anuncia; os hosts dos outros tenants nunca aparecem). O cartão Atualização mostra
  a linha "Regras comportamentais (canal)" (`agent_updates.rules_delivery`). A vaga não entra no check
  `av_content` da saúde.

A **slot** is the unit of state, here and on the host: one offered pack per catalog, one retention group
(`OPENEDR_AV_CONTENT_KEEP` per slot), one sequence floor (`sequence_jump` and the "same sequence, other bytes"
refusal look at every pack of the slot, whatever its wire name). A feeds pack with a sequence below the authored
one is therefore normal: it is another slot.

**Catalog entries.** Per (arch, ring) and slot the catalog lists the slot's chosen pack as
`{"name": "av-content-<wire name>", "kind": ..., "channel": "<wire name>"}`, with `kind`:

* `av_content` for a legacy wire name, which every agent reads;
* `av_content_v2` for a K3 name. Agents before K3 ignore an unknown kind (their `select_entries`) but would refuse
  the whole catalog over `av-content-signatures-feeds` with `kind: av_content`.
* `av_content_v3` for `model-pe` and `av_content_v4` for `behavior-rules`: agents that know up to the previous kind
  ignore the entry instead of refusing the catalog over a channel name they do not know.

So while the fleet has agents before K3, the agent's pipeline keeps the authored content on the legacy names
(`make_av_content.sh --authored-names legacy`): if the authored slot's newest pack had a K3 name, older agents
would stop receiving authored updates (they keep what they have). Windows hosts only ever get the legacy channels.

`<update content="…">` in the agent status uses the legacy names for the authored slots (`signatures`, `hashes`)
and the slot name for the others (`signatures-feeds:…`); `av_content.status_name` maps a slot to that key.

## 2. The content track (`OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL`)

The agent's `content-release.yml` publishes content-only `release.json` files (`version = content-<sequence>`, only
`kind: av_content` assets, signed with the **release** key) to the distribution server's `content-beta` /
`content-stable` tracks. Set `OPENEDR_AGENT_RELEASE_CONTENT_INDEX_URL` to that track's `index.json` (https, no credentials;
its Bearer is the license stored in the console, Administração › Licença, or the maintenance credential for a
`stable` track in its scope, sent only to that origin; `OPENEDR_AGENT_RELEASE_INDEX_TOKEN` is ignored for the
distribution server, see agent-releases.md §3.3). The importer reads it in the
same run as the agent source (one lease, one catalog refresh):

* only the `av_content` assets of its `release.json` files are imported (stored with `source = index`);
* payloads, MSIs and GPL sources listed there are ignored (logged `release_sync.content_track_agent_assets_ignored`);
* a content `release.json` must be signed by a release key **already trusted**: its rotation chain and keyring are
  never applied (key trust changes only through the agent track).

It can be set alone (no agent source): the importer then imports content only.

## 3. Content rings

Content uses the platform's release rings (Plataforma › Anéis), in order: the first is the **internal** ring, the
second the **canary**, the others **general**. Per (ring, slot) `content_ring_state` records the highest pack the
ring's catalogs may offer:

* the first ring follows the newest stored pack of the slot;
* each next ring receives its predecessor's pack when the **content gate** passes:
  - the pack spent `OPENEDR_CONTENT_RING_SOAK_HOURS` (24) in the predecessor;
  - at least the predecessor's `min_hosts` report the slot at or above the pack's sequence (`<update content>`);
  - none of the predecessor's hosts reported `content_rejected` since then;
  - at most `OPENEDR_CONTENT_RING_MAX_DETECT_PCT` (2 %) of those hosts raised an alert whose `rule_id` is one of
    the pack's **new** rules (rule identifiers declared in its `.yar` files and not in the slot's previous pack),
    counted as in §5.1 (only hosts that run the pack, weighed per tenant, at least K tenants);
  - no rollback request is pending for the pack or one below it in the slot (§5.2);
* with `OPENEDR_CONTENT_RINGS_AUTO` (true) the move is automatic, on the next catalog refresh (every importer run
  and its 15-second reconcile); otherwise a platform administrator promotes;
* a withdrawn pack is replaced at once by the newest usable pack below it, in every ring.

A ring's catalogs offer, per slot, the newest pack at or below the ring's pack whose `min_engine` the ring's agent
payload satisfies. On upgrade, migration 0035 starts every ring at the newest pack of each slot stored at that time
(nothing a host receives changes); packs imported afterwards go ring by ring. With a single ring (the default
`broad`) content behaves as before.

Manual control (platform administrators, audited `content_ring.move` / `content_ring.unpin`):

| Action | API | Effect |
|---|---|---|
| Promote | `POST /api/content/rings/{ring}/{slot}/promote` `{"force": false}` | the ring gets its predecessor's pack; 409 `gate_blocked` unless `force` (audited `forced`); 409 `rollback_pending` even with `force` while a rollback request pauses the slot |
| Step back | `POST /api/content/rings/{ring}/{slot}/step-back` | the ring goes to the pack below its current one and is pinned |
| Release | `POST /api/content/rings/{ring}/{slot}/unpin` | progression moves the ring again |
| View | `GET /api/content/rings` | every (ring, slot): pack, since, pinned, gate (hosts, elapsed, blockers, worst new rule) |

Hosts never install a lower sequence (agent anti-rollback): stepping back or withdrawing protects only hosts that
did not take the pack yet. Hosts that did are covered by the kill-switch (§4).

## 4. Kill-switch: `av_suppress`

Rule ids and file hashes whose detections the agents drop, without a new content pack. Chunk sent only to agents
that announce `av_suppress` in `<policy chunkKinds>`, always (empty when nothing is suppressed, so the last removal
reaches them too):

```json
{"v": 1, "suppress_rules": ["feeds.core:SUSP_Noisy", "SUSP_Other"], "suppress_hashes": ["<sha256>"]}
```

* `suppress_rules`: up to 4096, `[A-Za-z0-9_.:-]{1,160}`. With `:` it matches the detection's whole
  `namespace:identifier`; without, the identifier in any namespace.
* `suppress_hashes`: up to 10 000 lowercase SHA-256.
* Source: the `av_suppression` table, the tenant's live entries plus the platform-wide ones (`tenant_id` NULL).
  Over the caps the oldest entries are left out (warning in the log).

Console: Reputação de arquivos › Supressão de regras e hashes. API:

| Method and path | Who | Notes |
|---|---|---|
| `GET /api/content/suppressions` | admin | the tenant's live entries; a platform administrator also sees the platform-wide ones (a tenant administrator does not: what other tenants' operators decided is not his to read) |
| `POST /api/content/suppressions` `{kind: rule\|hash, value, reason, scope: tenant\|global}` | admin; `global` platform admin | 409 when already live; recompiles the affected devices; audited `av_suppression.add` |
| `DELETE /api/content/suppressions/{id}` | admin of the tenant; platform-wide entries platform admin | audited `av_suppression.remove` |

## 5. Rollback signal and approval

The release-sync service runs the job every `OPENEDR_CONTENT_ROLLBACK_INTERVAL_S` (300 s), off with
`OPENEDR_CONTENT_ROLLBACK_ENABLED=false`. For each slot of the signatures family, its newest stored pack N, if it
was imported less than `OPENEDR_CONTENT_ROLLBACK_MAX_AGE_H` (72 h) ago, no newer pack of the slot was ever
withdrawn (one step only: after a rollback, N-1 is what the fleet already ran and is never rolled back by the job)
and N has no rollback request yet (one per pack, ever):

1. new rules = rule identifiers of N not in N-1;
2. hosts = active hosts reporting the slot at or above N's sequence;
3. a new rule is **offending** when, within `OPENEDR_CONTENT_ROLLBACK_WINDOW_S` (3600 s), its detections, counted
   as in §5.1, reach `OPENEDR_CONTENT_ROLLBACK_MIN_DEVICES` (3) and exceed `OPENEDR_CONTENT_ROLLBACK_PCT` (10 %) of
   the hosts.

### 5.1 Counting detections (security review A1)

A tenant's agents can send any `rule_id`, so neither the gate (§3) nor this job trusts one tenant alone:

* only an active host that **runs** the pack (`<update content>` at or above its sequence) counts, and only for
  alerts seen since the pack was imported;
* hosts are grouped by tenant. `K` = `OPENEDR_CONTENT_ROLLBACK_MIN_TENANTS` (3), or the number of tenants that run
  the pack when fewer (at least 1): a rule needs detections from at least `K` distinct tenants;
* each tenant weighs at most `max(floor(T / K) + 1, ceil(min_devices / K))` hosts, `T` being the threshold in hosts
  (pct × hosts / 100): exceeding it takes `K` tenants that each carry about 1/K of it. A single-tenant installation
  (`K` = 1) behaves as before (strictly above the threshold);
* every alert status counts, `false_positive` included: an analyst closing a new rule's hits as false positives is
  exactly the signal the gate and the rollback exist for, and leaving them out would let a tenant hide (or, closing
  them, unblock) a bad rule's hits;
* the request and the audit keep, per rule, `devices` (raw), `weighted` and `tenants`.

### 5.2 Paused track, then a platform administrator decides

The job never withdraws a pack or suppresses a rule platform-wide by itself. When N has an offending rule it opens
a `content_rollback_request` (migration 0040; audited `av_content.rollback_requested`, logged as a warning
`content.rollback_requested`) and the slot's **track is paused**: no ring receives N or a newer pack of the slot
(the first ring stops following the newest pack, the gate shows `rollback_pending`, a promotion is refused even with
`force`). Rings that already have N keep it.

Plataforma › Anéis de conteúdo AV lists the requests (`GET /api/content/rollbacks`, platform administrators):

| Action | API | Effect |
|---|---|---|
| Confirm | `POST /api/content/rollbacks/{id}/confirm` `{"reason": ""}` | N is withdrawn (every ring falls back to N-1, its file deleted after the commit), each offending `rule_id` becomes a platform-wide `av_suppression` entry with `source = auto_rollback`, the pack id and the administrator, every device is recompiled, the catalogs are refreshed; audited `av_content.auto_rollback` (actor: the administrator) |
| Dismiss | `POST /api/content/rollbacks/{id}/dismiss` `{"reason": "..."}` (required) | the track resumes; nothing is suppressed; audited `av_content.rollback_dismissed` |

A decided request is never reopened for the same pack (409 on a second decision).

Limits, stated plainly:

* hosts that already installed N keep N (anti-rollback); after a confirmation what they stop doing is detecting the
  offending rules;
* between the signal and the decision the hosts of the first rings keep running N: the pause only stops it from
  spreading. Watch the warning `content.rollback_requested`;
* a real outbreak caught by a brand-new rule looks the same as a false positive: that is what the decision is for;
* only alerts carrying `rule_id` (detection origin, §7.6 of the agent contract) count; the hashes family is not
  rolled back by the job (use the kill-switch).

## 6. Runbook (platform side)

* **False positive reported** (SLA: suppression within 4 h): find the alert's `rule_id` (alert details, origin) →
  Reputação de arquivos › Supressão → add the rule (tenant, or "Todos os tenants" as platform administrator) →
  check `devices_changed` and, on a host, the next policy revision. Then open the content fix (the next pack).
* **Bad pack in the canary ring**: Plataforma › Anéis de conteúdo AV › Recuar on the following rings, Retirar the pack
  in Atualização automática if no ring should keep it.
* **Rollback requested** (`content.rollback_requested`): Plataforma › Anéis de conteúdo AV › the pending request;
  check the offending rule's alerts across tenants. False positive: Confirmar rollback, then publish a fixed pack with
  a higher sequence. Outbreak: Descartar, with the reason. Until then the slot's track stays paused.
* **Undo a step back**: Soltar (unpin); progression resumes on the next refresh.
