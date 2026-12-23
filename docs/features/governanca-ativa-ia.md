# Governança ativa de IA (fase 3A): entrega da política v2, pacote e data lake

Complementa o contrato do agente `docs/contratos/governanca-ativa.md` (segark-edr-agent, branch
`feat/governanca-ia-3a`, commit `f8f8f0e`, PR #270 do agente, ainda fora da `main` dele) e a descrição do módulo em
`backend/openedr/ai_governance.py`. Aqui fica o que a plataforma faz para a política de controle de aplicativos chegar
assinada aos hosts, o que o pacote de telemetria leva e onde os eventos ficam no data lake.

## 1. Política v2 assinada até o host

- **Quem recebe o quê.** O agente anuncia em `status_snapshot.policy` os tipos de chunk (`chunkKinds`, com
  `app_control`) e as versões do documento (`appControlPolicyVersions="1,2"`). O compilador
  (`backend/openedr/policy/compiler.py`, `_app_control_ref`) põe no manifesto do dispositivo:
  - a **v2** (v1 + bloco `governance`) para quem anuncia `2`;
  - a **projeção v1** (sem `governance`) para quem anuncia só `1`;
  - **nada** para quem não anuncia o tipo `app_control`, ou anuncia um valor inválido (lista acima de 64 caracteres,
    versão fora de {1, 2}).

  O documento é revalidado pelo esquema estrito (`ai_governance_policy.validate`) antes de ir para o CAS; um
  documento inválido nunca é enviado e fica um aviso no log.
- **Recompilação.** Salvar uma revisão recompila o cliente inteiro (`compile_tenant`; a auditoria registra
  `manifests_queued`). O gateway recompila o dispositivo quando o anúncio muda (`compile_inputs`: tipos, formato do
  pacote, versões do `app_control` e portas do pacote).
- **Assinador.** `signer/src/policy.rs` aceita `ChunkKind::AppControl` (o último dos 22 tipos, na ordem do agente) e
  valida o conteúdo com o parser do próprio agente (`AppControlPolicy::parse_with_governance`, cópia em
  `signer/vendor/crates/core/46_app_control`, conferida por `signer/vendor/check.sh`). Depois de assinar, confere o
  documento com `verify_document`.
- **Estado por host na console** (`GET /api/ai/governance/policy`, campo `delivery`; aba *Política* da governança
  ativa). Para cada host: o anúncio, se o chunk é anunciado, a versão enviada (`sent{version,rev,sha256}`), o
  manifesto (`status`, `rev`, `signed_at`, `error`) e a revisão aplicada (`applied_rev`). Estados:

  | Estado | Quando |
  |---|---|
  | `no_policy` | nenhuma revisão salva ainda |
  | `not_announced` | o agente não conhece o chunk `app_control`: nada vai |
  | `failed` | o assinador recusou o manifesto (`error`) |
  | `outdated` | o manifesto ainda leva outra revisão (recompilação pendente) |
  | `signing` | no manifesto, esperando o assinador |
  | `waiting_agent` | assinado; o agente ainda não aplicou essa revisão |
  | `applied` | o agente aplicou a revisão assinada que leva o chunk (`revApplied`) |

- **Testes.**
  - `backend/tests/test_ai_governance_delivery.py`: v2 e v1 por anúncio (N e N−1), estados, recompilação, documento
    inválido nunca enviado.
  - `test_the_real_signer_signs_the_v2_and_the_v1_projection`: com `OPENEDR_SIGNER_BIN`, o assinador real assina os
    dois manifestos, e a assinatura Ed25519 é verificada em Python sobre os bytes de assinatura.
  - `signer/tests/policy.rs::app_control_v1_v2_and_v3_are_validated_with_the_agent_parser_signed_last_and_verified`.

## 2. Pacote padrão e consultas com porta

`backend/openedr/data/agent_default_pack.json` é a cópia byte a byte do `default-pack.json` do agente em `f8f8f0e`.
São 114 consultas, 4 delas novas:

| Consulta | Intervalo | Tabela | Porta |
|---|---|---|---|
| `linux/exec_ai_tool_calls` | 60 s | `ai_tool_calls` | `aiGovernance>=1` |
| `linux/inv_ai_governance_coverage` | 3600 s | `ai_governance_coverage` | `aiGovernance>=1` |
| `linux/inv_ai_asset_changes` | do pacote | `ai_asset_changes` | `aiInstanceContainment>=1` |
| `linux/inv_ai_inventory_health` | do pacote | `ai_inventory_health` | `aiInstanceContainment>=1` |

Um `telemetry_pack` **substitui** o pacote do agente, e o agente recusa a política inteira se uma SQL nomeia uma
tabela que ele não tem. Por isso as consultas que leem as 11 tabelas de IA têm porta por dispositivo
(`openedr/policy/pack.py`, `pack_gates`/`query_gates`):

- as do pacote e as próprias do cliente;
- quem não anuncia a capacidade recebe o pacote sem elas;
- o pacote de um agente antigo fica com os mesmos bytes de antes (`test_an_older_agent_keeps_the_same_pack_bytes`).

`livequery_tables.json` foi regenerado com `agent_commit = f8f8f0e` e, na integração das fases 4A, 4B e 5, com
`agent_commit = 6f628c7` (branch `feat/governanca-ia-integracao` do agente) e, com as conversas e a 2W, com
`agent_commit = c0c0287` (branch `feat/governanca-ia-conversas`, PR #277 do agente). Do mesmo commit vêm o pacote padrão
(`data/agent_default_pack.json`, 115 consultas, com as colunas da fase 5 em `inv_ai_asset_changes` e
`exec_ai_tool_calls`) e a cópia do signer.

**Quando a PR #270 do agente entrar na `main` dele:**

1. revendorizar o pacote da `main`;
2. regenerar o catálogo com o commit de merge:

   ```sh
   backend/.venv/bin/python scripts/live_discover/gen_tables.py --agent <agente>/crates/linux --commit <merge>
   ```

3. reconstruir a biblioteca do Live Discover (`scripts/live_discover/build_library.py`);
4. atualizar `agent_commit` em `tests/test_policies.py`;
5. revendorizar no signer a cópia do `sensor_wire` e do `app_control` (`signer/vendor/VENDORED.md`).

## 2.1 Fila de aprovações e simulador

`GET /api/ai/governance/approvals/pending`: cada chamada retida traz `conversation` (`{session_key, event_id,
has_content}`), o ponto da conversa que a pediu, achado pelo `governance_call_id` no mesmo host e na mesma organização,
ou `null`. **Nenhum valor de argumento** está na
resposta (só `arg_keys` e hashes): quem precisa ver abre a conversa, com a permissão e a justificativa de sempre.
`conversations_available: false` = o armazenamento das conversas não respondeu. A lista vem da que vence antes para a
que vence depois, e `now` é a hora do servidor: o console conta o prazo por ela, não pelo relógio do computador.

Aprovar uma chamada `destructive` exige `note` de 4 caracteres ou mais (422 `note_required`); com quatro olhos, cada
aprovador justifica a sua. A nota vai para a auditoria. Recusar não exige.

O simulador (`POST /api/ai/governance/simulate`) decide como o agente também na linha de comando, no caminho e no
nome reservado `builtin` (contrato do agente `governanca-ativa.md` §4.1 e §4.2): `ls; rm x` casa com a regra de `rm `, e
`unknown_fields` pode trazer `command` ou `resource`. O analisador está em `openedr/ai_command_line.py`, conferido
contra os vetores do agente (`tests/fixtures/ai_governance_command_vectors.json`). O caminho real e os ancestrais do
processo só o host conhece: o simulador não os recebe.

## 3. Data lake

- `0020_ai_tool_calls.sql`: registro das chamadas (`ev_ai_tool_calls`) e cobertura.
- `0021_app_control_av.sql`: as 20 colunas `app_*` do evento `av_events` de kind `app_control` (agentd
  `sensor_alerts.rs`: descoberta, bloqueio, auditoria, decisão, regra, guarda, revisão da política) passam a ser
  tipadas em `ev_av`. Antes ficavam só no mapa bruto de `events`.
  - Enumerações em minúsculas.
  - `app_uid` fica texto: vazio (ausente) não se confunde com `0` (root).
  - Índices em `app_id` e `app_category`.
  - A busca (`search.py`) filtra por elas.
  - O evento `app_control` não vira alerta de malware.
  - Teste: `tests/test_search.py::test_app_control_columns_are_typed_in_ev_av`.
  - Linhas anteriores à migração ficam com as colunas vazias (o mapa bruto continua com tudo).

## 4. Migrações: sem colisão com a `main`

Conferido em 20/12/2026: `origin/main` (`0a7c6bfa`, release 1.6.0) vai até o alembic `0078` e o data lake `0018`.

- A pilha de PRs (#198, #200, #199, #201) usa o alembic `0079`–`0082` e o data lake `0019`–`0020`; esta branch
  acrescenta o data lake `0021`.
- Nenhuma PR aberta usa esses números. Por isso nada foi renumerado, e as PRs de baixo não herdam mudança de número.
- Se outra PR entrar na `main` com um desses números antes desta pilha, quem entrar depois renumera os seus.

## 5. Métricas e alertas

Ver `docs/features/identidade-agentes-ia.md` §9.1 (conectores) e `docs/features/resposta-coordenada-ia.md` §8
(latência da resposta). Alertas no grupo `openedr-ai` de `deploy/observability/prometheus/rules/platform.yml`, com
runbooks em `docs/OPERATIONS.md`.

## 6. Não verificado

- **Agente real.** Um agente real compilado de `f8f8f0e` aplicando a v2 não foi exercitado: a demo usa um
  dispositivo simulado pelo feed do gateway. A validação do conteúdo usa o parser do agente (vendorizado no signer),
  não o agentd rodando.
- **Leitor de tela.** As telas de `web/src/pages/ai/*` passaram por axe e por testes de papel e nome acessível; um
  leitor de tela real (VoiceOver ou NVDA) não foi usado.
