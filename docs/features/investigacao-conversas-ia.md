# Investigação de conversas com IA: contrato da plataforma

O que o usuário perguntou, o que a IA respondeu e a cadeia de chamadas de ferramenta (quem chamou quem, quando, com
que argumentos e com que resultado), ligados à árvore de processos, aos arquivos e à rede. Vale para os agentes de
código e os assistentes no endpoint (relatados pelo agente) e para os apps de IA web (relatados pela extensão
gerenciada da fase 4A).

Módulos: `backend/openedr/ai_conversations.py` (esquema, ingestão, leituras, acesso ao conteúdo),
`backend/openedr/ai_conversation_policy.py` (seção `governance.conversation_capture`, pura), `backend/openedr/api/routes_ai_conversations.py`
(API), `backend/openedr/gateway/feeds.py` e `gateway/browser_events.py` (ingestão), migrações `0086` (PostgreSQL) e
`0025` (data lake). Console: *Governança de IA → Sessões de IA* (`web/src/pages/ai/ConversationsPage.tsx`).

## 0. Decisão do dono (20/12/2026)

A captura do conteúdo é essencial para investigar e para entender o que as pessoas fazem com IA. Ela substitui o "só
metadados, nunca conteúdo bruto" das fases 3A e 4A **para este canal**: as decisões da 4A (`browser_data_events`) e o
registro do broker da 3A (`ev_ai_tool_calls`) continuam sem conteúdo. O conteúdo tem um canal, um armazenamento, uma
permissão e uma trilha de acesso próprios:

| Regra | Como a plataforma cumpre |
|---|---|
| Controle por política assinada | seção `governance.conversation_capture` do documento `app_control` (§5, a do agente), ligada por padrão (`full`), reduzida por grupo (plataforma) ou por exclusão (usuário, cliente, diretório) |
| Segredos sempre mascarados | o produtor mascara antes de enviar (agente e extensão); a plataforma confere de novo na ingestão (§2.4) |
| Permissão própria | `ai_content:view`, concedida por usuário por um administrador, com validade (§4.1) |
| Auditoria de acesso | justificativa obrigatória para abrir, buscar ou exportar conteúdo; cada leitura entra na trilha de auditoria encadeada (§4.2) |
| Retenção e LGPD | TTL por linha com a retenção da organização, exclusão por titular, guia em `docs/guias/lgpd-conversas-ia.md` (§6) |
| Armazenamento separado | banco ClickHouse `<db>_conversas`, fora de `events` e de qualquer visão de caça (§3) |

## 1. Evento `ai_conversation_event`

O esquema **é o do agente**: contrato `docs/contratos/conversas-ia.md` §2 do segark-edr-agent (esquema v1, branch
`feat/governanca-ia-conversas`, PR #277 do agente; alinhado em 21/12/2026). A plataforma segue o agente nos nomes, nos
tipos e nas regras; o que é só da plataforma está marcado. Um evento é uma mensagem de um papel numa sessão.

| Campo | Tipo | Regra |
|---|---|---|
| `v` | int | versão do esquema: `1` (outra versão recusa o evento) |
| `event_id` | 32 hex | `sha256(source ␟ client ␟ session_id ␟ chave)[:32]`, a chave sendo o id nativo estável (`msg:<uuid>#<bloco>`, `tool:<id>`…). Deduplica reenvios |
| `ts`, `observed_at` | ms Unix | o instante do cliente e o da observação pelo agente (`agent_observed_at`) |
| `client`, `client_version` | token, texto ≤ 64 | `claude_code`, `codex`, `gemini_cli`, `qwen_code`, `copilot_cli`, `copilot_vscode`, `cline`, `roo_code`, `continue`, `mcp_gateway`… (lista e grau de conferência no contrato do agente, `conversas-ia.md` §0) |
| `source` | enum | `transcript`, `hook`, `gateway` (o agente); `extension` só pelo lote da extensão (§1.2) |
| `user` | objeto `{id, name}` | uid (Linux) ou SID (Windows) e o nome. A plataforma guarda `user` (o nome) e `user_id` |
| `host` | texto ≤ 253 | nome do host |
| `instance` | `kboot8:pid:ticks` | instância do agente de IA (2B); vazia se desconhecida |
| `process_guid` | guid | o processo que produziu o evento (o gateway nos eventos do gateway; senão a instância) |
| `correlation_confidence`, `correlation_reason` | enum, token | `high` (`peer_cred`: processo do gancho ou do gateway), `medium` (sessão casada pelo transcript), `low` (`file_owner`: só o dono do arquivo); a extensão grava `none` |
| `session_id` | id ≤ 256, opcional | sessão do cliente. Sem ela, a plataforma agrupa por `~<source>:<instância, guid ou cliente>` |
| `turn_id`, `parent_id` | 32 hex | o `event_id` do prompt que abriu o turno; o `event_id` de quem originou (resposta → prompt, chamada → resposta, resultado → chamada) |
| `seq` | inteiro ≥ 0 | ordem no arquivo (`offset × 256 + bloco`) ou na fonte |
| `role` | enum | `user`, `assistant`, `tool_call`, `tool_result`, `system`, `subagent` |
| `content_kind`, `native_id`, `agent_id` | token, id, id | `thinking`/`summary`/`text`/`tool_use`…; id nativo da mensagem; id do subagente |
| `tool_name`, `tool_call_id`, `mcp_server`, `tool_identity` | texto/id | `tool_call`/`tool_result` levam ao menos um vínculo (`tool_call_id`, `governance_call_id` ou `tool_name`): o gancho sem id do JSON-RPC não tem `tool_call_id` |
| `decision` | `decisão[:estado]` | decisão da governança e o estado do encaminhamento (`allow:audited`, `deny:refused`…). No `tool_result` do gateway vem só o estado final (`completed`, `failed`…). A plataforma guarda `decision` (`allow`, `audit`, `ask`, `deny`, `would_ask`, `would_deny` ou vazio) e `decision_state` |
| `governance_call_id`, `is_error` | id, bool | a chamada no registro do broker; o resultado de ferramenta que é erro |
| `content` | texto | **mascarado** pelo agente (`[REDACTED:<tipo>]`) e limitado a `max_content_bytes` da política (até 1 MiB). Ausente em `capture_mode = metadata` |
| `content_len_original`, `content_sha256` | inteiro, 64 hex | do texto **original**, antes da máscara e do corte (o hash é uma impressão; o original nunca sai do host) |
| `truncated`, `redactions` | bool, `[{kind, count}]` | o corte no limite; o que o produtor mascarou |
| `signals` | `[{kind, count}]`, opcional | possível injeção de instrução no resultado de ferramenta: `kind` `injection_[a-z0-9_]{1,30}`, até 16, `count` de 1 a 1 000. Nunca o trecho. Agente antigo não manda; outro prefixo recusa o evento |
| `model`, `tokens` | texto, `{input, output, cache_read, cache_creation, reasoning}` | quando o cliente diz |
| `cwd` | texto ≤ 4096 | conforme a regra `cwd` da política (`~/…` por padrão) |
| `capture_mode`, `capture_policy_rev` | `full`/`metadata`, token | o modo aplicado e a revisão da política |
| `dropped_before` | inteiro | eventos que o produtor perdeu antes deste |

**Integridade.** Como o hash e o tamanho são do original, a plataforma só os confere quando o conteúdo **é** o
original (`truncated = false` e `redactions` vazio): aí `sha256(content) == content_sha256` e o tamanho batem, ou o
evento é recusado.

### 1.1 Do agente: feed durável `ai_conversation_event`

O agente lê os spools locais (o coletor de transcripts e o broker dos ganchos e do gateway) e enfileira cada evento
como uma linha do feed durável `ai_conversation_event` (no Windows, `UplinkMsg::DurableFeedBatch`, o caminho do FIM);
o cursor do spool só anda depois do WAL da fila (`ensure_durable`/`Committed`). Chega ao gateway no lote de
telemetria de sempre (`POST /devices/{id}/feeds/scheduled_query`, `{batchId, items: [{query, timestamp, columns}]}`)
com `query = "ai_conversation_event"` e **cada campo como texto** (`to_columns` do agente: objeto e vetor em JSON,
booleano `true`/`false`, nulo omitido). O gateway **desvia** esses itens antes de `events`: nada do conteúdo entra no
data lake genérico nem no `_invalid` (o item recusado vira só a contagem `invalid` do lote, sem o texto). A coluna
`content` desse feed aceita até 1 MiB + 64 KiB (o teto da política mais a folga da máscara); as demais colunas
seguem o teto de sempre. O teste `test_real_rows_produced_by_the_agent_are_accepted` manda as linhas que o coletor
do agente Windows produziu no laboratório (fixture `backend/tests/fixtures/agent/conversation_events_windows.jsonl`), e
`test_real_linux_feed_rows_from_the_agent_bench_are_accepted`, as 80 linhas que o agente Linux enfileirou no cenário j
da bancada (`conversation_events_linux_bancada_j.jsonl`).

### 1.2 Da extensão: `kind: "conversation"` no lote da 4A

O mesmo `POST /api/ext/browser/events` (token de ingestão da organização, CORS só do id da extensão, teto do corpo
de 256 KiB, no máximo 200 eventos) aceita um terceiro tipo de evento:

```json
{"kind": "conversation", "id": "<64 hex>", "at": 1766300000000,
 "app": {"id": "chatgpt", "category": "ai_chat"}, "host": "chat.exemplo.com",
 "account": {"kind": "corporate", "domain": "empresa.com.br"},
 "session": "<uuid da conversa na aba>", "turn": "<uuid>", "seq": 0, "role": "user",
 "capture": "full", "content": "texto já mascarado", "contentLenOriginal": 120,
 "contentSha256": "<64 hex>", "truncated": false,
 "redactions": [{"kind": "aws_key", "count": 1}], "stream": "complete",
 "captureRev": "2026-12-20.1", "droppedBefore": 0}
```

`role` só `user` ou `assistant`; `stream` (`complete`, `partial`, `unobserved`) diz se a resposta em fluxo terminou de
ser observada. `capture = metadata` não leva `content`. A plataforma converte para o evento do §1 com
`source = extension`, `client = <app.id>` (o id do catálogo já termina em `_web`; um app próprio ganha o sufixo),
`user` = o tipo da conta, `device_id = <dispositivo do deviceRef>` ou `browser:<installId>`. A extensão mascara com o
rótulo `[SEGREDO-<tipo>]`; o agente, com `[REDACTED:<tipo>]`; a plataforma, com `[<TIPO>]`. A segunda máscara
reconhece os três rótulos e nunca os mascara de novo. O `contentSha256` da extensão é do texto mascarado antes do corte
(o original nunca sai do content script); a plataforma só o confere quando não há máscara nem corte, como no agente.

## 2. Ingestão

1. **Validação estrita** (`ai_conversations.parse_agent_row`, `parse_extension_event`): campo desconhecido,
   enumeração fora da tabela, texto com caractere de controle (exceto `\n`, `\r`, `\t` no conteúdo), tamanho acima do
   teto ou hash que não bate recusam o evento (o lote da extensão inteiro, como na 4A; no feed do agente, só o item).
2. **Deduplicação.** Chave de armazenamento `sha256(tenant|device|event_id)`; tabela `ReplacingMergeTree` com a chave
   de ordenação `(tenant_id, session_key, event_id)`, sem o horário, e token de deduplicação do insert por lote. O mesmo
   evento reenviado colapsa, mesmo com outro `ts`.
3. **Limite.** `content` até 1 MiB + 64 KiB no feed do agente (o produtor corta em `max_content_bytes`, até 1 MiB) e
   65 536 bytes UTF-8 na extensão; lote da extensão até 256 KiB.
4. **Segunda máscara.** A plataforma passa o conteúdo pelos mesmos detectores de segredo (chaves de nuvem, tokens de
   API, JWT, chave privada PEM, senha em URL e em atribuição, string de conexão). O que escapou do produtor é
   mascarado aqui, contado em `redactions` como `platform_<tipo>` e marca `late_mask = 1` (sinal de risco: o produtor
   falhou). O `content_sha256` fica como veio (o do original). Nos argumentos de ferramenta em JSON, a máscara entra em
   cada valor (o JSON continua válido, e a chave diz que o valor é segredo), em vez de olhar o texto serializado:
   `{"command":"export DB_PASSWORD=\"…\""}`, `DB_SENHA=…`, `senha: …` e `mysql -p…` são mascarados. O algoritmo
   (`openedr/ai_secret_mask.py`) é o do agente e passa nos mesmos vetores
   (`tests/fixtures/ai_mask_vectors.json`). Mascarar o que já foi mascarado não muda nada.
5. **Classificadores.** Os classificadores de dados sensíveis da 4A (CPF, CNPJ, cartão, e-mail, telefone) rodam sobre
   o conteúdo já mascarado e guardam só a contagem por tipo (`detections`), para o painel de risco. O texto não muda.
   Os `signals` do agente ficam no mesmo mapa, com o prefixo `injection_` (sem migração), e saem separados na API
   (`injection`): não contam como dado sensível.
6. **Política.** O evento leva `capture_policy_rev`; a plataforma não reaplica a política (o produtor decide), mas
   o modo `metadata` nunca grava conteúdo: um evento `capture_mode = metadata` com `content` é recusado.

## 3. Armazenamento (data lake `0025`)

Banco próprio `<db>_conversas`, tabela `ai_conversation_events`:

- **Separado.** Nunca passa por `events` nem por visão materializada; não está em `<db>_hunt` (a caça SQL não o
  alcança) nem no `search` genérico. O gateway (`<db>_ingest`) só tem `INSERT` e `ALTER DELETE` nessa tabela; o
  leitor por organização lê com a política de linha do tenant. A API só devolve `content` pelo portão do §4.
- **Compressão.** `content` com `CODEC(ZSTD(3))`; colunas de baixa cardinalidade em `LowCardinality`.
- **Busca no conteúdo.** Índice `ngrambf_v1(3, 131072, 2, 0)` sobre `lower(content)` com `index_granularity = 2048`.
  Escolha: investigação procura fragmentos (`/etc/shado`, `AKIA`, parte de comando, identificador de código), que um
  `tokenbf_v1` não acha porque só indexa palavras inteiras; 3-gramas aceitam termos de 3 caracteres. O grânulo menor
  mantém o filtro de Bloom útil com textos de ~2 KB (com 8 192 linhas por grânulo ele saturaria). O índice só
  descarta grânulos; a consulta confirma com `positionCaseInsensitiveUTF8`. O índice invertido (`full_text`) ainda é
  experimental no 24.3.
- **TTL por organização.** Cada linha leva `retention_days` (da configuração da organização no momento da ingestão,
  padrão 90, de 7 a 730) e `TTL observed_at + toIntervalDay(retention_days)`. Reduzir a retenção agenda um trabalho
  que reescreve `retention_days` das linhas da organização e apaga o que já passou do novo prazo; aumentar vale para as
  linhas novas.

## 4. Acesso ao conteúdo

### 4.1 Permissão `ai_content:view`

Os metadados (lista, linha do tempo, árvore, hashes, contagens de máscara, sinais de risco) seguem o papel
**analista**. O conteúdo exige a permissão `ai_content:view`, que **nenhum papel tem por padrão** (nem o
administrador): um administrador a concede a um usuário (`POST /api/ai/conversations/grants`, motivo obrigatório,
validade opcional de até 365 dias) e a revoga. Conceder a si mesmo é permitido e fica na trilha. Conta de serviço
(API v1) nunca recebe conteúdo.

### 4.2 Justificativa e trilha

Abrir o conteúdo de uma sessão, buscar no conteúdo ou exportar com conteúdo pede uma **justificativa** (10 a 500
caracteres). Decisão: a justificativa é curta e por sessão (não por mensagem), e vale 30 minutos para aquela sessão
e aquele usuário (`ai_content_access`). Cada leitura com conteúdo grava `ai_content.view` na trilha de auditoria
encadeada (quem, quando, sessão, justificativa, quantos eventos); a busca grava `ai_content.search` com o termo; a
exportação, `ai_content.export`. Sem a permissão, a API responde os metadados com `content: null` e
`content_state: "restricted"`; a busca e a exportação com conteúdo respondem 403 `ai_content_forbidden`.

### 4.3 API (`/api/ai/conversations`)

| Rota | Papel | O quê |
|---|---|---|
| `GET /sessions` | analista | sessões: `days` (1–90), `user`, `host`, `device_id`, `client`, `project`, `tool`, `source`, `risk` (`sensitive`, `destructive`, `denied`, `injection_signals`, `late_mask`, `loss`), `limit`, `cursor`. Toda página traz `total` (do filtro inteiro) e `counts` por sinal (do filtro sem o `risk`); os dois vêm `null` com `available: false` |
| `GET /sessions/{key}` | analista | resumo, eventos (linha do tempo), sinais de risco; `access=<id>` traz o conteúdo (auditado); sem `access`, `content.access` indica o acesso vigente do usuário para a tela reler, sem conteúdo |
| `GET /sessions/{key}/tree` | analista | árvore: agente → chamada → subagente → processo filho → arquivo/rede, com a confiança de cada vínculo |
| `POST /access` | `ai_content:view` | `{session_key, justification}` → `{id, expires_at}` |
| `POST /search` | `ai_content:view` | `{q, justification, days, ...filtros}` → trechos mascarados |
| `GET /pivot` | analista | `alert_id`, ou `device_id` + `instance` (2B), ou `device_id` + `process_guid`, ou `identity_kind` + `identity_id` (3B) |
| `POST /sessions/{key}/case` | analista | junta a sessão a um caso: metadados e hashes, **nunca** o conteúdo |
| `POST /sessions/{key}/export` | analista; conteúdo exige `ai_content:view` | JSON da sessão; `include_content` com justificativa |
| `GET/POST /grants`, `POST /grants/{id}/revoke` | administrador | concessões |
| `GET /accesses` | administrador | quem abriu o quê, quando e por quê |
| `GET/PATCH /settings` | analista / administrador | retenção da organização |
| `GET/POST /erasures` | administrador | exclusão por titular (usuário do SO ou conta) |
| `GET /capture` | analista | a seção `governance.conversation_capture` vigente, as reduções por grupo, o efetivo por grupo e **onde a escolha vale**: `hosts` por estado (`applying`, `waiting`, `unsupported`, `no_capture`), `unsupported_hosts` (até 50) e `windows_hosts {total, honoring, not_honoring}` |

## 5. Política `governance.conversation_capture`

A seção **é a do agente** (contrato do agente `docs/contratos/conversas-ia.md` §4, `ConversationCapture::from_value`),
dentro de `governance` da política `app_control` v2/v3 assinada. A plataforma valida com o mesmo esquema (porte fiel em
`ai_conversation_policy.validate`, `deny_unknown_fields`):

```json
"governance": {
  "conversation_capture": {
    "mode": "full",
    "max_content_bytes": 65536,
    "clients": ["claude_code", "codex"],
    "sources": ["transcript", "hook", "gateway", "extension"],
    "cwd": "home_relative",
    "backfill_hours": 24,
    "exclusions": [
      {"id": "u-diretoria", "mode": "off", "users": ["maria.souza", "S-1-5-21-1-2-3-1001"]},
      {"id": "clientes", "mode": "metadata", "cwd_prefixes": ["/srv/clientes"]}
    ]
  }
},
"conversation_capture_groups": [{"id": "grupo-juridico", "group": "Jurídico", "mode": "metadata"}]
```

- `mode` (obrigatório): `full` (conteúdo mascarado e limitado), `metadata` (só metadados, hashes e contagens), `off`.
- `max_content_bytes`: 1 024 a 1 048 576, padrão 65 536. `cwd`: `full`, `home_relative` (padrão), `hash`, `omit`.
  `backfill_hours`: até 720, padrão 24. `clients` (1 a 64) e `sources` (subconjunto de `transcript`, `hook`,
  `gateway`, `extension`): ausentes = todos.
- `exclusions` (até 256): `{id, mode: off|metadata, users, clients, cwd_prefixes}`, ao menos um seletor; só reduzem.
- Sem a seção (ou `null`): o padrão do agente, `full` com 65 536 bytes.
- **Só da plataforma:** `conversation_capture_groups` (no topo do documento, até 256) reduz por grupo de dispositivos
  (`off` ou `metadata`). Sai do chunk: o compilador aplica a redução do grupo do dispositivo ao `mode` antes de
  entregar, e o efetivo é o mais restritivo entre a organização, o grupo e as exclusões.

**Entrega ao agente.** Só a quem anuncia `<policy aiConversationCapture="1">` (as fontes em
`aiConversationSources="transcript,hook,gateway"`) e com `OPENEDR_CONVERSATION_CAPTURE_SIGNED=true` (padrão; o
interruptor de emergência). Aos demais, `governance` sai sem a seção: o esquema estrito de um agente anterior
recusaria a política inteira. O assinador valida o chunk com o parser vendorizado do agente
(`signer/vendor`, commit final do agente da PR #277): o teste do assinador
`app_control_with_conversation_capture_is_signed_verified_and_read_like_the_agent` assina e verifica o chunk que o
compilador produz (`test_signed_policy_with_the_section_is_the_one_the_signer_proves` confere os bytes).

**Agente do Windows.** Ele não aplica a política `app_control`, mas lê dela a captura: anuncia
`<policy aiConversationPolicy="1">` sem `appControlPolicyVersions` e recebe um `app_control` reduzido, só com a captura
já resolvida para o host (organização, grupo e exclusões), assinado pelo caminho de sempre. Nada nele bloqueia.

- Quem nunca recebeu a política não captura: espera. Enquanto o manifesto não está assinado, o gateway responde
  `503 policy_pending` em vez de "nada mudou". No Linux é igual até a primeira captura do host ser assinada.
- O agente que também anuncia `appControlNative="1"` recebe o documento inteiro, com a mesma captura dentro
  (`docs/features/governanca-ativa-ia.md` §2.3).
- O agente do Windows anterior a esse anúncio captura no padrão, `full`, mesmo com a organização em `off`. A console
  conta esses hosts (`unsupported`) e não afirma que a escolha vale neles.

**Entrega à extensão.** O artefato de gestão (`POST /api/ai/browser/artifact`, campo `group` opcional) injeta na
política gerenciada o canal próprio da 4A, `conversationCapture: {"mode", "maxContentBytes", "rev", "accounts":
[{"sha256", "mode"}]}`, com os **mesmos modos** (`full`, `metadata`, `off`) resolvidos para o grupo:
`maxContentBytes` é o da seção limitado a 65 536; as exclusões por usuário com e-mail viram o SHA-256 do e-mail em
minúsculas; sem `extension` em `sources`, o modo é `off`. A extensão sem a seção não captura conteúdo (política da 4A).

**Exclusão por usuário e conta que o navegador não conhece.** Quem não se sabe quem é pode ser quem foi excluído, então
não há conteúdo capturado nesse caso, só metadado. A regra vale nos dois lados:

- na plataforma, o modo cai para `metadata` para todos quando a exclusão só por usuário traz alguém sem e-mail (login,
  uid, SID: o navegador não tem como reconhecê-lo) ou quando nenhum app da política lê a conta (`accountSelector` num
  app próprio em que a extensão roda; os apps do catálogo ainda não têm). Isso protege também a extensão 0.6.0;
- na extensão 0.7.0, com `accounts` na política, cada evento sem o e-mail da conta vai como `metadata`.

Uma exclusão com `clients` ou `cwd_prefixes` continua fora do navegador.

## 6. Retenção e LGPD

- Retenção da organização: `PATCH /settings {retention_days}` (administrador, auditado).
- Exclusão por titular: `POST /erasures {subject, reason}` apaga do armazenamento de conteúdo todos os eventos do
  usuário (do SO ou da conta) na organização. O gateway executa (`ALTER TABLE … DELETE`, síncrono) e o estado vai a
  `done`; cada etapa fica na trilha. Para o futuro, ponha o usuário em `off` na política.
- Guia: `docs/guias/lgpd-conversas-ia.md` (aviso aos colaboradores, base legal, RIPD, direitos do titular).

## 7. Sinais de risco

| Sinal | Regra |
|---|---|
| `sensitive` | alguma máscara (`redactions`) ou dado sensível (`detections`) na sessão |
| `destructive` | chamada a ferramenta destrutiva (classe `destructive` da política, ou `rm -rf`, `git push --force`, `DROP TABLE`, `terraform destroy`… no argumento visível ao produtor: o detector roda na plataforma só sobre o conteúdo mascarado) |
| `denied` | chamada com decisão `deny`, `would_deny` ou `ask` sem aprovação |
| `injection_signals` | o agente viu, no resultado de uma ferramenta, texto que parece dar ordens à IA (`signals`). É indício, não prova: o detector erra para os dois lados e não bloqueia nada |
| `late_mask` | a plataforma teve de mascarar o que o produtor deixou passar |
| `loss` | `dropped_before > 0`, `truncated` ou resposta em fluxo `partial`/`unobserved` |

## 8. Limites

- Resposta em fluxo no navegador: a extensão grava a resposta quando o fluxo para (sem mutação por 1,5 s) ou no
  teto; uma aba fechada no meio deixa `stream: partial`.
- Apps web sem seletores no catálogo não têm captura de conteúdo (só as decisões da 4A).
- O vínculo chamada → processo filho é por janela de tempo e ascendência (`time_window`) quando o produtor não
  manda o `process_guid` do filho.
- A lista de sessões agrega na consulta (sem tabela de resumo): acima de ~10⁷ eventos por organização na janela,
  uma visão de resumo entra.

## 9. Remascaramento do que já foi guardado (proposta, não executada)

As duas máscaras melhoraram em 22/12/2026. Os eventos guardados antes podem ter, dentro do JSON de argumentos, um
segredo que a máscara anterior não via. Eles vencem com a retenção (90 dias por padrão); enquanto isso, só quem tem
`ai_content:view` os lê. Esta rotina os corrige. **Ela não existe ainda e nada foi executado**: precisa da aprovação do
dono, porque reescreve prova guardada.

1. **Ensaio primeiro.** Por organização e por partição, só leitura: passa a máscara atual no conteúdo e relata quantos
   eventos mudariam, por tipo. Nunca imprime conteúdo, nem em log.
2. **Lotes por chave.** Percorre `(session_key, event_id)` em ordem, com cursor salvo por organização, até 1 000 eventos
   ou 16 MiB por lote e uma pausa entre lotes. Uma parada retoma do cursor.
3. **Escrita.** Para cada evento que muda, insere a mesma chave de ordenação com o texto mascarado e `received_at` novo:
   o `ReplacingMergeTree` fica com a versão nova. `content_sha256` e o tamanho continuam os do original. As contagens
   novas entram como `platform_<tipo>`, com `late_mask = 1`. A retenção da linha não muda.
4. **Idempotência.** Mascarar de novo não muda o texto; repetir o lote não escreve nada.
5. **Apagar a versão antiga.** A leitura já ignora a linha substituída, mas ela continua no disco até a fusão. No fim de
   cada partição, `OPTIMIZE … FINAL` força a fusão. Rodar fora do horário de pico, com espaço livre para reescrever a
   maior partição.
6. **Conferência.** Repetir o ensaio: tem de dar zero. Registrar na auditoria quem rodou, quando, a organização e as
   contagens.
7. **O que não alcança.** Backups anteriores e exportações já feitas guardam o texto antigo: trate-os pela retenção
   deles. Um segredo que apareceu numa conversa deve ser **trocado**, qualquer que seja a máscara.

A volta não é possível depois do passo 5 (o texto antigo deixa de existir, que é o objetivo). Por isso o ensaio e a
aprovação vêm antes.
