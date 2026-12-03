# Windows Server: integridade de arquivos e do registro (FIM)

Contraparte na plataforma do FIM do agente SEGARK para Windows. O agente registra mudanças em
arquivos, pastas e chaves/valores do registro monitorados, com atribuição quando sabe, grava localmente e envia ao feed `fim_events`; o console mostra
os registros por dispositivo e o administrador gerencia o conjunto monitorado por política assinada.

## 1. Tipo de política `file_integrity` → chunk `fim`

- **Conteúdo:** `{"fim": {v, enabled, default_rules, include[], exclude[], limits}}`, guardado com
  todos os campos explícitos (cada regra: `kind` file|registry, `path`, `recursive`, `extensions`,
  `value` — `null` quando não é regra de valor —, `values`, `alert`). Normalizar o que já está guardado
  devolve o mesmo conteúdo (ponto fixo).
- **Recomendado:** `enabled=true` desde a migração 0042 (padrões seguros; antes `false`, como a referência `fim_enabled=0`); `default_rules=true` aplica o
  conjunto padrão embutido no agente (binários e drivers do sistema, BCD, serviços, Run/RunOnce,
  tarefas agendadas, Winlogon/LSA/AppInit/IFEO, hosts, scripts de GPO, raízes do IIS...). Limites:
  `max_events_per_sec` 1..1000 (100), `hash_max_bytes` 0..256 MiB (32 MiB; 0 desliga o hash),
  `store_max_records` 1000..1 000 000 (100 000).
- **Gramática:** espelho linha a linha de `sensor_wire::fim` em `backend/openedr/policy/fim.py`
  (o assinador revalida com o parser Rust vendorizado, que manda). Arquivo: `X:\…`, `%Variável%` da
  máquina (`SystemRoot`, `ProgramData`, `ProgramFiles(x86)`, `PUBLIC`...), `%UserProfile%` (todos os
  perfis); `*`/`?` dentro de um nível; recusados UNC, `/`, `.`/`..`/`**`, nomes 8.3, `%TEMP%`/`%APPDATA%`.
  Registro: `HKLM\…`, `HKU\<SID|.DEFAULT>\…`, `HKCU\…` (todas as hives carregadas), `HKCR\…`; nomes
  literais; uma regra de `value` não é recursiva. Até 1024 inclusões, 256 exclusões, 512 bytes por
  caminho, 256 KiB por chunk. `signer/tests/data/fim_cases.json` é a tabela de casos que o Python
  (`tests/test_fim.py`) e o Rust (`signer/tests/policy.rs`) precisam decidir igual.
- **Sem dupla aprovação:** nenhuma mudança do FIM exige outro administrador (decisão de produto); exclusões e o desligamento das regras padrão ficam no histórico de versões e na auditoria:
  `policy.publish`/`policy.publish_approved` levam em `detail.diff` o que mudou campo a campo (escalares antes/depois;
  listas com as entradas adicionadas e removidas, até 20 de cada, mais as contagens) — vale para todos os tipos.
- **Quem recebe:** só dispositivos `os=windows` com `is_server=true` que anunciam `fim` em
  `chunkKinds` (`compiler.WINDOWS_SERVER_ONLY_KINDS`). Uma estação nunca recebe; nas políticas
  efetivas dela o `fim` não aparece como "não anunciado". Mudar `isServer` no status recompila o
  dispositivo (o gateway compara os kinds enviáveis de antes e depois de aplicar o status).
- **Console:** aba "Integridade de arquivos (FIM)" em Políticas, com o editor de regras (`fim_rules`):
  tipo, caminho, recursivo, extensões ou valor, "só a estrutura das chaves" e alertar (inclusões).

## 2. Feed `fim_events`

- Entra pelo caminho normal de feeds (`POST /devices/{id}/feeds/{feed}`, fila durável do agente,
  prioridade normal) e fica em `events`; a migração ClickHouse `0007_fim_events.sql` cria `ev_fim`
  (tipada, **365 dias** como `ev_secpolicy`, por ser dado de auditoria — a retenção fica assim de
  propósito, maior que os 90 dias de `events`) e o índice IOC (`sha256`, o caminho de arquivos/pastas e o
  processo).
- **Hora do evento:** o agente manda a hora da observação como timestamp do item; `observed_at` (partição,
  TTL, console) é a hora da mudança, `received_at` a da chegada.
- **Idempotência:** o `event_id` de `fim_events` deriva de dispositivo + `record_id` + `observed_ns`
  (`NATURAL_KEYS` em `gateway/feeds.py`): uma linha reenviada pelo agente (timeout depois do commit no WAL)
  colapsa na mesma linha de `ev_fim` (ReplacingMergeTree). A consulta do console não usa `FINAL` (que
  desligaria os índices de salto): deduplica com `LIMIT 1 BY event_id` (a cópia mais nova vence) e filtra o
  caminho com `LIKE` sobre `lowerUTF8(path)`/`lowerUTF8(old_path)`, que têm índice ngram.
- Colunas: `record_id, change, target_kind, path, old_path, value_name, size, sha256, hash_state,
  hash_skip_reason, security_changed, attributes, usn_reasons, value_type, value_size, value_existed,
  value_redacted, source, attribution, attribution_note, pid, process, user, user_sid, rule, rule_origin,
  alert, count, volume, file_id, usn, observed_ns`. `hash_state` inclui `skipped` (com o motivo em
  `hash_skip_reason`: `queue_full`, `backlog`, `budget`, `timeout`, `disabled_by_limit`). **Nenhum hash dos
  dados de valores do registro sai do dispositivo** (privacidade): só tipo, tamanho e `value_existed`;
  `value_redacted` marca nomes de valor com cara de credencial.
- **Atribuição honesta:** o diário USN e as notificações do registro não dizem qual processo mudou.
  Sem dado do driver, o agente manda `attribution=none` e o motivo em `attribution_note`; o console
  mostra "Sem atribuição (...)" e nunca deduz processo ou usuário.
- **Console:** aba "Integridade (FIM)" do dispositivo (só Windows): estado do `<fim>` e as mudanças,
  com filtro por trecho do caminho (inclui o caminho antigo de uma renomeação), tipo de mudança,
  período e "só alertas", paginação por cursor. `GET /api/devices/{id}/fim` exige analista (como as
  demais visões de investigação), é auditado (`search.fim`) e respeita o tenant (404 em outro).
  O feed também aparece na busca do Data Lake (`fim_events`, tabela tipada).

## 3. Estado `<fim>` e saúde

`<fim schema="1" state=… applicable enabled sources volumes fileRules registryRules registryWatches
recorded uploaded pending suppressed dropped rescans truncatedWatches deadWatches pendingWatches
journalErrors unresolved hashSkipped parseErrors uploadPaused truncatedRoots lastEventAt lastError/>` é validado em
`gateway/status_xml.py` (`parse_fim`: tokens e números, o resto vira desconhecido) e vira o check
`fim` de saúde (com gêmeo SQL): `not_applicable`/`disabled`/ausente = desligado; `degraded` ou 10 000
registros pendentes = atenção; `error` = ruim (`lastError=product_type_unknown`: o agente não leu o tipo de
produto e não presume mais estação). **Divergência = atenção** (`fim_policy_not_applied`): servidor
Windows (`isServer=true`) cujo manifesto leva um chunk `fim` com `enabled=true`, mas o agente reporta
`not_applicable`, `disabled` ou nenhum `<fim>`.

## 4. Ordem de implantação

Assinador antes (ou junto) da API: uma API que compila `fim` diante de um assinador antigo faz o
assinador recusar o manifesto inteiro ("unsupported chunk kind") dos servidores Windows que anunciam
o kind. A migração Postgres `0030` só alarga o check do tipo de política; as políticas base do novo
tipo são criadas sob demanda com o conteúdo recomendado (FIM desligado).

### Notas da segunda revisão

- `uploadPaused`: passadas de envio que o agente adiou para proteger a própria fila de telemetria (acima da
  metade, ou outro produtor de alta prioridade sendo recusado); as linhas ficam no armazém local do FIM.
  `truncatedRoots`: raízes cujo percurso bateu no teto de 200 mil entradas. `lastError` pode ser `upload_paused`.
- A expectativa "FIM ligado por política" (`device_health.fim_expected_expr`) junta o manifesto ao chunk pela
  chave primária (`sha256 = (jsonb) #>> '{}'`) e só converte o conteúdo para JSONB dentro de
  `CASE WHEN kind = 'fim'`: um chunk de outro tipo que não é JSON nunca derruba a lista de dispositivos.
- A migração ClickHouse `0007_fim_events.sql` só existe nesta branch (nunca esteve em `main` nem em outra branch
  publicada), por isso foi editada no lugar em vez de ganhar uma `0008`.
