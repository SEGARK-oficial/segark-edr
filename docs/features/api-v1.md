# API v1 para SOAR e integrações

A API v1 (`/api/v1`) é o contrato público da plataforma para SOAR (Shuffle, n8n, Tines, Cortex XSOAR, Splunk SOAR,
TheHive/Cortex, Sentinel), sistemas de chamados e scripts. Ela cobre receber, enriquecer, conter, acompanhar e
sincronizar. O coletor SIEM somente leitura continua em `/api/integrations/v1`
([siem-integration.md](siem-integration.md)).

- **Contrato:** `GET /api/v1/openapi.json` (público, em qualquer ambiente). Descreve só as rotas v1, nunca a API
  interna do console.
- **Compatibilidade:** a v1 só cresce. Campo novo pode entrar; nenhum é removido ou renomeado. Uma mudança
  quebradora vira `/api/v2`, com convivência.

## Autenticação

1. Em **Administração › Integrações**, crie uma conta de serviço com as permissões necessárias. O token
   (`oedrsvc_…`) aparece uma única vez.
2. Envie-o em toda chamada: `Authorization: Bearer oedrsvc_…`.

O token vale só em `/api/v1` e no coletor SIEM. Nas rotas do console ele recebe 401.

Cada conta age por um **usuário-sombra** (mesmo id da conta, papel = `max_role`). Esse usuário não entra no
console, não aparece na lista de usuários nem pode ser responsável por alerta ou caso. Na auditoria, o que ele faz
aparece como `actor_type = service_account`, com o id da conta e `detail.via = "api_v1"`.

### Ciclo do token

| Operação | Como |
|---|---|
| Criar | `POST /api/service-accounts`: escopos, `max_role` (opcional, padrão = o menor papel que os escopos exigem), `device_group_ids`, `action_cap_per_hour`, `ip_allowlist`, `expires_in_days` (1–365) |
| Trocar o segredo | `POST /api/service-accounts/{id}/rotate` com `{"overlap_hours": 24}`: o token anterior continua valendo por esse período (0–168 h; 0 = revoga na hora) |
| Editar | `PATCH /api/service-accounts/{id}`: nome, redes, grupos, limite por hora e uma nova validade. Escopos e papel não mudam; para outro poder, crie outra conta |
| Revogar | `POST /api/service-accounts/{id}/revoke` |
| Último uso | `last_used_at` e `last_used_ip` na listagem (atualizados no máximo uma vez por minuto) |

Toda operação de gestão exige administrador no console e fica na auditoria (`service_account.*`).

## Escopos

| Escopo | Libera | Papel mínimo |
|---|---|---|
| `alerts:read` | `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}` (e o coletor SIEM) | leitor |
| `alerts:write` | `PATCH /api/v1/alerts/{id}`, `POST /api/v1/alerts/{id}/notes`, `POST /api/v1/alerts/bulk` | analista |
| `cases:read` | `GET /api/v1/cases`, `GET /api/v1/cases/{id}`, `GET /api/v1/cases/{id}/notes` | analista |
| `cases:write` | `POST /api/v1/cases`, vincular e desvincular alertas, notas, responsável, prioridade, fechar e reabrir | analista |
| `devices:read` | `GET /api/v1/devices` (filtros `hostname`, `ip`, `user`, `q`, …), `GET /api/v1/devices/{id}` | leitor |
| `actions:read` | `GET /api/v1/actions`, `GET /api/v1/actions/{id}`, `GET /api/v1/actions/{id}/result` | leitor |
| `response:contain` | `Isolation` e `ContainerIsolation` (isolar e liberar) | respondente |
| `response:remediate` | `KillProcess`, `DeleteFile`, `ScanNow`, `ThreatClear`, `QuarantineRestore`, `QuarantineDelete`, `RansomwareRollback`, `RansomwareRelease` | respondente |
| `response:collect` | `UploadFile`, `UploadFolder`, `UploadSafestoreFile`, `CollectDiagnostics`, `LiveQuery` | respondente |
| `events:read` | Coletor SIEM de eventos (lista explícita de fontes) | leitor |

- A conta nunca passa de **respondente**.
- Escopo sem o papel necessário é recusado na criação (400 `invalid_service_role`).
- Ficam fora da v1: `RunCommands`, `UpdateNow`, `DownloadFile`, o terminal remoto e qualquer aprovação.

## Limites da automação

| Limite | Comportamento |
|---|---|
| **Grupos de dispositivos** | Com `device_group_ids`, as ações de resposta só valem em dispositivos desses grupos (403 `device_out_of_scope`). A leitura segue os escopos de leitura. |
| **Dispositivo protegido** | A tag `segark.protected=true` impede que a automação contenha ou remedie o dispositivo (403 `protected_device`). Liberar um isolamento continua permitido. |
| **Limite por hora** | `action_cap_per_hour` (padrão 20; 0 bloqueia) conta contenções e remediações na última hora. Acima dele: 429 `action_cap_reached` com `Retry-After`. |
| **Pausa da automação** | Em Integrações › Pausar a automação (`policy_settings.automation_paused`). Toda escrita das contas de serviço recebe 423 `automation_paused`; a leitura continua. |
| **Segundo administrador** | Se a empresa exige ([policies.md](policies.md)), a ação sensível volta com **202** e `state = requested`. Uma conta de serviço nunca aprova. |

## Ações de resposta

`POST /api/v1/devices/{device_id}/actions` usa o mesmo corpo do console:

```json
{"app_id": "ISOLATION", "kind": "Isolation", "payload": {"enabled": true}, "reason": "INC-42: C2 confirmado", "case_id": null}
```

**`Idempotency-Key` é obrigatório** (1 a 128 caracteres), por exemplo o id da execução do playbook. Por 24 horas:

- a mesma chave com a mesma requisição devolve a ação já criada: **200** com `Idempotent-Replayed: true`;
- a mesma chave com outra requisição devolve **409** `idempotency_conflict`.

Respostas:

- **201** quando a ação entra na fila;
- **202** quando aguarda um segundo administrador.

O ciclo segue `queued → delivered → accepted → succeeded|failed|rejected|expired|cancelled`. Acompanhe com
`GET /api/v1/actions/{id}`. O resultado do agente está em `GET /api/v1/actions/{id}/result`. Para cancelar antes da
entrega, use `POST /api/v1/actions/{id}/cancel` (exige o escopo da ação).

## Convenções

- **Erros:** `{"error": {"code", "message"}}`. Validação devolve 400 `invalid_request`. Recurso de outra empresa ou
  inexistente devolve 404.
- **Paginação:**
  - alertas e casos usam cursor (`next_cursor` → `cursor`);
  - dispositivos e ações usam `limit` + `offset`, com `total` na resposta.
- **Tempo:** ISO-8601 UTC.
- **Limite de requisições:** 120 por minuto por conta, com rajada de 60. Cada resposta traz
  `X-RateLimit-Limit` e `X-RateLimit-Remaining`; acima do limite, 429 com `Retry-After`. O contador é por processo
  da API: com N processos, o teto efetivo é N vezes maior. O nginx limita por endereço na frente.

## Exemplo: playbook de contenção

```sh
API=https://edr.example.com
T="Authorization: Bearer $SEGARK_TOKEN"

# 1. host do alerta pelo nome (sem diferenciar maiúsculas) ou pelo IP
DEVICE=$(curl -s -H "$T" "$API/api/v1/devices?hostname=web-01" | jq -r '.items[0].id')

# 2. isolar, com chave de idempotência = id da execução do playbook
ACTION=$(curl -s -H "$T" -H "Idempotency-Key: run-8f2c" -H 'Content-Type: application/json' \
  -d '{"app_id":"ISOLATION","kind":"Isolation","payload":{"enabled":true},"reason":"INC-42: C2 confirmado"}' \
  "$API/api/v1/devices/$DEVICE/actions" | jq -r .id)

# 3. acompanhar até o agente confirmar
curl -s -H "$T" "$API/api/v1/actions/$ACTION" | jq -r .state

# 4. registrar no alerta e resolver
curl -s -H "$T" -H 'Content-Type: application/json' -d '{"body":"Isolado pelo SOAR (run-8f2c)"}' \
  "$API/api/v1/alerts/$ALERT/notes"
curl -s -X PATCH -H "$T" -H 'Content-Type: application/json' \
  -d '{"status":"resolved","resolution":"Verdadeiro positivo; host isolado"}' "$API/api/v1/alerts/$ALERT"
```

Para checar a saúde do conector, `GET /api/v1/me` devolve a conta, os escopos, o papel, os grupos, o limite, a
validade e se a automação está pausada.

## Fora desta versão (fase 2)

- webhooks assinados (envio quando algo acontece);
- `external_ref` em alerta e caso;
- `updated_since` e avisos de exclusão no feed;
- `ETag`/`If-Match`;
- saída CEF/LEEF e OCSF;
- OAuth2 `client_credentials`.

Até lá, a integração lê periodicamente (polling).
