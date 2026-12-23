# Resposta coordenada de IA (governança de IA, fase 3C)

A ordem central que contém **um agente de IA** em até três camadas — gateway MCP, endpoint e identidade — com uma
autorização de quatro olhos, recibo por camada e liberação só por nova ordem. Plano do agente
`CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md` §12.1 (AI Kill Switch), §12.2 (escalada), §10 (marco 3C), §14 (meta) e §15.

Código: `backend/openedr/ai_response.py` (ordem e camadas), `backend/openedr/api/routes_ai_response.py` (API),
`backend/openedr/ai_identity/response.py` (camada de identidade), migração `0082`. Console:
`web/src/pages/ai/ResponseOrderPage.tsx` e `web/src/pages/ai/ResponseOrdersPage.tsx`.

## 1. Escopo e limites

- **Uma ordem, três caminhos que já existem.** Nenhuma camada tem fluxo novo no agente:
  - **gateway**: a trava `CORE/AiGatewayLock` da 3A (contrato do agente `governanca-ativa.md` §12), confirmada pela
    chamada de teste do recibo (`probe`);
  - **endpoint**: a contenção da 2B (`ai_containment`): a mesma ordem com `dryRun`, a autorização sobre o plano e o
    `KillProcess` com `scope: ai_instance`;
  - **identidade**: a interface da 3B (`identidade-agentes-ia.md` §7), agora executável no provedor simulado.
- **Sem automação.** Toda ordem nasce de um operador e passa por quatro olhos. A trava que desliga a automação do
  motor (§9) é outra coisa e fica desligada.
- **Nada volta sozinho.** O vencimento nunca libera; liberar exige nova ordem autorizada; processo encerrado e
  concessão revogada não voltam pela plataforma.
- **Provedor real desligado.** A camada de identidade só executa com a opção ligada **e** conector simulado; o
  cliente do Microsoft Graph está implementado e fica marcado "não verificado" (§10).

## 2. A ordem central

Tabela `ai_response_order` (uma linha por ordem) e `ai_response_layer` (uma linha por camada da ordem).

| Campo | Conteúdo |
|---|---|
| `order_id` | `rco-` + 8 a 40 letras minúsculas ou dígitos, gerado pelo cliente: a chave de idempotência. Único na plataforma |
| `kind` | `contain` ou `release` (`releases_id` aponta a ordem que esta libera) |
| `sequence` | Número crescente por organização (trava consultiva por organização + máximo + 1) |
| `revision` | A revisão do conteúdo; a autorização nomeia a revisão que viu |
| `source` | De onde partiu: detecção (`device_id`, `detection_id`, instância, regra, alerta) ou identidade (`principal_id`, ou `agent_id` resolvido para a identidade de execução confirmada) |
| `reason` | O motivo (incidente, alerta) |
| `request` | O pedido normalizado, comparado byte a byte numa repetição |
| `evidence` | A evidência mínima congelada na preparação: a detecção e o estado da identidade, com quem e quando |
| `digest` | SHA-256 canônico do que o aprovador vê (§4) |
| `requested_by`, `created_at`, `expires_at` | Quem pediu; a ordem vale **1 h** para ser autorizada e executada |
| `approved_by`, `approved_at`, `approval_expires_at`, `approved_digest`, `signature` | A autorização (vale **15 min**, como na 2B) e a assinatura da plataforma |
| `executed_by`, `executed_at`, `cancelled_by`, `cancelled_at` | Execução e cancelamento |

Por camada (`ai_response_layer`):

| Campo | Conteúdo |
|---|---|
| `layer`, `required` | `gateway`, `endpoint` ou `identity`; `required = false` quando a camada não tem suporte (fica registrada, fora do estado global) |
| `target` | O alvo exato: `{device_id, scope, target}` no gateway; `{device_id, instance, detection_id}` no endpoint; `{action, principal_external_id, app_id, grant_external_id, resource_id, permission}` na identidade |
| `allowed_actions` | O que a ordem permite na camada: `lock`/`unlock`, `kill_ai_instance`, `disable_identity`/`revoke_delegated_grant`/`remove_app_role_assignment`/`enable_identity` |
| `preview` | A simulação da camada (§3) |
| `unsupported_code` | Por que a camada não tem suporte (`ai_lock_agent_too_old`, `response_not_enabled`, `not_dedicated`, …) |
| `containment_order_id`, `gateway_lock_id`, `connector_id` | A ordem da 2B, a trava da 3A e o conector da 3B: **referências**, não cópias |
| `identity_state`, `provider_request_id`, `confirmed_by`, `residual_validity`, `still_possible` | O recibo da identidade (`identidade-agentes-ia.md` §7.2) |
| `started_at`, `confirmed_at`, `latency_ms`, `attempts`, `error_code` | Tempo da execução ao efeito confirmado, tentativas e erro |

### 2.1 Repetição e recusas

| Caso | Resposta |
|---|---|
| Mesmo `order_id`, mesmo pedido (mesma organização) | `200` com a ordem existente (`created: false`), sem nada novo |
| Mesmo `order_id`, conteúdo diferente | `409 order_changed` |
| `order_id` de outra organização | `409 order_id_conflict` (não revela nada da outra) |
| Alvo (a instância ou a identidade) já sob outra ordem aberta | `409 target_in_use`, com o `order_id` da aberta |
| Ordem vencida (`expires_at`) antes de autorizar ou executar | `order_expired`: autorizar recusa com `409 order_expired` |
| Autorização com outra revisão ou outro resumo | `409 order_changed` |
| Linha alterada depois da autorização (aprovador, revisão, resumo) | `409 order_signature_invalid` ao executar ou repetir |
| Nenhuma camada escolhida com suporte | `409 nothing_to_contain` |
| Leitura ou ação sobre ordem de outra organização | `404` |

## 3. Preparar

`POST /api/ai/response-orders` (função `responder`).

```json
{
  "order_id": "rco-5f3a9c0d1e2b4a67",
  "source": {"device_id": "…", "detection_id": "bhv-a1b2c3d4e5f60718"},
  "reason": "IR-2026-077: agente exfiltrando dados",
  "layers": {
    "gateway": {"scope": "ai_instance"},
    "endpoint": true,
    "identity": {"principal_id": "…", "action": "disable_identity"}
  },
  "escalation": {"recovery_plan": "…"}
}
```

1. **Validar.** Organização, função, a detecção no próprio dispositivo (`ai_containment.find_detection`), a
   identidade na organização (`target_for`: a concessão é obrigatória para revogar e precisa ser do sujeito).
2. **Simular por camada.**
   - gateway: travas ativas no host, aprovações pendentes, servidores MCP mediados e **sem mediação** (a trava não os
     alcança); sem o data lake, a prévia diz que a cobertura não está disponível;
   - endpoint: a ordem da 2B com `dryRun` (o plano: processos da instância, protegidos, raiz e sua imagem);
     enquanto o plano não volta, a ordem fica `preparing` e não pode ser autorizada (`layer_not_ready`);
   - identidade: estado do principal, se é dedicada, concessões, `shared_impact` (agentes com a mesma identidade de
     execução confirmada), CAE possível, `residual_validity` e `still_possible`.
3. **Dependências compartilhadas.** `shared_impact` lista quem mais será interrompido. Identidade de terceiro ou
   gerenciada não é suspensa (`not_dedicated`): revogue a concessão específica.
4. **Evidência mínima** congelada em `evidence`.
5. **O que não será tocado** (`untouched` na visão): camadas fora da ordem ou sem suporte, servidores MCP sem
   mediação, outras instâncias e o terminal humano no host, processos protegidos, sessões e serviços compartilhados,
   concessões não escolhidas.

**Escalada para o host inteiro** (`gateway.scope = host`, plano §12.2): exige `escalation.recovery_plan` (≥ 10
caracteres; `400 escalation_required`) e a autorização de um **administrador** (`403 escalation_needs_admin`).

## 4. Autorizar

`POST /api/ai/response-orders/{id}/approve` com `{revision, digest, ack_shared_impact}`.

- **Quatro olhos sempre**: quem pediu não autoriza (`403 four_eyes`, `require_independent_approver`), o aprovador é
  `responder` (ou `admin` na escalada).
- **Sobre o que viu**: `digest` = SHA-256 canônico de `order_id`, organização, tipo, sequência, revisão, motivo,
  origem, criação, validade, resumo da evidência e, por camada, `required`, `target`, `allowed_actions` e o
  `plan_digest` do endpoint.
- **Identidade compartilhada**: exige `ack_shared_impact = true` (`409 shared_impact_unacknowledged`).
- **Endpoint**: a mesma autorização é registrada na ordem da 2B (`ai_containment.approve`, com o resumo do plano),
  sem segunda tela nem segundo fluxo.
- **Assinatura**: `signature` = HMAC-SHA256 (chave derivada do segredo da console com o rótulo
  `openedr-ai-response-order/v1`) sobre ordem, organização, tipo, revisão, resumo aprovado, quem pediu, quem
  autorizou e as horas. Conferida antes de cada execução e repetição.
- **No signer**: toda `AiGatewayLock` com `orderId` `rco-…` exige um segundo operador (`approved_by ≠
  requested_by`), como a liberação; o `KillProcess` `ai_instance` já exigia. A plataforma não é a única barreira.

## 5. Executar

`POST /api/ai/response-orders/{id}/execute`. Um clique repetido devolve a mesma execução.

- Confere assinatura, validade da autorização e resumo; marca `executed_at`.
- **Cada camada num `SAVEPOINT` próprio, com revalidação**: a falha de uma (agente deixou de anunciar a trava,
  dispositivo removido, plano mudou) é registrada nela (`error_code`) e não impede as outras.
  - gateway: `ai_governance.create_lock` com o `order_id` da ordem central e `requested_by`/`approved_by` da ordem;
    a trava fica ligada à ordem (a liberação avulsa da 3A recusa `409 use_response_order`);
  - endpoint: `ai_containment.execute` (o `KillProcess` sem `dryRun`, com `expectExe`);
  - identidade: marca `pending` e corre **depois do commit**, numa sessão própria, em paralelo às ações do agente:
    suporte → cliente → relê o alvo e compara (`target_changed` sem escrever) → escreve → relê.
- As ações do agente saem no mesmo commit; o agente as busca no próximo ciclo (canal de push quando disponível).

## 6. Confirmar

Estado por camada:

| Estado | Gateway | Endpoint | Identidade |
|---|---|---|---|
| `pending` | ação na fila ou entregue sem recibo | `executing` | pedido em curso ou **aceito sem releitura** |
| `confirmed` | recibo `applied = true` **e** `probe` `deny` não encaminhada | todos os processos `confirmed` | releitura mostra o efeito (`confirmed_by`) |
| `partial` | aplicada sem a prova da chamada de teste | parte dos processos confirmada | — |
| `failed` | recusada, não aplicada ou erro na revalidação | falhou | provedor recusou, `target_changed`, sem credencial |
| `expired` | a entrega venceu sem chegar ao host | idem | aceito e sem releitura depois de 24 h |
| `unsupported` | agente não anuncia `aiGatewayLock` | agente não anuncia `aiInstanceContainment` | opção desligada, provedor real, identidade não dedicada |

**Global** sobre as camadas exigidas: `confirmed` só se **todas** estão confirmadas; alguma confirmada ou parcial →
`partial`; alguma pendente → `pending`; todas expiradas → `expired`; senão `failed`. Antes da execução:
`preparing`, `prepare_failed`, `awaiting_approval`, `approved`, `approval_expired`, `order_expired`, `cancelled`.

- **Aceito não é prova.** O 204 do provedor vira `accepted` (`pending` na camada); só a releitura confirma.
- **Host offline fica pendente** — nunca "confirmado" nem "expirado" antes de a entrega vencer.

## 7. Recuperar

- **Reconciliar** (`POST …/reconcile` e na manutenção, a cada 30 s com a opção ligada): relê o provedor para as
  camadas `accepted`; confirma o que apareceu; depois de 24 h sem efeito visível vira `expired` (nada é desfeito).
- **Repetir** (`POST …/layers/{layer}/retry`): a camada `partial`, `failed` ou `expired`, enquanto a autorização
  vale; depois disso, um segundo operador autoriza de novo sobre o mesmo resumo.
- **Cancelar** (`POST …/cancel`): só antes de executar; cancela também a ordem da 2B. O que já foi executado não se
  desfaz por cancelamento.
- **Liberar** (`POST …/release` com novo `order_id`): cria a ordem `kind = release` com as restrições ainda
  aplicadas — destravar a trava ativa (`unlock`, com `orderId` da ordem de liberação) e reabilitar a identidade
  suspensa (`enable_identity`). Passa pelas mesmas etapas: quatro olhos, assinatura, execução por camada, recibo.
  Uma liberação aberta por vez (`409 release_in_progress`); nada a liberar → `409 nothing_to_release`.
- **Vencimento nunca libera.** A validade da ordem, da autorização e da entrega podem passar: a trava continua
  aplicada (`unlock_failed` quando o `unlock` venceu sem chegar) e a identidade continua suspensa.
- **Sem promessa impossível.** Processos encerrados não voltam; concessões revogadas não voltam pela plataforma (o
  administrador do provedor concede de novo). A visão da ordem de liberação diz isso em "não será tocado".

## 8. Latência e métricas (plano §14)

Meta: **p95 ≤ 5 s** da execução ao efeito confirmado, por camada e da ordem inteira (a camada mais lenta).

- `latency_ms` por camada: de `started_at` (o clique em executar) ao recibo que prova o efeito (gateway e endpoint:
  `completed_at` da ação do agente; identidade: a releitura).
- `GET /api/ai/response-orders/metrics?days=30`: p50/p95/p99 por camada e da ordem, taxa de falha, pendências
  (host offline), expirações e camadas sem suporte, separadas da latência.
- Prometheus: `openedr_ai_response_effect_seconds{layer}` (histograma) e
  `openedr_ai_response_layer_results_total{layer,state}`.
- Alertas (`deploy/observability/prometheus/rules/platform.yml`, grupo `openedr-ai`, runbook "AI response" em
  `docs/OPERATIONS.md`): `OpenEDRAiResponseEffectSlow` (p95 de uma camada acima de 5 s em 6 h, com pelo menos 5
  efeitos) e `OpenEDRAiResponseLayerFailed` (uma camada `failed` ou `expired` na última hora). Testes no promtool
  (`prometheus/tests/platform_test.yml`).
- Medido em teste no caminho simulado (agente pelo feed do gateway, provedor simulado no nível HTTP):
  `tests/test_ai_response.py::test_latency_over_twenty_simulated_orders_p95_within_target`. Num agente real, a
  latência inclui o ciclo de busca de comandos (ou o canal de push); isso não está medido aqui.

## 9. Automação (desligada)

A trava de automação do motor (plano §12.1) é separada da ordem de contenção e fica desligada
(`AUTOMATION.enabled = false`, exibido na lista). Para ligar no futuro, exigirá: regra e versão promovidas com
evidência forte; executor disponível e simulação aprovada; limite de ações, proteção de processos críticos e
disjuntor; nenhuma contenção autorizada só por índice de risco ou sessão de usuário; diante de ambiguidade,
preservar a investigação e pedir decisão de um analista.

## 10. Identidade: opção, credencial e prova no provedor real

- **Opção** `OPENEDR_AI_IDENTITY_RESPONSE_ENABLED` (padrão `false`). Desligada: a camada é `unsupported`
  (`response_not_enabled`) e a credencial `response` continua recusada (`409 response_not_enabled`).
- **Só simulado executa.** Conector `live` → `response_provider_unverified`; simulado em produção →
  `simulated_not_allowed`; outro provedor que não Entra ID → `unsupported_provider`.
- **Credencial própria.** O modo real lê `sealed.load(conn, "response")`, nunca a de leitura; o cliente de escrita
  (`ResponseClient`, só `PATCH` e `DELETE`) é outro objeto e o de leitura continua só lendo.
- **Graph implementado** (não verificado):
  - `disable_identity`: `PATCH /v1.0/servicePrincipals/{id}` `{"accountEnabled": false}` → releitura
    `accountEnabled=false`; `enable_identity` o inverso;
  - `revoke_delegated_grant`: `PATCH /v1.0/oauth2PermissionGrants/{id}` com o `scope` sem a permissão, ou `DELETE`
    quando era a última → releitura sem o escopo ou `404`;
  - `remove_app_role_assignment`: `DELETE /v1.0/servicePrincipals/{resourceId}/appRoleAssignedTo/{id}` →
    releitura de `appRoleAssignments` sem a atribuição.

### 10.1 Roteiro de prova em tenant de homologação

Para promover o provedor real, num tenant **de homologação** (nunca de produção) com dados fictícios:

1. Registrar um aplicativo só para resposta, com `Application.ReadWrite.All` (desabilitar SP),
   `DelegatedPermissionGrant.ReadWrite.All` e `AppRoleAssignment.ReadWrite.All`, separado do de leitura.
2. Criar um service principal de teste com uma concessão delegada de dois escopos e uma atribuição de papel.
3. Para cada ação, medir: o código e o `request-id` da escrita; o tempo até a releitura mostrar o efeito (10
   repetições, p50/p95); o comportamento de `PATCH` de escopo único vs. `DELETE`; o `404` da releitura.
4. Medir a validade residual: com um cliente `cp1` e sem, chamar o Graph com o token emitido antes da ação, a cada
   5 min, até a recusa.
5. Conferir a recusa com a credencial de leitura (deve ser `403`).
6. Gravar ambiente, data, revisão e resultado, trocar "não verificado" pelo medido e só então liberar
   `mode = live` em `support()` atrás da mesma opção.

## 11. API

| Método e rota | Função | Efeito |
|---|---|---|
| `POST /api/ai/response-orders` | responder | Preparar (201; 200 na repetição) |
| `GET /api/ai/response-orders` | analyst | Lista e o estado da automação; `open=true` traz só as que ainda não terminaram, com o `total` delas |
| `GET /api/ai/response-orders/{id}` | analyst | Visão com camadas, recibos, "não tocado", permissões |
| `POST /api/ai/response-orders/{id}/approve` | responder (admin na escalada) | Autorizar |
| `POST /api/ai/response-orders/{id}/execute` | responder | Executar |
| `POST /api/ai/response-orders/{id}/layers/{layer}/retry` | responder | Repetir a camada |
| `POST /api/ai/response-orders/{id}/reconcile` | responder | Reler o provedor |
| `POST /api/ai/response-orders/{id}/release` | responder | Nova ordem de liberação |
| `POST /api/ai/response-orders/{id}/cancel` | responder | Cancelar antes de executar |
| `GET /api/ai/response-orders/metrics` | analyst | Latência e taxas (§8) |
| `GET /api/ai/response-orders/targets?device_id=` | analyst | Identidades ligadas ao host por vínculo verificável (nunca por nome) |

Auditoria: `ai_response.prepare`, `approve`, `execute`, `retry`, `reconcile`, `cancel`, `release_prepare`, além dos
eventos próprios da 2B (`ai_containment.*`) e da 3A (`ai_governance.lock`/`unlock`).

## 12. Testes

`backend/tests/test_ai_response.py` (todos no caminho simulado) e `signer/tests/actions.rs`
(`ai_gateway_lock_of_a_response_order_needs_four_eyes`). Mapa de aceite:

| Aceite | Teste |
|---|---|
| Repetição idêntica idempotente; conteúdo alterado recusado | `test_three_layers_end_to_end_global_only_with_all_and_latency` |
| Recusa de ordem de outra organização, vencida, alvo reusado, linha adulterada | `test_refusals_other_tenant_expired_reused_target_and_tampering` |
| Quatro olhos (e administrador na escalada) | `test_three_layers…`, `test_escalation_to_the_whole_host_needs_an_administrator`, `test_release_needs…` |
| Camadas em paralelo, falha de uma não bloqueia as outras | `test_one_layer_refused_at_execution_does_not_block_the_others` |
| Global só com todas as camadas | `test_global_is_confirmed_only_with_every_required_layer`, `test_three_layers…` |
| Parcial, offline e pendente | `test_offline_host_stays_pending_and_expiry_releases_nothing` |
| Aceito ≠ confirmado na identidade; reconciliação | `test_identity_accepted_is_not_confirmed_until_the_reread` |
| Vencimento não libera | `test_offline_host…`, `test_release_needs…` (unlock vencido mantém a trava) |
| Liberação só por nova ordem autorizada | `test_release_needs_a_new_authorized_order_and_expiry_keeps_the_lock` |
| Dependência compartilhada | `test_shared_identity_shows_who_else_and_needs_acknowledgement` |
| Revalidação no provedor (`target_changed`) | `test_identity_reread_refuses_a_changed_target` |
| Opção desligada e provedor real desligado | `test_without_the_option…`, `test_live_provider_stays_off_even_with_the_option` |
| Latência p95 ≤ 5 s exposta | `test_latency_over_twenty_simulated_orders_p95_within_target`, `test_three_layers…` |
| Migração `0082` sobe e desce | `test_migration_0082_up_and_down` |
