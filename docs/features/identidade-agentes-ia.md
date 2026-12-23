# Identidade e SaaS dos agentes de IA (governança de IA, fase 3B)

Inventário somente leitura das identidades não humanas e dos agentes de IA nos provedores, com a autoridade efetiva
de cada um, os estados de governança e o risco explicável. Fecha o marco 3B do plano do agente
(`docs/plan/CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md` §10, §11 e §12.1, no repositório do agente).

Código: `backend/openedr/ai_identity/` (conectores, sincronização, avaliação e telas),
`backend/openedr/api/routes_ai_identity.py` (rotas), migração `0081_ai_identity_saas.py`, console
`web/src/pages/ai/` (abas "Identidades e agentes" e "Conectores" e a página de detalhe). Testes:
`backend/tests/test_ai_identity.py`, `web/src/pages/ai/aiIdentity.test.tsx` e
`web/tests/e2e-mock/ai-identity.spec.ts`.

## 1. Escopo e limites

- **Somente leitura.** O conector lê o provedor e a plataforma avalia. O cliente HTTP recusa qualquer método de escrita
  (`ai_identity/http.py`); a credencial guardada é a de leitura (§4.3).
- **Primeiros provedores (plano §11.3):**
  - **Entra ID** pelo Microsoft Graph, como provedor de identidade;
  - **Copilot Studio** pela Web API do Dataverse, como primeiro conector de agentes.
- **Sem tenant real.** A prova é com fixtures fictícias servidas no nível HTTP pelo provedor simulado
  (`ai_identity/simulated.py`). O código dos conectores é o mesmo nos dois casos. O que depende de tenant real está em
  §10.
- **Fora da 3B:**
  - ações de resposta: a interface está definida no §7, mas fica desligada;
  - n8n e Agentforce (plano §11.3);
  - eventos de uso detalhados no data lake (§3.3).

## 2. Modelo de dados

Todas as tabelas levam `tenant_id`, e toda leitura, escrita, vínculo e ação filtra pelo tenant do usuário.
`external_id` é o id do objeto **no provedor**, nunca o nome.

| Tabela | O que guarda | Chave idempotente |
|---|---|---|
| `ai_connector` | Conector do tenant: tipo (`entra_id` ou `copilot_studio`), modo (`live` ou `simulated`), configuração sem segredo, intervalo, atraso máximo, janela de dormência, cursor por recurso, resultado da última leitura de cada recurso e datas | (`tenant_id`, `name`) |
| `ai_connector_credential` | Segredo cifrado por finalidade (`read`; `response` reservada à 3C) | (`connector_id`, `purpose`) |
| `ai_principal` | Identidade não humana: service principal, identidade de agente ou identidade gerenciada, com responsáveis e última entrada | (`connector_id`, `external_id`) |
| `ai_agent` | Agente lógico (no Copilot Studio, uma linha da tabela `bot` de um ambiente), com responsáveis, configuração declarada, conexões, identidade de execução e último uso | (`connector_id`, `external_id`) |
| `ai_grant` | Concessão: papel de aplicativo (`app_role`), escopo delegado (`delegated`, uma linha por escopo) ou conexão (`connection`) | (`connector_id`, `kind`, `external_id`, `permission`) |
| `ai_approval` | Decisão de governança sobre um agente ou uma identidade: `in_review`, `approved` (com as permissões admitidas) ou `prohibited` | (`tenant_id`, `subject_kind`, `subject_id`) |
| `ai_endpoint_link` | Vínculo verificável com um ativo do inventário de IA do endpoint (2A) | (`subject_kind`, `subject_id`, `device_id`, `asset_id`) |

**Evidência.** Cada relação mostrada na console traz:

- a fonte (`entra_id:grants`, `copilot_studio:usage`…);
- a atualidade (`observed_at`, a hora da leitura completa que a sustenta);
- o estado da fonte;
- a confiança: `confirmed` para o dado lido numa leitura completa, `reported` para o que a configuração declara e
  `unknown` quando a fonte não está completa.

**Remoção.** Um objeto ganha `removed_at` em dois casos: quando o provedor informa a remoção (`@removed` do delta) ou
quando falta numa listagem completa do recurso que o cobre. Leitura parcial, sem permissão ou limitada nunca remove.
Uma concessão só some quando a leitura das concessões **daquela** identidade foi completa.

## 3. Autoridade efetiva (plano §11.2)

| Relação | Fonte nesta fase | Pergunta |
|---|---|---|
| Configurada | Componentes do agente no Copilot Studio (`botcomponent`: tópicos, ações, conhecimento) | O que o agente declara poder fazer? |
| Concedida | Graph: `appRoleAssignments` (permissões de aplicativo) e `oauth2PermissionGrants` (delegadas, um escopo por linha) | O que o provedor autorizou e até quando? |
| Potencialmente herdada | Conexões do agente (`connectionreference`): credencial do autor (`maker`), do usuário (`user`) ou não informada (`unknown`) | Que acesso adicional precisa ser verificado? |
| Alcançável | Avaliação por caminho: identidade, tipo de token, recurso, usuário delegante, validade e condições | Que ação é possível sob estas condições, e qual fonte sustenta? |
| Exercida | Última entrada da identidade (Graph) e última conversa do agente (transcrições do Dataverse) | O que foi feito, por quem e quando? |

### 3.1 Caminhos e contextos

Cada concessão vira um **caminho**:

```text
agente → identidade de execução → concessão (tipo, consentimento, id) → recurso e permissão
```

Os caminhos se agrupam por **contexto**, que define com que token a permissão vale:

| Token | Chave do contexto | Quando vale |
|---|---|---|
| Aplicativo | identidade + recurso | Permissão de aplicativo, sem usuário |
| Delegado para todos | identidade + recurso + `*` | Consentimento `AllPrincipals`, em nome de qualquer usuário que use o agente |
| Delegado para um usuário | identidade + recurso + usuário | Consentimento `Principal` |

**Escopos incompatíveis não se somam.** Uma combinação de permissões, como ler e enviar, só conta dentro de um mesmo
contexto. Exemplos de contextos que não se somam:

- token de aplicativo e token delegado;
- duas identidades diferentes;
- dois recursos diferentes;
- dois usuários diferentes.

A única soma admitida é a regra do próprio provedor: na sessão delegada de um usuário valem os escopos `AllPrincipals`
mais os `Principal` daquele usuário, para o mesmo cliente e recurso (`includes_all_principals`).

### 3.2 Condições e estado do caminho

| Condição | Satisfeita | Não satisfeita | Desconhecida |
|---|---|---|---|
| `grants_current` | Concessões lidas numa leitura completa dentro do atraso máximo | — | Fonte parcial, sem permissão, limitada, com erro ou atrasada |
| `principal_enabled` | `accountEnabled = true` | `accountEnabled = false` | Estado não lido |
| `principal_present` | — | Removida no provedor | — |
| `grant_valid` | Antes da expiração, quando o provedor informa uma | Expirada | — |
| `delegating_user` | Sempre registrada no delegado: o acesso vale só em nome do usuário e até o que ele pode fazer | — | — |
| `run_as_identity` | — | — | O agente declara uma identidade de execução que nenhum conector de identidade leu |

O estado do caminho segue a primeira regra que se aplica:

1. `not_reachable`, se alguma condição não estiver satisfeita;
2. **`unknown`**, se alguma condição decisiva for desconhecida. A autoridade do sujeito fica `unknown` e a condição
   entra em `pending`;
3. `conditional`, no delegado: alcançável em nome de um usuário;
4. `reachable`, no token de aplicativo com todas as condições satisfeitas.

**Restrições não avaliadas nesta fase.** Acesso condicional para identidades de carga de trabalho (exige licença
Workload ID Premium) e restrições do recurso de destino. Elas só podem reduzir o alcance e aparecem como ressalva no
detalhe. Não tornam o caminho desconhecido.

### 3.3 Evento de uso

Nesta fase, o uso é o **resumo** que o provedor mantém: a última entrada da identidade e a última conversa do agente.
Ele fica no Postgres, junto do sujeito. Não há fluxo de eventos por chamada.

O data lake não ganha tabela na 3B: a migração `0021` fica reservada. A API grava no data lake apenas pelo usuário de
ingestão do gateway. Os eventos detalhados (auditoria do Copilot Studio, chamadas por ferramenta) entram pela ingestão
quando houver uma fonte confirmada em tenant real.

## 4. Conectores

### 4.1 Interface comum

Cada conector declara (`ai_identity/base.py`, `ConnectorSpec`, exposto em `GET /api/ai/connectors/kinds`):

| Campo | Conteúdo |
|---|---|
| Escopo nativo | O que o conector enxerga e como o escopo é limitado |
| Responsáveis | Fonte dos donos e patrocinadores e o que ela não cobre |
| Identidade de execução | Como o agente se liga à identidade que executa |
| Conectores vinculados | De onde vêm as conexões do agente |
| Eventos de uso | Fonte, semântica (`summary` ou `events`), retenção e latência |
| Paginação e cursor | Paginação do provedor e cursor incremental de cada recurso |
| Limites | Limites documentados do provedor |
| Exclusões | Objetos que ficam fora e por quê |
| Privilégio mínimo | Permissões de **leitura**, por recurso, com as opcionais marcadas |
| Resposta (futura) | Permissões de escrita da 3C, separadas e não solicitadas agora |
| Falhas | Como cada falha aparece na saúde |
| Atraso máximo | Padrão de `max_lag_min` |

Cada recurso tem um estado por leitura:

- `complete`;
- `partial`: parte dos objetos falhou;
- `forbidden`: 401 ou 403;
- `throttled`: 429 sem tempo para esperar dentro do orçamento;
- `error`;
- `skipped`: opcional, desligado na configuração.

Os recursos `core` sustentam o inventário. Os demais complementam.

### 4.2 Sincronização incremental e idempotente

1. A sincronização trava o conector com `SELECT … FOR UPDATE SKIP LOCKED`. Duas sincronizações do mesmo conector não
   correm juntas; a segunda recebe `409 sync_in_progress`.
2. Cada recurso incremental guarda o seu cursor: o `@odata.deltaLink` do Graph ou do Dataverse (`Prefer:
   odata.track-changes`). O cursor é gravado **na mesma transação** dos dados que ele cobre. Uma falha não avança o
   cursor e a próxima sincronização relê a partir do anterior.
3. Cursor vencido ou recusado (`syncStateNotFound`, ou 410 do delta) zera o cursor daquele recurso. A leitura seguinte
   é completa.
4. Upsert por chave natural, com um resumo (`digest`) do conteúdo normalizado. Repetir a mesma leitura não muda nada
   além de `last_seen_at`.
5. O agendador roda junto da manutenção da API, a cada 30 s. Ele sincroniza os conectores habilitados cujo intervalo
   venceu. Desliga com `OPENEDR_AI_CONNECTOR_SYNC_ENABLED=false`, o que a suíte de testes faz. O administrador também
   pode pedir uma sincronização na console.

### 4.3 Credenciais por tenant

O segredo usa o envelope que já guarda as senhas de recuperação (`openedr/recovery_keys.py`):

- a chave da instalação (`OPENEDR_RECOVERY_KEK`) cifra a DEK do tenant;
- a DEK cifra o segredo com AES-256-GCM;
- a AAD amarra o segredo a tenant, conector e finalidade.

O segredo não volta por nenhuma rota e não entra em log, auditoria ou exceção. A console mostra só se ele existe,
quando foi trocado e os 4 últimos caracteres (segredos com 12 ou mais caracteres).

Sem KEK, a gravação e a sincronização `live` respondem `503 connector_secret_unavailable`.

A finalidade `response` existe no esquema para separar desde já a credencial de leitura da de resposta. A API a
recusa com `409 response_not_enabled`.

### 4.4 Cliente HTTP

| Aspecto | Comportamento |
|---|---|
| Token | `client_credentials` no endpoint do Entra, um token por audiência, guardado só em memória |
| Repetição | 429, 500, 502, 503, 504 e falha de conexão. Espera `Retry-After` (segundos ou data HTTP, até 300 s) ou recuo exponencial com variação total, até 5 tentativas, dentro do orçamento da sincronização |
| Paginação | Segue o `@odata.nextLink` opaco, sem montar URL. Um link para outro host é recusado, para o token nunca sair do provedor |
| Sigilo | Mensagens de erro passam por `redact` (bearer, JWT, `client_secret=`) e são cortadas em 300 caracteres. O repr da fonte de token não mostra segredo nem token |

### 4.5 Entra ID (Microsoft Graph)

| Recurso | Versão e caminho | Permissão mínima (aplicativo) | Paginação e cursor | Campos usados |
|---|---|---|---|---|
| `principals` (core) | v1.0 `GET /servicePrincipals/delta?$select=…` | Application.Read.All. A página cita Application.ReadWrite.OwnedBy como mínima e aceita Application.Read.All; usamos a de leitura | nextLink até o deltaLink, que vence em 7 dias (`syncStateNotFound` zera o cursor). `@removed` remove | id, appId, displayName, accountEnabled, servicePrincipalType, appOwnerOrganizationId, tags |
| `agent_identities` (core) | v1.0 `GET /servicePrincipals/microsoft.graph.agentIdentity` | AgentIdentity.Read.All | Página até 100, listagem completa a cada sincronização (o delta v1.0 trazer identidades de agente não está verificado) | id, displayName, accountEnabled, agentIdentityBlueprintId, createdByAppId, createdDateTime, servicePrincipalType (`ServiceIdentity`), tags |
| `owners` | v1.0 `GET /servicePrincipals/{id}/owners` e `…/microsoft.graph.agentIdentity/owners` | Application.Read.All e AgentIdentity.Read.All. O estado da conta do dono (`accountEnabled`) pede User.Read.All (opcional); sem ela o dono fica com estado desconhecido | nextLink | id, `@odata.type`, displayName, accountEnabled |
| `grants` | v1.0 `GET /servicePrincipals/{id}/appRoleAssignments` e `GET /oauth2PermissionGrants?$filter=clientId eq '{id}'`; o nome do papel vem de `GET /servicePrincipals/{resourceId}?$select=id,displayName,appRoles` | Application.Read.All e Directory.Read.All (o mínimo documentado para `oauth2PermissionGrants`) | nextLink; listagem por identidade a cada sincronização | appRoleAssignment: id, appRoleId, resourceId, resourceDisplayName, createdDateTime. oauth2PermissionGrant: id, clientId (object id), consentType, principalId, resourceId, scope |
| `sign_in` (uso) | **beta** `GET /reports/servicePrincipalSignInActivities` | AuditLog.Read.All, com licença Entra ID P1 ou P2 | nextLink; listagem completa | appId, lastSignInActivity.lastSignInDateTime |

| Aspecto | Valor |
|---|---|
| Escopo nativo | As identidades de agente (`ServiceIdentity`) e os service principals com `appId` em `config.app_ids` ou com uma tag de `config.tags` |
| Exclusões | Aplicativos de primeira parte, com `appOwnerOrganizationId` igual a `f8cdef31-a31e-4b4a-93e4-5f571e91255a`, salvo quando listados em `app_ids`. O filtro é configuração e pode mudar |
| Patrocinadores | Não são lidos: a leitura de `sponsors` exige AgentIdentity.ReadWrite.All e não existe permissão só de leitura. Por isso uma identidade de agente sem dono ativo fica com cobertura insuficiente, nunca órfã |
| Limites | 429 com `Retry-After`. Identidade e diretório: 3.500 a 8.000 RU a cada 10 s por app e tenant, conforme o porte. `oauth2PermissionGrants` e `appRoleAssignments` custam 2 RU. Relatórios: 5 requisições a cada 10 s |
| Uso | `summary`: o provedor mantém a última entrada. A cobertura começa em `config.usage_coverage_from`, a data informada pelo administrador desde quando o relatório está ativo; sem ela, na primeira leitura completa. O dado é preview: pode incluir entradas parciais, e um carimbo não prova emissão de token |
| Atraso | O provedor não documenta o atraso de `servicePrincipalSignInActivities`; a atividade de entrada de usuário leva até 24 h. Atraso máximo padrão: 24 h |
| Resposta futura (3C) | `PATCH /servicePrincipals/{id}/microsoft.graph.agentIdentity` (`accountEnabled=false`), com AgentIdentity.EnableDisable.All. `PATCH /servicePrincipals/{id}`, com Application.ReadWrite.OwnedBy ou Application.ReadWrite.All. `DELETE /oauth2PermissionGrants/{id}`, com DelegatedPermissionGrant.ReadWrite.All. `DELETE /servicePrincipals/{resourceId}/appRoleAssignedTo/{id}`, com AppRoleAssignment.ReadWrite.All |

### 4.6 Copilot Studio (Web API do Dataverse v9.2)

| Recurso | Caminho | Paginação e cursor | Campos usados |
|---|---|---|---|
| `agents` (core) | `GET {ambiente}/api/data/v9.2/bots?$select=…` com `Prefer: odata.track-changes, odata.maxpagesize=500` | deltaLink do controle de mudanças (vence em 7 dias por padrão). Se a tabela recusar o controle de mudanças, a leitura é a listagem completa | botid, name, schemaname, publishedon, statecode, statuscode, authenticationmode, accesscontrolpolicy, `_ownerid_value`, `_providerconnectionreferenceid_value`, createdon, modifiedon |
| `owners` | `GET systemusers({id})?$select=fullname,isdisabled` | — | Dono é pessoa ou equipe. Uma equipe conta como responsável ativa |
| `components` | `GET botcomponents?$select=botcomponentid,name,componenttype,_parentbotid_value` | nextLink | A relação configurada |
| `connections` | `GET connectionreferences?$select=connectionreferenceid,connectionreferencelogicalname,connectorid` | nextLink | A conexão do agente. A credencial (do autor ou do usuário) **não** tem coluna documentada; fica `unknown` |
| `usage` | `GET conversationtranscripts?$select=conversationstarttime,_bot_conversationtranscriptid_value&$filter=conversationstarttime gt {desde}` | nextLink | Última conversa por agente |

| Aspecto | Valor |
|---|---|
| Permissão | Application user do Dataverse com papel de segurança de leitura das tabelas acima; as transcrições pedem o papel Bot Transcript Viewer. O papel mínimo exato não está verificado |
| Limites | Por servidor web, numa janela deslizante de 5 min: 6.000 requisições, 20 min de execução e 52 concorrentes por usuário. 429 com `Retry-After` |
| Uso | `events`: a transcrição é gravada após 30 min de inatividade e apagada em 30 dias por padrão (`config.transcript_retention_days`). A cobertura começa em "primeira leitura completa menos a retenção" e se mantém enquanto as leituras forem contínuas. Um intervalo maior que a retenção recomeça a cobertura |
| Identidade de execução | A tabela `bot` não tem coluna documentada com o Agent ID do Entra. O inventário do Power Platform, que tem `entraAgentId` e `entraAppId`, só aceita chamada delegada. O vínculo agente → identidade é: o `app_id` exato quando uma fonte o informar, ou o vínculo confirmado por analista (`run_as_confirmed`, §8). Nunca o nome |
| Atraso | Atraso máximo padrão: 24 h. As transcrições têm 30 min de atraso próprio |

## 5. Estados de governança (plano §11.3)

Um sujeito (agente ou identidade) pode ter vários estados ao mesmo tempo.

| Estado | Código | Regra na plataforma |
|---|---|---|
| IA não aprovada ou em análise | `unapproved` (`unknown`, `in_review`, `prohibited`) | Sem decisão (`unknown`), em análise ou proibida. `approved` não marca |
| Órfão | `orphan` (`no_owner`, `owners_inactive`) | A fonte de responsáveis está **completa e atual** e confirma que não há pessoa ou equipe ativa. Um dono com estado desconhecido não conta como inativo: o sujeito fica com cobertura insuficiente. O texto pede verificar delegação e substituição antes de abrir incidente |
| Dormente | `dormant` (`never_used`, `previously_active`, `no_use_in_window`) | A fonte de uso está completa e atual e cobre a janela inteira (`coverage_from ≤ agora − janela`), e não há uso confirmado na janela. Sujeito mais novo que a janela não é dormente. "Nunca usado" exige que a cobertura comece antes da criação |
| Cobertura insuficiente | `coverage_insufficient` | Fonte de responsáveis, de uso ou de concessões sem leitura completa, sem permissão, limitada, atrasada ou com cobertura menor que a janela; dono com estado desconhecido; identidade de execução sem conector. Suspende a dormência e a remoção automática |
| Permissão excessiva | `excessive` | Há decisão `approved` e um caminho **`reachable`** com permissão fora de `allowed` (`permissão`, `recurso/permissão` ou `id-do-recurso/permissão`). O estado traz o caminho de concessão. `conditional` e `unknown` não contam: não é acesso comprovado |
| Removido | `removed` | O provedor removeu o objeto. Os demais estados param de ser calculados, exceto `unapproved` |

**Regras que a avaliação nunca quebra:**

1. A ausência de uso não prova ausência de permissão. O sujeito dormente continua com os caminhos alcançáveis, e o
   estado diz isso.
2. Fonte indisponível nunca vira "inativo". Fonte sem permissão, parcial, limitada, com erro ou atrasada não produz
   dormência nem órfão: produz `coverage_insufficient`.

## 6. Risco explicável (1 a 5)

`risco = min(5, 1 + soma dos pontos)`. Cada fator traz o texto que o explica.

| Fator | Pontos |
|---|---|
| Permissão ampla alcançável por token de aplicativo (`*.ReadWrite.All`, `RoleManagement.*`, `Mail.Send`, `Sites.FullControl.All`, `Application.ReadWrite.*`, `AppRoleAssignment.ReadWrite.All`, `Directory.AccessAsUser.All`, `full_access_as_app`) | 2 |
| A mesma permissão ampla, só em nome de usuário (delegada) | 1 |
| Lê e envia no mesmo contexto (combinação só dentro do contexto, §3.1) | 1 |
| Permissão excessiva | 1 |
| Órfão | 1 |
| Sem decisão de governança, ou proibido | 1 |
| Conexão com credencial do autor | 1 |
| Dormente com acesso amplo concedido | 1 |

A confiança da classificação é separada do risco. Ela fica `reduced` quando há cobertura insuficiente ou autoridade
desconhecida. A ameaça de uma sessão não entra no risco do ativo (plano §11.1).

## 7. Ação de resposta (fase 3C, atrás de opção e só no simulado)

A 3C suspende uma identidade dedicada ou revoga uma concessão específica (plano §12.1, camada "Identidade e SaaS"),
sempre dentro da ordem central da resposta coordenada (`resposta-coordenada-ia.md`); não há rota avulsa. Executa só
com `OPENEDR_AI_IDENTITY_RESPONSE_ENABLED=true` **e** conector simulado (`ai_identity/response.py`, `support()`).
Com a opção desligada (o padrão), a camada fica "sem suporte" e a credencial `response` continua recusada com
`409 response_not_enabled`. O cliente do Microsoft Graph está implementado e fica desligado e "não verificado" até o
roteiro de prova (`resposta-coordenada-ia.md` §10.1).

### 7.1 Pedido

| Campo | Conteúdo |
|---|---|
| `order_id` | A ordem central assinada (§12.1), com repetição idempotente |
| `tenant_id`, `connector_id` | O conector com credencial `response` própria |
| `action` | `disable_identity`, `revoke_delegated_grant` ou `remove_app_role_assignment` |
| `target` | `{principal_external_id, grant_external_id?, resource_id?, expected: {account_enabled?, permission?, consent_type?}}`. Antes de agir, o executor relê o alvo e compara com `expected`. Uma divergência recusa com `target_changed` |
| `shared_impact` | Quem mais usa a identidade (agentes com o mesmo `run_as`). A ordem mostra isso antes da autorização |
| `reason`, `requested_by`, `approved_by`, `expires_at` | Como na contenção da 2B |

### 7.2 Recibo

| Campo | Conteúdo |
|---|---|
| `state` | `pending`, `accepted` (o provedor aceitou o pedido), `confirmed` (uma releitura do provedor mostra o efeito), `failed`, `expired` ou `unsupported` |
| `provider_request_id` | O id da requisição no provedor, para auditoria cruzada |
| `confirmed_by` | Prova do efeito: releitura de `accountEnabled=false`, ou concessão ausente em `oauth2PermissionGrants` ou em `appRoleAssignedTo` |
| `residual_validity` | Quanto tempo os tokens já emitidos ainda podem valer (§7.3) |
| `still_possible` | Os acessos que continuam possíveis: outros caminhos do mesmo sujeito, sessões em curso, tokens emitidos |
| `at`, `latency_ms` | A hora e o atraso entre o pedido e a confirmação |

### 7.3 Validade residual e confirmação no provedor

- **Um pedido aceito não comprova a revogação.** O recibo só fica `confirmed` depois de reler o objeto no provedor.
- Após desabilitar ou remover a concessão, os tokens de acesso já emitidos continuam válidos até expirar: em média de
  60 a 90 min. A documentação do Graph diz isso literalmente para a revogação de `oauth2PermissionGrant`.
- A avaliação contínua de acesso (CAE) para identidades de carga de trabalho revoga na hora ao desabilitar ou
  apagar a identidade, mas com quatro limites:
  - só vale para o Microsoft Graph;
  - só para service principal de um único tenant, sem identidade gerenciada;
  - exige cliente que declare `cp1`;
  - o token CAE pode durar até 24 h quando não há evento de revogação.
- O recibo informa `residual_validity` com o teto do caso (`PT90M` sem CAE e `PT24H` com CAE sem evento) e marca
  `still_possible` com os tokens emitidos até lá.

## 8. Ligação com o endpoint (2A)

| Ligação | Como se forma | Validação |
|---|---|---|
| Sujeito → ativo do endpoint | `POST /api/ai/identities/{kind}/{id}/links`, com dispositivo, `asset_id` e evidência textual. `basis = analyst_confirmed` | O ativo precisa existir no inventário de IA do tenant (feed `inv_ai_asset_changes`). Vínculo duplicado é idempotente |
| Agente → identidade de execução | `POST /api/ai/identities/agent/{id}/run-as`, com o id da identidade e a evidência | Passa a valer na autoridade do agente |

- `exact_identifier` fica reservado para o vínculo automático por identificador presente nas duas fontes, como o
  `client_id` OAuth de um servidor MCP igual ao `appId` de uma identidade. O inventário 2A não exporta URL nem
  `client_id`, então não há vínculo automático nesta fase.
- **Nunca por nome parecido:** nenhuma rotina compara nomes.

## 9. API

Leitura com o papel `analyst` (os dados revelam hábitos de trabalho, como no contrato do agente §8). Configuração dos
conectores e decisão de governança com `admin`. Vínculos com `responder`.

| Rota | O que faz |
|---|---|
| `GET /api/ai/identities?kind=&state=&q=` | Lista de agentes e identidades: estados, risco, fatores e conector. `counts.by_state` usa o mesmo predicado do filtro `state` |
| `GET /api/ai/identities/{kind}/{id}` | Detalhe: as cinco relações, os contextos com caminhos e condições, os estados com razões e evidências, os responsáveis, a aprovação, os vínculos e a saúde dos conectores envolvidos |
| `PUT /api/ai/identities/{kind}/{id}/approval` (admin) | `{status, allowed[], note}`. Auditado |
| `POST /api/ai/identities/{kind}/{id}/links`, `DELETE …/links/{link_id}` (responder) | Vínculo com o endpoint: `{device_id, asset_id, evidence}`. O ativo precisa estar no inventário de IA do host (2A, janela do inventário); senão `422 asset_not_found`. Repetir o mesmo vínculo devolve 200 sem duplicar. Auditado |
| `POST /api/ai/identities/agent/{id}/run-as`, `DELETE …/run-as/{principal_id}` (responder) | Identidade de execução confirmada: `{principal_id, evidence}`, só uma identidade lida do mesmo tenant. Auditado |
| `GET /api/ai/connectors` | Conectores com a saúde (`ok`, `degraded`, `no_permission`, `delayed`, `never`), os recursos e as razões. A configuração vai só para `admin` |
| `GET /api/ai/connectors/kinds` | A declaração (`ConnectorSpec`) de cada tipo |
| `POST /api/ai/connectors` (admin) | Cria o conector. O modo `simulated` é recusado em `production` |
| `PATCH /api/ai/connectors/{id}` (admin) | Muda configuração, intervalo, atraso, janela ou habilitação |
| `PUT /api/ai/connectors/{id}/credential` (admin) | `{secret, purpose: "read"}`. Grava cifrado e devolve só a descrição |
| `POST /api/ai/connectors/{id}/sync` (admin) | Sincroniza agora. Auditado |

### 9.1 Saúde do conector

A primeira regra que se aplica:

1. `never`: nenhuma tentativa ainda;
2. `no_permission`: sem credencial, ou o token ou um recurso `core` respondeu 401 ou 403;
3. `degraded`: os recursos `core` foram lidos, mas um recurso complementar ficou `partial`, `forbidden`, `throttled`
   ou `error`;
4. `delayed`: a última leitura completa dos recursos `core` passou do atraso máximo (`max_lag_min`);
5. `ok`.

Métricas (laço de manutenção da API, a cada 30 s, com a mesma derivação): `openedr_ai_connectors{status}` (conectores
habilitados em cada estado) e `openedr_ai_connector_oldest_success_seconds` (idade da leitura completa mais antiga).
Alerta `OpenEDRAiConnectorUnhealthy`: algum conector `degraded`, `no_permission` ou `delayed` por 30 min (runbook "AI
connector unhealthy" em `docs/OPERATIONS.md`). Teste: `tests/test_ai_identity.py::test_connector_health_gauges_count_each_state`
e o promtool.

## 10. Não verificado e roteiro de prova em tenant real

Sem tenant real, os itens abaixo continuam **não verificados**. O provedor simulado reproduz o formato documentado,
não o comportamento real.

| Item | Como provar |
|---|---|
| `/servicePrincipals/delta` v1.0 traz identidades de agente | Criar uma identidade de agente num tenant de homologação e comparar o delta com a listagem `microsoft.graph.agentIdentity` |
| Permissão mínima que devolve `accountEnabled` do dono por `/owners` | Repetir com e sem User.Read.All |
| Atraso de `servicePrincipalSignInActivities` | Autenticar a identidade num horário anotado e medir quando o carimbo aparece. Repetir 10 vezes |
| `$top` máximo de `appRoleAssignments` e `oauth2PermissionGrants` | Ler com `$top` crescente |
| Papel mínimo do Dataverse para `bots` e `botcomponents`, e `ChangeTrackingEnabled` nessas tabelas | `EntityDefinitions?$filter=ChangeTrackingEnabled eq true` e um papel personalizado só com leitura |
| Nome do lookup do agente em `conversationtranscript` (`_bot_conversationtranscriptid_value`) | Ler uma transcrição real com `$select` vazio |
| Coluna da credencial do autor ou do usuário nas conexões | Conferir `botcomponent` e `connectionreference` de um agente com as duas opções |
| Vínculo `bot` → Agent ID sem chamada delegada | Conferir se o Agent 365 (`copilot/admin/catalog/packages`, licença própria) está disponível no tenant |
| Limites reais e latência de cada recurso | Medir p50 e p95 por recurso numa sincronização completa e numa incremental, e registrar os 429 |
| Escrita no Graph (desabilitar SP, revogar escopo delegado, remover atribuição de papel), atraso até a releitura e validade residual real dos tokens | Roteiro de `resposta-coordenada-ia.md` §10.1, com o aplicativo de resposta separado do de leitura |

Para promover, rodar a matriz acima, gravar ambiente, data, revisão e resultado e trocar cada linha "não verificado"
pelo dado medido.
