# Motor comportamental em modo sombra

Lado da plataforma do contrato do agente `docs/contratos/comportamental.md` (e a §20 do
`docs/CONTRATO_BACKEND_v1.md` do agente). O motor comportamental do agente reconhece sequências de comportamento
suspeito no host com o pacote de regras assinado que vai no payload. Em **modo sombra** cada detecção chega à
plataforma como **observação**, só para medir o falso positivo de cada regra: nunca é alerta, nunca abre caso nem
incidente e nada é feito no host (sem encerrar processo, bloquear ou pôr em quarentena).

## 1. Política: chunk `behavior`

- Seção **Motor comportamental (modo sombra)** da política **Proteção contra ameaças** (`behavior` no conteúdo):
  `mode` (`off` ou `shadow`) e `disabled_rules` (o kill-switch por regra, ids `OEDR-BHV-NNNN`).
- Valor recomendado (secure defaults) desde 29/11/2026: `{"v":1,"mode":"shadow","disabled_rules":[]}` (decisão
  do dono: "habilitar o behavior por padrão"). Motivo: um honeypot Linux exposto foi comprometido (força bruta de
  SSH até root, persistência por cron, systemd, usuário e chave SSH, agente morto) e as regras que cobrem tudo isso
  não rodaram porque a política estava com `mode=off`. Sombra e não alerta: o modo do motor só oferece
  `off`/`shadow`, e uma regra chega a alerta pela promoção por regra (§1.2), depois de medida.
  - Recebem a sombra: a política nova criada sem cópia, as políticas base de um tenant novo (`policy/base.py`,
    `recommended()`) e o botão **Restaurar recomendado** do campo Modo no formulário.
  - **Não mudam** as versões já guardadas: a migração Alembic `0051_behavior_policy.py` gravou a seção desligada
    nas versões existentes (como a 0036 fez com o RansomGuard) e nenhuma migração liga a sombra depois. Ligar numa
    política existente é uma versão nova publicada por um administrador; até lá o campo aparece como **Não
    recomendado** no formulário e a política conta como fora do recomendado na lista.
  - Uma versão guardada sem a seção (antes da 0051) e o agente sem o chunk continuam `off`
    (`types.LEGACY_SECTIONS`).
- `alert` é reservado no contrato (fase L2/W2) e o agente desta versão o aplica como `shadow`: a plataforma não o
  oferece nem o aceita.
- Esquema estrito (`openedr/policy/behavior.py`, espelho do `BehaviorPolicy::parse` do agente): chave desconhecida,
  id fora do formato ou repetido e mais de 4.096 ids recusam a versão ao salvar (400). O teto de 64 KiB vale antes:
  na prática cabem cerca de 4.000 ids (cada um ocupa 16 bytes no JSON).
- Mudar o modo ou a lista não é mudança "arriscada" (não espera segundo administrador): a sombra só observa, e o
  kill-switch precisa valer rápido para calar uma regra ruidosa.
- O chunk é o 17º tipo, **último** na ordem de assinatura (`… < av_suppress < ransomguard < behavior`;
  `compiler.SUPPORTED_KINDS`, `signer/src/policy.rs`), e só vai a agentes que anunciam `behavior` em
  `<policy chunkKinds>` (o agentd Linux anuncia; um agente que não conhece o tipo recusaria o manifesto inteiro).
  Sempre que anunciado, sai com o modo atual (também `off`), para que desligar chegue ao host.
- O signer valida o chunk com o parser do próprio agente (`sensor_wire::behavior`, vendorizado do commit `3f516ce`
  do agente; `signer/vendor/VENDORED.md`).
- Windows: até o cloud agent anunciar o chunk, o modo vem do DWORD local `Behavior\Mode` (contrato §1.1); a seção
  aparece como Linux no formulário.

### 1.1 v2 (modo por regra) e v3 (permissão de resposta e trava)

Contrato do agente §1.2 e §1.3; espelho em `openedr/policy/behavior.py`. A versão do fio (`v`) **vem do conteúdo**,
nunca é escolhida à mão: com `contain_ai_instance` = 4 (§1.1.1), com outra resposta = 3, com `rules` = 2, sem = 1.

```json
{"v": 3, "mode": "shadow", "disabled_rules": [],
 "rules": {"OEDR-BHV-0001": {"mode": "alert", "version": 3, "response": ["kill_process"]}},
 "response": {"enabled": false, "dry_run": true, "max_per_min": 5}}
```

| Campo | Valores | Observação |
|---|---|---|
| `rules.<id>.mode` / `.version` | `off`/`shadow`/`alert`, inteiro ≥ 1 | v2: o modo de UMA regra numa versão; `alert` só aqui. Versão diferente da carregada no agente = vale o modo do motor |
| `rules.<id>.response` | lista de `kill_process` (`RESPONSE_ACTIONS`), sem repetição | v3: a ação que o portão do agente pode propor para a regra NAQUELA versão. **Só com `mode=alert`**. Vazia/ausente = nenhuma (e não vai no fio) |
| `response.enabled` | `true`/`false`, padrão `false` | v3: a trava global. Sem o objeto `response`: desligada |
| `response.dry_run` | `true`/`false`, padrão `true` | `true`: o agente só registra o que SERIA feito |
| `response.max_per_min` | 1 a 60, padrão 5 | teto de ações por minuto no host; estourou = disjuntor aberto até uma política mais nova |

- Esquema estrito como o do agente: booleano e inteiro sem coerção (`"true"`, `1.0`, `true` no teto recusam), ação
  fora do vocabulário ou repetida, `response` numa regra que não é `alert` e chave desconhecida recusam a versão
  (400). Os três campos de `response` sempre vão explícitos no fio (o agente exige `enabled`).
- **Rebaixamento por dispositivo** (`compiler._behavior_downgraded_ref`, `behavior.for_versions`): o agentd anuncia
  `<policy behaviorPolicyVersions="1,2,3">` (o cloud agent Windows, `1,2`). Quem anuncia `3` recebe o chunk como
  está; quem anuncia `2` mas não `3` recebe a v2 **sem nenhuma resposta** (`to_v2`: sai `response` e todo
  `rules.*.response`; sem `rules` sobra a v1); quem não anuncia `2` recebe a v1 (`to_v1`). Um agente que não lê a v3
  recusaria a política **inteira**. O chunk rebaixado é outra entrada do CAS, a política guardada não muda, e o
  gateway recompila o dispositivo quando o anúncio muda (`behavior_v2_announced`/`behavior_v3_announced` na chave).
- Nada é executado no host só por esta política: o portão do agente (`MOTOR_COMPORTAMENTAL.md` §13.1) decide, com o
  dry-run por padrão. `kill_process` ainda não tem executor (`no_executor`).
- **Como gravar** pela API (o console usa as telas da §1.2): `POST /api/policies/{id}/versions` com
  `{"content": {"behavior": {...}}, "note": "..."}` numa política Proteção contra ameaças e depois
  `POST /api/policies/{id}/versions/{n}/publish`. O conteúdo inteiro de `behavior` é a fonte; `GET` da versão
  devolve o normalizado (com `v` derivado e os padrões de `response` explícitos). Leitura auxiliar:
  `behavior.promoted(chunk)` (regras em `alert` e versão), `behavior.permitted(chunk)` (regra → versão e ações) e
  `behavior.response_latch(chunk)` (a trava como o agente a lê).

#### 1.1.1 v4: conter o agente de IA

Contrato do agente §1.4. A v4 é a v3 com mais uma ação em `rules.<id>.response`: `contain_ai_instance`, que encerra o
agente de IA de onde veio a detecção (a raiz da instância e os filhos dela).

- **Versão.** Só a presença da ação faz o `v` valer 4. A política que não a usa sai com os mesmos bytes de antes.
- **Quem recebe.** Quem anuncia `4`. Quem lê até a v3 recebe o mesmo chunk sem essa ação (`behavior.to_v3`), e a tela mostra
  as regras afetadas (`devices[].containment_dropped`).
- **Regra de sequência.** O agente só aceita a ação de uma sequência correlacionada pela instância do agente de IA; das
  outras, recusa com `not_instance`. A console a oferece só para as de `behavior.INSTANCE_SEQUENCE_RULES`, a lista do pacote
  de 24/12/2026. Atualize-a quando o pacote ganhar outra.
- **Fora do dry-run** o agente do Linux exige também o aceite de prevenção assinado. O do Windows só simula, qualquer que
  seja a política: a tela mostra o `responseDryRun` que cada dispositivo informa.
- **Resultado** (`RESPONSE:<regra>`, `openedr/alerts.py`): `audit` (simulação), `ordered` (em andamento: o sensor entregou o
  pedido e nada foi encerrado ainda), `contained`, `partial`, `failed` e `refused`, com o motivo. O pedido e o resultado são
  dois alertas com a mesma `detection_id`.
- **O manifesto leva sempre o `device_id`**: o responder recusa a contenção sem ele. O assinador nunca assina um manifesto
  sem dispositivo (`signer/src/policy.rs`, `signer/tests/policy.rs`).
- **O assinador** valida o chunk com o parser do agente: atualize `signer/vendor` antes de publicar uma v4, ou o manifesto
  fica `failed`.
- **Não verificado:** a contenção automática com um agente de IA real.

### 1.2 Telas de promoção e de resposta (console)

Duas abas do detalhe de uma política **Proteção contra ameaças** (`web/src/pages/policies/BehaviorPromotion.tsx` e
`BehaviorResponse.tsx`; backend `openedr/policy/promotion.py` e `openedr/api/routes_behavior_policy.py`). Nenhuma
aplica nada sem confirmação: as duas criam uma **versão em rascunho** a partir do conteúdo **em vigor** (a versão
publicada; sem ela, o da política base) e publicar é um segundo passo confirmado (o `publish` de sempre).

**Promoção a alerta.** Entrada: o `sombra.json` (runbook do agente `docs/eficacia/LABORATORIO_E_SOMBRA.md`
§6–§7), de uma de duas origens, com a mesma revisão, o mesmo diff, a mesma confirmação e a mesma auditoria:

- **Gerado pela plataforma** (seção "Revisar regras em observação", botão "Gerar proposta", `POST …/behavior/promotion/generate`,
  `openedr/policy/shadow_measure.py`): o mesmo cálculo do `medir.py` sobre as próprias observações em sombra
  (ClickHouse `ev_av`, `kind=behavior_observation`, deduplicadas por `detection_id`), na janela pedida (1 a 90 dias
  inteiros em UTC, padrão 7, fim padrão hoje 00:00 UTC), só dos dispositivos para os quais esta política é a
  efetiva e que rodam a plataforma medida (Linux ou Windows). Mede por regra as observações por dia e por host, os
  hosts distintos e as observações por host por dia sobre os hosts **saudáveis** em sombra (o `<behavior/>` do
  último status: em sombra, no pacote de referência, sem `engineFailures`, descartes na fila e observações caladas
  dentro dos limites), e os processos mais frequentes (contagem da janela). Os critérios são os de
  `ci/eficacia/sombra/criterios-promocao.json`, embutidos sem alteração em
  `openedr/data/behavior_promotion_criteria.json` (agente a165eb0, PR #62), e o catálogo de regras do pacote é o
  `docs/MATRIZ_ATTACK_COMPORTAMENTAL.json` do agente (0f1d7a2: ATT&CK v20.1, 239 regras) em
  `openedr/data/behavior_rules_matrix.json`; o relatório diz as duas fontes em `origem`. Os critérios são por regra e
  versão: as técnicas só aparecem no relatório (`tecnicas`), e a troca da v18.1 pela v20.1 não muda nenhuma decisão
  (teste em `tests/test_behavior_shadow_measure.py`). Laboratório (`resultados.json` do laboratório do ART) e revisão humana
  das regras experimentais (`revisadas.json`) não são dados da plataforma: o administrador os anexa, nos formatos
  do `medir.py`. Sem eles nenhuma regra é proposta e cada uma diz por quê, como no `medir.py`. Gerar não grava
  nada; a auditoria da promoção registra `origin: "plataforma"`.
- **Importado** (upload ou colado): o `sombra.json` que o `ci/eficacia/sombra/medir.py` do repositório do agente
  grava. A auditoria registra `origin: "arquivo"`. A `proposta-politica-behavior.json` sozinha é recusada: não traz a
  evidência.

Para trocar os critérios ou o catálogo, copie de novo os dois arquivos do agente e atualize o commit e o SHA-256 em
`shadow_measure.py` e no teste `test_behavior_shadow_measure.py::test_the_criteria_are_the_agent_repositorys_file_unchanged`.

- **Validação do formato** (`promotion.parse_report`, 400 `invalid_proposal`): `formato` 1, `tipo`
  `medicao-sombra`, ids `OEDR-BHV-NNNN` sem repetição, números sem coerção, ≤ 4 MiB, e o relatório coerente consigo:
  as `promovidas_na_proposta` são exatamente as regras `promocao.elegivel`, nenhuma com motivo de recusa nem já
  promovida, nenhuma com recusa global, e a `proposta` é um chunk `behavior` válido que fixa cada uma em `alert` na
  `versao_pacote`. A lista de hosts do relatório (com hostname ou apelido) nunca é guardada.
- **Critérios pelo menos tão estritos quanto os da plataforma** (`promotion.laxer_criteria`, 400
  `invalid_proposal`): os `criterios` com que o relatório foi medido (`medir.py --criterios`) são comparados campo a
  campo com os embutidos (`shadow_measure.load_criteria()`, os mesmos da geração). Mínimos (`janela_min_dias`,
  `hosts_min`, `taxa_laboratorio_min`) não podem ser menores, máximos (`obs_por_host_dia_max`, `hosts_distintos_max`,
  os de `saude_host`) não podem ser maiores, exigências (`exigir_*`, `laboratorio_mesmo_pacote`) não podem ser
  `false` quando a plataforma exige, e `confianca_permitida` tem de ser um subconjunto. Campo ausente, desconhecido,
  de outro tipo ou sem direção conhecida (`promotion.CRITERIA_DIRECTIONS`) também recusa. A mensagem lista cada campo
  mais frouxo. Critério mais estrito é aceito.
- **Evidência por regra**: versão medida e a que a frota informa, observações, hosts distintos, observações por host
  por dia (o falso positivo), laboratório (detectados/executados), revisão humana (versão e revisor), e as regras
  que a medição deixa em sombra com o motivo.
- **Conferência da plataforma** (`promotion.evaluate`): **bloqueia** a regra quando a frota informa outra versão dela
  (a `rule_version` da observação mais nova do tenant nos últimos 30 dias, `ev_av`), quando ela está no kill-switch
  desta política ou já em alerta na mesma versão, e bloqueia todas com o motor `off` na política. **Sinaliza**
  (sem bloquear): regra sem observação recente (a plataforma não sabe a versão do pacote; o agente só aplica o alerta
  na mesma versão), pacote medido que nenhum dispositivo da política informa (`<behavior pack>`), medição de mais de
  14 dias, Data Lake fora, medição do Windows (sem destino ainda), versão mais nova que a vigente ainda não publicada.
- O administrador marca as regras a aceitar (só as propostas e não bloqueadas) e escreve um **motivo para cada
  proposta que deixa de fora**; vê o diff (`rules.<id>` antes → depois) e então confirma. Só entra
  `rules.<id> = {"mode": "alert", "version": N}` das aceitas: o modo do motor e o kill-switch da política não mudam;
  uma regra que estava em alerta noutra versão passa para a nova e perde a permissão de resposta.
- Gravar (`POST …/behavior/promotion`) exige `confirm: true`, o SHA-256 que a pré-visualização mostrou (409
  `proposal_changed`) e a versão publicada de onde ela partiu (409 `stale_base`); as conferências rodam de novo
  (409 `not_acceptable`). **Auditoria** `policy.behavior_promotion`: quem (ator), quando, a versão criada e a de
  partida, o `proposal_sha256` (do arquivo como foi importado: `sha256sum sombra.json`, ou do relatório gerado), a origem
(`plataforma` ou `arquivo`), a plataforma, a janela e o
  pacote medidos, as regras aceitas, recusadas (com o motivo) e bloqueadas (com a razão), e os avisos. Subir uma
  regra a alerta numa versão (de ausente/`off`/`shadow`, ou para outra versão da regra) é **mudança arriscada**
  (`types._behavior_risky`): a publicação leva o diff na auditoria e, com o segundo administrador exigido no tenant,
  espera a aprovação dele. Isso vale também para voltar (rollback) a uma versão antiga que tinha a regra em alerta.
- **Só a promoção sobe uma regra a alerta.** A rota genérica `POST /api/policies/{id}/versions` (formulário de
  configurações, aba de resposta, API) recusa com 409 `promotion_required` (`routes_policies._require_no_promotion`,
  `promotion.elevations`) a versão que põe uma regra em `alert` numa versão em que a política ainda não a tem em
  alerta (nem na versão publicada nem na última versão não rejeitada, que é o rascunho da promoção enquanto ele não é
  publicado), e a que dá permissão de resposta a uma regra que não está em alerta naquela versão na versão publicada.
  A comparação é com o que a política já guarda, nunca com algo do corpo da requisição. Descer o modo (alerta →
  sombra/off ou tirar a regra), o kill-switch e as demais mudanças continuam livres.

**Resposta automática.** A trava global (`response.enabled`), o dry-run, o teto por minuto (1 a 60) e a permissão
`kill_process` por regra e versão, só para regras **já em alerta na versão em vigor**. O aviso de risco fica sempre
visível: a ação automática pode encerrar um processo legítimo; ligue primeiro em dry-run; esta versão do agente não
tem executor (fora do dry-run ele responde `no_executor`). Ligar a trava, sair do dry-run e acrescentar uma ação
são **mudanças arriscadas** (`types._behavior_risky`, dentro de `risky_changes`): o console pede a confirmação
digitada (`ACEITO O RISCO`) para criar e para publicar a versão, a auditoria da publicação leva o diff
(`behavior.response`, `behavior.rules`) e, com "Exigir aprovação de um segundo administrador" ligado no tenant, a
versão espera a aprovação de outro administrador (independente do autor e de quem pediu a publicação, R4-02).
Desligar qualquer uma delas não é arriscado. Abaixo, por dispositivo da política (`GET …/behavior/response`): a
versão do chunk que recebe (sem a v3 não há resposta), trava, dry-run, disjuntor, propostas / recusadas / em
dry-run / executadas e as recusas por motivo do último status, com os totais.

## 2. Observações: `av_events` `kind=behavior_observation`

- Guardadas como qualquer linha do `av_events`: `events` (todas as colunas) e `ev_av` (colunas novas na migração
  ClickHouse `0012_behavior_observation.sql`: `detection_id`, `rule_version`, `rule_title`, `confidence`, `mitre`,
  `mitre_primary`, `mitre_tactics`, `mode`, `behavior_scope`, `behavior_first_ts`, `behavior_last_ts`,
  `behavior_pack`, `behavior_chain`, `behavior_chain_rejected`). Pesquisáveis no Data Lake (exceto a cadeia).
- **Deduplicação por `(dispositivo, detection_id)`** além do `event_id`: o gateway deriva o id da linha do
  `detection_id` (`bhv-<16 hex>`), então a mesma detecção reenviada com outro `event_id` cai na mesma linha; as
  consultas contam `uniqExact(detection_id)` por dispositivo.
- **Nunca alerta**: `alerts.candidates` pula o tipo antes de qualquer outra regra, em qualquer `severity`.
- **Validação do `behavior_chain`** (`openedr/behavior.py`, o `BehaviorChain::validate` do agente): ≤ 8 KiB, 1 a 16
  passos com `n` crescente, `kind` do vocabulário (os 28 de `sensor_wire::behavior::STEP_KINDS`, `process_fork`
  e, de 14/12/2026, `os_event`, `mount` e `file_setattr` inclusive: antes deles, a cadeia com um desses passos era
  descartada; o teste compara com o `sensor_wire` vendorizado no signer e, com `OPENEDR_AGENT_SOURCE`, com o do
  agente), `ts` RFC 3339 UTC com 9 casas, `pid`/`count` ≥ 1, guids como
  token, `truncated` coerente, e evidência **só** com as chaves da lista permitida (§3.3) e seus formatos (IP
  literal, octal, SHA-256 minúsculo, tetos de 256/64 caracteres, sem caractere de controle). Cadeia inválida: a linha
  é guardada **sem** a cadeia, com o motivo em `behavior_chain_rejected` (log `behavior_chain rejected` e métrica
  `openedr_gateway_behavior_chains_rejected_total`); o lote e a linha nunca são recusados. Um
  `behavior_chain_rejected` mandado pelo agente é descartado.

## 3. Console

- **Dispositivo → Eventos → Motor comportamental (modo sombra)** (`web/src/pages/devices/DeviceBehaviorCard.tsx`,
  analista ou acima): o aviso "Modo sombra: só observação", a saúde do motor (`<behavior/>`), a contagem por regra
  no período (clicar na regra filtra a lista) e as observações com regra, título, gravidade e confiança, ATT&CK e a
  cadeia passo a passo (passo, tipo, horário, PID e a evidência permitida). Uma cadeia descartada diz o motivo.
- **Política**: a seção aparece no editor da Proteção contra ameaças (metadados de `GET /api/policy-types`).

## 4. API

| Método | Caminho | Quem | Parâmetros | Resposta |
|---|---|---|---|---|
| GET | `/api/devices/{id}/behavior` | analista+ | `days` (1–90, padrão 7), `rule_id`, `limit` (≤ 200) | `{notice, days, since, until, engine, policy_versions[], policy_version_sent, response_refused_by{}, available, counts[], items[]}`: a saúde do motor, as versões do chunk que o agente anuncia e a que a plataforma lhe manda, as recusas do portão de resposta por motivo, a contagem por regra e as observações mais novas (uma por `detection_id`) |
| GET | `/api/behavior/observations/counts` | analista+ | `days` (1–90) ou `since`/`until` (ISO-8601, até 90 dias), `device_id`, `rule_id`, `by` (`rule` ou `device`) | `{notice, since, until, by, available, items[], total}`: observações por regra (e dispositivo, com `hostname`), dispositivos, título, gravidade, confiança, primeira e última |

Com o Data Lake fora, as duas respondem `available: false` (nunca erro).

Na política (§1.2; Proteção contra ameaças, 409 `wrong_type` noutro tipo):

| Método | Caminho | Quem | Corpo | Resposta |
|---|---|---|---|---|
| POST | `/api/policies/{id}/behavior/promotion/generate` | admin | `{platform?: linux\|windows, days? 1–90 (7), until? AAAA-MM-DD, pack? builtin:<12 hex>, laboratory?: [resultados.json…] (≤ 16), reviews?: revisadas.json}` | `{report (o sombra.json, com origem), sha256, window, hosts, complete, global_refusals[], proposed[]}`; nada é gravado; 400 `invalid_input` (arquivo anexado fora do formato, janela no futuro) |
| POST | `/api/policies/{id}/behavior/promotion/preview` | admin | `{report, accepted?}` | `{sha256, platform, window, reference_pack, hosts, criteria, packs, global_blockers[], warnings[], rules[], base_version, latest_version, accepted[], diff[], content, risky_changes[]}`; nada é gravado; 400 `invalid_proposal`, 409 `not_acceptable` |
| POST | `/api/policies/{id}/behavior/promotion` | admin | `{report, sha256, base_version, accepted[], refusals{id: motivo}, note, confirm: true}` | 201 a versão em rascunho + `promotion{sha256, accepted, refused, diff}`; 409 `proposal_changed`, `stale_base`, `not_acceptable` |
| GET | `/api/policies/{id}/behavior/response` | analista+ | — | `{published_version, mode, latch, promoted, permitted, actions, devices[≤500]: {hostname, policy_version_sent, receives_response, reports_gate, engine, refused_by}, total, truncated, totals, refused_by}` |

## 5. Status: `<behavior/>`

Guardado no `status_snapshot` do dispositivo (`status_xml.parse_behavior`), como os outros elementos: só os modos
(`mode` `off|shadow`, `policyMode` `off|shadow|alert`), `policyRev`/`pack` como token e os contadores inteiros do
contrato §4; o resto é descartado. Aparece no cartão do dispositivo e em `engine` do endpoint do dispositivo.
Atributo ausente = agente anterior (não é erro). O elemento tem ~60 atributos, então o teto genérico de 32 por
extensão não vale para ele (`status_xml.EXTENSION_MAX_ATTRS`); antes disso, tudo depois de `execIdentityKernel`
(inclusive os contadores v2) era cortado.

| Grupo | Atributos guardados |
|---|---|
| v2/L2 | `policyVersion`, `rulesAlert`, `rulesOverrideStale`, `alerts`, `alertsDropped` |
| Canal `behavior-rules` | `packSource` (`builtin`/`channel`), `packSequence`, `packSwaps`, `packRefused`, `packFallbacks`, `packError` (token ≤ 64), `partialsDroppedSwap`, `packWeights` (12 hex minúsculos do SHA-256 do `weights.json` do pacote; ausente = sem pesos, a linha "Pesos das marcas" do cartão nem aparece) |
| v3, portão de resposta | `responseLatch` (`on`/`off`), `responseDryRun` (`true`/`false`), `responseBreaker` (`closed`/`open`), `responseMaxPerMin`, `responseRulesPermitted`, `responseProposed`, `responseRefused`, `responseRefusedBy` (`motivo=n,…`, só os códigos de `RESPONSE_REFUSALS`), `responseDryRunActions`, `responseExecuted`, `responseBreakerTrips` |
| Fontes ETW do Windows | `sourceEventsFiltered`, `sourceEventsDropped` |

A entrega do canal `behavior-rules` (só Linux, `av_content_v4`, o pacote com `weights.json` só a anéis cujos hosts
todos anunciam `<policy behaviorRulesAbi="2">`) está em `content-rings.md` §1.2.

## 6. Pendências

- Nenhuma regra de saúde (`device_health`) ainda olha o `<behavior/>` (por exemplo `engineFailures` > 0 ou
  `observationsDropped` crescendo): o dado está guardado e visível; o critério de alerta de saúde fica para quando
  houver medição em campo.
- A contagem da frota por regra está na API (`/api/behavior/observations/counts`); no console aparece por
  dispositivo (Eventos), na história do incidente (por processo), no Data Lake (`av_events`,
  `kind=behavior_observation`) e na promoção da política ("Revisar regras em observação"). Com a sombra no padrão
  (29/11/2026) as observações passam a chegar de toda política nova, mas nenhuma tela da frota as reúne nem avisa o
  analista: a tela da frota (e um aviso que não seja alerta) segue pendente.
- `alert` no motor inteiro não existe na plataforma; a promoção a alerta é por regra e versão (v2, §1.1) e o alerta
  L2 chega pelo feed `detections`.
- A plataforma não conhece o mapa regra → versão do pacote em uso: a conferência da promoção usa a versão da
  observação mais nova (uma regra que nunca disparou fica só sinalizada, e uma versão nova que ainda não disparou
  não é vista; o agente protege pela versão fixada, `rulesOverrideStale`). Subir o teto por minuto não é arriscado.
  O alerta `RESPONSE:OEDR-BHV-*` do portão ainda não é ligado à detecção pelo `detection_id`.
- Do `<behavior/>` ainda não são guardados os atributos L3 (`eventsLateAccepted`, `clockSource`, `rulesOmitted`,
  `sources`, `sourcesMissing`, `execIdentity*`) nem os `<rule/>` por regra.
