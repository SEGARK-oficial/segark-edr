# Cadeia de suprimentos de IA (governança de IA, fase 5)

Quando um ativo de IA muda (a dependência de um servidor MCP, um modelo, uma skill) ou quando uma ferramenta MCP muda
de descrição, esquema ou anotações, a plataforma abre uma **reavaliação**. Na mesma hora, ela invalida as aprovações
afetadas, mostra as exceções que ficaram incompatíveis e lista as sessões que usaram a versão anterior. A plataforma
também exporta a **AI-BOM** em CycloneDX 1.7 e mostra o **mapeamento de controles**, sem certificar conformidade.

Base:
- plano do agente `CONTROLE_APLICATIVOS_E_GOVERNANCA_IA.md` §13.2, §14.2 e marco 5 da §10;
- contrato do agente `docs/contratos/cadeia-suprimentos-ia.md` (segark-edr-agent, branch `feat/governanca-ia-5`).

Código:
- `backend/openedr/ai_supply_chain.py`;
- `backend/openedr/api/routes_ai_supply_chain.py`;
- migrações `0084` (Postgres) e `0023` (data lake).

Console: a aba **Cadeia de suprimentos** de `web/src/pages/ai/AiGovernancePage.tsx`, mais a procedência, os sinais e
o `load_risk` no painel do ativo.

## 1. O que chega do agente

O agente manda, além do que já mandava:

- **`inv_ai_asset_changes`** traz as colunas novas no fim:
  - `sha256`, a garantia da identidade (`identity`: `verified`, `pinned`, `name_only`, `unknown`);
  - `signals`: as razões dos sinais de instrução ou do `load_risk`;
  - `analysis` (`complete`, `truncated`, `timeout`, `unsupported`, `unknown_format`, `error`) e `analyzer`;
  - `provenance`, um JSON redigido;
  - `changed_aspects`: `dependency`, `permissions`, `state`, `content`, `signals`, `load_risk`.

  A plataforma lê essas colunas pelo mapa bruto de `events`, sem migração. Elas aparecem nos itens de
  `/api/ai/assets` e `/api/ai/changes`, cada um com o `bom_ref`.
- **`exec_ai_tool_calls`** traz a coluna nova `changed_fields`, só nas linhas `invalidated`. Ela diz quais campos da
  identidade da ferramenta mudaram (`description`, `inputSchema`...). A migração `0023` tipa a coluna em
  `ev_ai_tool_calls`.

Um agente anterior não manda nada disso: os campos chegam vazios e a reavaliação abre do mesmo jeito, com o motivo
"não informado".

A plataforma confere de novo a procedência que o agente mandou:
- a URL do repositório perde usuário, senha, query e fragmento;
- o `fs:` com home vira `~/…`;
- a dependência que não é `config_args` é descartada;
- a assinatura fica sempre `not_checked`.

## 2. Reavaliação na mudança

A sincronização acontece na leitura (`GET /api/ai/supply-chain/assessments`) e é idempotente: cada evento do data lake
abre no máximo uma avaliação (`uq_ai_supply_assessment_event`). Ela cobre os últimos 30 dias e até 2 000 eventos por
leitura.

| Origem | Abre quando | Atinge |
|---|---|---|
| `inv_ai_asset_changes`, `change = changed` | qualquer mudança reconciliada | servidor MCP com `dependency`, `permissions` ou motivo desconhecido: as aprovações do servidor no host, as exceções do servidor (`server_changed`) e as sessões que chamaram o servidor. Modelo e instrução: só a avaliação (`sessions_tracked = false`) |
| `ev_ai_tool_calls`, `forward_state = invalidated`, `reason = tool_identity_changed` | a identidade da ferramenta mudou | as aprovações da ferramenta com outra `toolIdentity`; as exceções que cobrem a ferramenta (`pinned_to_old_identity` quando fixadas em outra identidade, `not_pinned` quando não fixadas); as sessões que chamaram a ferramenta com outra identidade |

Regras:
- **Aprovação invalidada**:
  - `ai_tool_approval.invalidated_at`, `invalidated_reason` (`tool_identity_changed` ou `asset_changed`) e
    `invalidated_by` (a avaliação);
  - o estado vira `invalidated`, salvo se a aprovação já foi consumida;
  - a segunda aprovação (quatro olhos) de uma aprovação invalidada é recusada (`409 approval_invalidated`);
  - só a aprovação (`verdict = approve`) é invalidada; uma recusa continua valendo.

  O broker no host já invalida as aprovações e pendências quando a identidade da ferramenta muda. Para a mudança de
  dependência do servidor, a invalidação é da plataforma: a aprovação guardada no host continua vinculada à
  identidade e à versão antigas.
- **Substituição**: uma avaliação nova do mesmo sujeito (host e `asset_id`, ou `tool:<servidor>/<ferramenta>`) marca a
  aberta anterior como `superseded`.
- **Decisão** (responder ou acima): `accept`, `accept_with_exception` (exige `valid_until` nos próximos 366 dias) ou
  `reject`, com uma nota de 8 a 1 000 caracteres. Decidida, não volta (`409 already_decided`). A decisão vai para a
  auditoria (`ai_supply_assessment.<decisão>`).

## 3. AI-BOM

`GET /api/ai/supply-chain/aibom[?device_id=…][&include_hostnames=true]` devolve o arquivo
`ai-bom-<escopo>-<data>.cdx.json` (`application/vnd.cyclonedx+json`). Com `summary=true`, devolve só o resumo.

| Item | Valor |
|---|---|
| Formato | CycloneDX `specVersion` 1.7, `$schema` `http://cyclonedx.org/schema/bom-1.7.schema.json` |
| Esquema fixado | tag `1.7.2` de github.com/CycloneDX/specification; `bom-1.7.schema.json` sha256 `73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce` (os quatro arquivos e os hashes em `backend/tests/data/cyclonedx-1.7.2/README.md`) |
| Validação automática | `tests/test_ai_supply_chain.py::test_aibom_is_valid_cyclonedx_traceable_and_without_sensitive_data` valida a exportação com `jsonschema` (Draft 7) e os esquemas referenciados resolvidos pelo `$id`, sem rede, depois de conferir o sha256 de cada arquivo |
| Rastreável | `bom-ref` = `bom_ref` do ativo no inventário (`asset-` + sha256 de host e `asset_id`; o `asset_id` traz o home do usuário) |
| Componentes | modelo → `machine-learning-model`; instrução → `file`; servidor MCP → `application`; dependência declarada → `library` |
| Hash | `hashes[SHA-256]`, só o calculado pelo agente |
| Procedência | `publisher`, `group`, `version`, `purl` (npm, pypi, golang, huggingface), `externalReferences[vcs]` redigido |
| Extensões | propriedades `segark:*`; a lista vai em `metadata.properties` (`segark:extensions`, versão `segark:extensions_version`) |
| Dependências | só as declaradas na configuração (`segark:dependency_origin = config_args`); nenhuma inferida |
| Nunca | valor de variável, conteúdo de instrução, caminho com home ou usuário, credencial em URL, nome do host (só com `include_hostnames=true`) |

Limite: até 500 ativos por exportação, que é o teto da página do inventário. Uma organização maior exporta por host.

## 4. Mapeamento de controles

`GET /api/ai/supply-chain/controls` devolve o catálogo `CONTROLS_VERSION = 2026-12-21`. São 7 controles, cada um
com a evidência do produto e as referências por framework, e cada um traz o escopo, as exceções, o responsável e a
validade declarados pelo cliente (`ai_control_mapping`). O estado é:
- `undefined`: sem escopo;
- `expired`: a validade passou;
- `valid`.

A edição é por administrador: `PUT /api/ai/supply-chain/controls/{id}`.

**Não certifica conformidade.** A resposta traz o aviso (`disclaimer`), e a tela o mostra.

Versões (conferidas em 20/12/2026):
- NIST AI RMF: AI 100-1 e AI 600-1;
- ISO/IEC 42001: 2023, **não verificado** na fonte primária;
- OWASP Top 10 for LLM: 2026;
- OWASP Top 10 for Agentic Applications: 2026;
- MITRE ATLAS: v2026.11;
- MITRE ATT&CK: v20.1.

## 5. Demo

`scripts/demo/supply5.py`, chamado pelo `seed`, cria dados fictícios:
- um modelo pickle com `load_risk` alto (`pickle_dangerous_import`);
- uma skill com Unicode invisível;
- a ferramenta MCP `delete_branch` do servidor fictício, que mudou de descrição depois de aprovada por dois
  operadores. A mudança abre a reavaliação, invalida a aprovação, marca a exceção `excecao-limpeza` fixada na
  identidade antiga e lista a sessão.

## 6. Pendências

- **Cabeças de migração**: `0083` (fase 4B), `0084` (esta) e `0085` (fase 4A) partem da `0082`, e no data lake o
  mesmo vale para `0022` (4B), `0023` (esta) e `0024` (4A). Uma migração de junção integra as três depois.
- **Assinatura de pacote ou de modelo**: não verificada (`not_checked`).
- **Reavaliação automática periódica de versões em uso**: não implementada. Cobre o §14.2 do plano.
- **Exceções incompatíveis**: a revisão da política sem elas é manual, pela tela de política da governança ativa.
