# Visão geral da governança de IA

A primeira tela de *Governança de IA*: o que espera uma pessoa, que agentes de IA há e quais olhar primeiro, onde a
organização está coberta e o que mudou. Módulo `backend/openedr/ai_overview.py`; rotas em `api/routes_ai.py`; testes em
`backend/tests/test_ai_overview.py`.

| Rota | Papel | O quê |
|---|---|---|
| `GET /api/ai/overview?days=7` | analista | o painel; `days` é 1, 7 ou 30 (outro valor: 400) |
| `GET /api/ai/overview/hosts?days=7&state=governed` | analista | os hosts por trás de `coverage`; `state` é `governed`, `observed_only` ou `not_reporting` (sem ele, todos); `limit` (1 a 200) e `offset` |
| `GET /api/dashboard` | todos | ganha `ai: {approvals, containments_to_authorize, agents_high_risk}`, ou `null` para quem não é analista ou quando não deu para medir |

## 1. Regras

1. **Cada número abre a lista que ele conta.** A contagem sai da função ou do predicado da própria lista, e o teste
   compara cada número com o `total` dela.
2. **`null` é "não medido", nunca zero.** Se o data lake não responde uma parte, os números dela vêm `null` e o nome
   dela (`pending`, `agents`, `coverage`, `changes`, `sessions`) entra em `unavailable`. As outras seguem. Depois de
   20 s gastos, as partes que faltam são dadas por não medidas. `available: false` = nada do data lake respondeu.
3. **Número fixo de consultas**, qualquer que seja o número de hosts, agentes, sessões e ordens. Não há cache: cada
   resposta é calculada na hora (`generated_at`). Medido com 500 hosts, 50 mil ativos e 100 mil eventos de conversa:
   0,6 a 0,8 s para a visão geral, 0,2 s para a lista de hosts e 0,3 s para o painel inteiro.

| Número | Lista com o mesmo `total` |
|---|---|
| `pending.approvals` | `/api/ai/governance/approvals/pending` |
| `pending.containments_to_authorize` | `/api/ai/containments?state=awaiting_approval` |
| `pending.responses_open` | `/api/ai/response-orders?open=true` |
| `pending.exceptions` | `/api/ai/exec-trust/exceptions?state=pending` |
| `pending.profile_proposals` | as de `status = pending` em `/api/ai/exec-trust/proposals` |
| `pending.reassessments` | `/api/ai/supply-chain/assessments?status=open` |
| `agents.items[].sessions` | `/api/ai/conversations/sessions?client=<key>&days=<n>` |
| `reasons[]` de `denied_calls`, `destructive_calls`, `sensitive_data`, `injection_signals` | a mesma, com `risk=` `denied`, `destructive`, `sensitive`, `injection_signals` (conta **sessões**) |
| `reasons[]` de `high_risk_assets` | `/api/ai/assets?client=<key>&risk=high` |
| `reasons[]` de `detections` | as detecções de `/api/ai/instances?days=<n>` cuja instância aparece nas conversas do agente |
| `coverage.hosts_*` | `/api/ai/overview/hosts`, por `state`; os que não relatam são `hosts_total - hosts_reporting` |
| `coverage.sources_incomplete` | `/api/ai/health` |
| `coverage.browsers_uncovered` | `not_covered` de `/api/ai/browser/coverage` |
| `changes.*` | `/api/ai/changes?days=<n>`, com `change=` ou `risk=high` |
| `sessions.*` | `/api/ai/conversations/sessions?days=<n>`, com `risk=` |

`pending.oldest_at` é a mais antiga entre todas as pendências. Ler a visão geral abre as reavaliações das mudanças
novas, como a lista delas já faz, até 200 por leitura. Enquanto sobrar mudança por abrir (a primeira leitura de um
parque grande), `reassessments` vem `null`, e a leitura seguinte continua.

## 2. Risco de um agente

Um agente é um cliente de IA (`claude_code`, `codex`…) com sessão na janela ou com ativo no inventário agora. O risco
sai só destes motivos, sem peso nem nota:

- **fortes:** `detections` (o motor comportamental viu a instância agir), `injection_signals` (possível injeção de
  instrução), `destructive_calls`, `denied_calls`, `high_risk_assets`;
- **fraco:** `sensitive_data`.

| Risco | Regra |
|---|---|
| `high` | dois ou mais motivos fortes diferentes |
| `medium` | um motivo forte |
| `low` | só `sensitive_data` |
| `none` | nenhum |

O volume não muda a faixa: a contagem aparece no motivo. É a ordem de quem olhar primeiro, não um veredito, e nada é
bloqueado por ela. `items` traz até 8 agentes, do maior risco para o menor; `new` conta os vistos pela primeira vez na
janela (dentro da retenção). Uma detecção cuja instância não tem conversa não é atribuída a nenhum agente; ela continua
na lista das instâncias.

## 3. Estado de um host

| Estado | Regra |
|---|---|
| `governed` | relata IA e a política de ferramentas impõe nele **agora**: está em `enforce`, o agente anuncia a governança ativa e já aplicou a revisão assinada, e ao menos um cliente passa pelo gancho gerenciado ou pelo gateway |
| `observed_only` | relata IA e nada é imposto: auditoria, política que ainda não chegou, Windows (só captura e contenção), ou nenhum cliente mediado |
| `not_reporting` | nada de IA chegou dele na janela, e o agente não anuncia que relata ou não falou com a plataforma |

Um host que anuncia o inventário e está ativo conta como relatando mesmo sem dado de IA: não ter IA também é resposta.
Aí `last_report_at` vem `null`. `governed` não quer dizer que **todo** cliente do host é mediado: a cobertura por
cliente está em *Políticas › Cobertura*.

## 4. Limites

- O filtro `state` das contenções avalia as 5 000 ordens mais novas; `open=true` das respostas, as 2 000 mais novas.
- `/api/ai/health` e a lista de instâncias têm os tetos delas (50 000 linhas e 500 instâncias).
- `/api/ai/browser/coverage` conta as 500 instalações vistas por último.
