# Demo local da console (dados fictícios)

Ferramenta de desenvolvimento para navegar pela governança de IA (inventário de ativos de IA e contenção da
instância de agente) como se houvesse uma frota. Não entra no build nem no deploy. Todos os dados são inventados:
os hosts `*-ficticio-*`, os usuários `ana-ficticia`, `bruno-ficticio` e afins, os caminhos sob esses homes, os
endereços de documentação e os domínios `example.net`.

## Subir e derrubar

```sh
scripts/demo/up.sh              # bancos, migrações, usuários, API, gateway, console, frota e agente simulado
scripts/demo/up.sh --sem-agente # sem o agente simulado
scripts/demo/refresh.sh         # dá mais 15 min às ordens "aguardando autorização", "autorizada" e "pendente"
scripts/demo/down.sh            # derruba processos, contêineres (tmpfs) e o estado em .state/
```

Pré-requisitos: Docker, `backend/.venv` (`uv sync`) e `web/node_modules` (`npm ci`).

| O quê | Onde |
|---|---|
| Console | http://127.0.0.1:5180/ (governança de IA em `/ai`) |
| API | http://127.0.0.1:18080 |
| Gateway dos agentes | http://127.0.0.1:18081 |
| PostgreSQL 15 / ClickHouse 24.3 | 127.0.0.1:56632 / 127.0.0.1:59323 (`openedr-demo-pg`, `openedr-demo-ch`) |
| Logs, segredos gerados e estado | `scripts/demo/.state/` (fora do git) |

Os nomes dos contêineres mudam por `DEMO_NAME` (padrão `openedr-demo`, para duas demos lado a lado) e as portas por `DEMO_PG_PORT`, `DEMO_CH_PORT`, `DEMO_API_PORT`, `DEMO_GW_PORT` e `DEMO_WEB_PORT`. O console
não usa a 5173 do `vite.config.ts` porque ela costuma estar ocupada por outro projeto; a porta vai na linha de
comando do vite.

## Usuários de demo

Senhas de demo, impressas pelo `up.sh` e válidas só neste ambiente descartável. O tenant de demo não exige MFA nem
troca de senha.

| Usuário | Papel | Para quê |
|---|---|---|
| `admin@demo-ficticia` / `demo-admin-2026` | admin | administração |
| `ana-ficticia@demo-ficticia` / `demo-ana-ficticia-2026` | responder | pede a contenção |
| `bruno-ficticio@demo-ficticia` / `demo-bruno-ficticio-2026` | responder | autoriza (quatro olhos) |
| `vitor-ficticio@demo-ficticia` / `demo-vitor-ficticio-2026` | viewer | só leitura; não vê o inventário de IA |

As etapas da contenção pedem o papel `responder`, por isso os dois analistas o têm.

## O que o `up.sh` faz

1. Gera os segredos com `openedr gen-secrets` e o par da licença de demo; só a chave pública vai ao ambiente.
2. Sobe os bancos com as imagens do CI, em tmpfs.
3. Roda `openedr migrate` (PostgreSQL e data lake), `bootstrap` do tenant `demo-ficticia` e `provision-roles`.
   A API roda com o papel `openedr_app` e o leitor por tenant do ClickHouse; o gateway roda com o usuário de
   ingestão. É a mesma separação de produção, com `OPENEDR_ENVIRONMENT=development`.
4. Semeia a frota pelo caminho do agente: inscrição, status e feeds no gateway. As ordens de contenção passam pelo
   fluxo real da API.
5. O `seed.py` e o `fake_agent.py` recusam rodar se o ambiente não for o da demo: exigem `OPENEDR_DEMO=1`,
   ambiente `development`, bancos `openedr_demo` e PostgreSQL e ClickHouse em 127.0.0.1.

## A frota fictícia

| Host | Situação |
|---|---|
| `dev-ficticio-01` | agente novo. Tem a ordem confirmada, a cancelada e o alerta com o grafo da instância (livre para conter clicando). |
| `ml-ficticio-02` | ordem parcial com recibo, simulação recusada (raiz `bash`) e a instância "teimosa": deixa um processo vivo na 1ª execução, para a etapa 5. Fonte `mcp:user:1002` com `parse_error`. |
| `build-ficticio-03` | ordens aguardando autorização e autorizada. Fonte `projects` truncada. |
| `web-ficticio-04` | agente antigo, sem `aiInstanceContainment`: a console explica por que não oferece a contenção. |
| `dados-ficticio-05` | responder indisponível; fonte `privileged` como `unreadable` (a varredura foi sem root). |
| `notebook-ficticio-06` | offline há 3 h. A ordem foi autorizada e executada e está pendente: o host não buscou a ação. |
| `win-ficticio-07` | Windows, com uma instância `win:` (a contenção é da fase 4). |

O inventário cobre duas semanas: MCP do Claude Code, Cursor e Codex (do home e do repositório), instruções e
skills, e modelos locais de risco alto e médio, além dos sem risco conhecido. Há mudanças `added`, `changed` e
`removed`. As detecções `OEDR-BHV-0422` e `OEDR-BHV-0427` trazem `behavior_ai_instance`: em modo sombra, aparecem
na fila de instâncias; promovidas a alerta, mostram o grafo da instância.

## Identidade e SaaS (fase 3B)

O seed cria dois conectores **simulados** pela API, como o administrador faria, e os sincroniza. O provedor
simulado (`backend/openedr/ai_identity/simulated.py`) responde no lugar do Graph e do Dataverse dentro do
processo: nenhuma chamada sai da máquina, e o diretório, o ambiente e as identidades são fictícios. A API recusa
conector simulado em produção.

| Conector | O que mostra |
|---|---|
| Entra ID (simulado) | "Assistente de Faturas": **órfã** (o único dono foi desligado). "Robô de Conciliação": **dormente** (sem entrada há 120 dias; `Files.ReadWrite.All` segue alcançável). "Copiloto de Atendimento": aprovado para ler, alcança `Mail.Send`, então tem **permissão excessiva**, com o caminho. "Agente de Triagem": identidade de agente sem dono lido, com **cobertura insuficiente** e nunca órfã. O relatório de entrada responde 429 uma vez e a leitura repete. |
| Copilot Studio (simulado) | Cenário `transcripts_forbidden`: o conector fica **degradado** (sem acesso às transcrições) e nenhum agente vira dormente por isso. "Assistente de RH": **órfão** (o dono foi desligado). |

Também há dois vínculos verificáveis feitos por `ana-ficticia`. O agente "Atendimento ao Cliente" roda como a
identidade "Copiloto de Atendimento", e a evidência é o `appId` conferido. O mesmo agente aparece no servidor MCP
`planilhas-ficticio` de `dev-ficticio-01`. Nada se liga por nome parecido.

Para ver na console: `/ai`, abas "Identidades e agentes" e "Conectores" (a configuração é do `admin`).

## O agente simulado

O `fake_agent.py` faz três coisas:

- manda o status dos hosts online a cada minuto;
- responde as ações `KillProcess` com `scope: ai_instance` e as `LiveQuery` de `app_executions` e `ai_assets`;
- devolve o resultado pela linha `action_result` no feed do gateway. É o mesmo caminho do agente real, com o
  formato da `resposta-remota.md` §2.1/§2.1.1.

O único atalho é a entrega. Sem signer, a ação não ganha envelope assinado, e o agente simulado grava a transição
`queued -> delivered` direto no banco, como a suíte de testes faz. O código de produção não muda.

## Assinador e política v2 (fase 3A)

Se existe o binário do assinador (`signer/target/debug/openedr-signer`, de `cargo build` em `signer/`, ou o caminho em
`DEMO_SIGNER_BIN`), o `up.sh` o sobe com chaves de demo geradas na hora (`.state/signer.env`), um papel próprio dentro
de `openedr_signer` e os chaveiros exportados para a API e o gateway. Ele assina as ações e os manifestos de política.

O agente simulado busca o manifesto no gateway a cada 10 s, como o agente. Para cada host online ele:

1. confere a assinatura Ed25519 sobre os bytes de assinatura;
2. baixa o chunk `app_control` e confere o SHA-256;
3. passa a informar a revisão em `revApplied`.

Na aba **Política** da governança ativa (`/ai/ativa?tab=politica`), a "Entrega aos hosts" mostra:

| Hosts | Estado |
|---|---|
| `dev-ficticio-01`, `ml-ficticio-02` (anunciam `appControlPolicyVersions="1,2"`) | recebem a v2 com a governança, aplicada |
| os demais Linux | recebem a projeção v1, aplicada |
| `notebook-ficticio-06` (offline) | assinada, aguardando o agente |
| `win-ficticio-07` | não enviada (o agente Windows não tem o tipo `app_control`) |

A chave pública de política do agente simulado vem do mesmo `signer.env`. O agente real a tem fixada no chaveiro.

## Confiança no exec (fase 4B)

`exec_trust4b.py` (chamado pelo `seed.py`) deixa a política em v3 com `exec_trust` no perfil **aprendizado**. Os
hosts `dev-ficticio-01` e `ml-ficticio-02` passam a anunciar `appControlPolicyVersions="1,2,3"`; os demais recebem a
projeção v1 sem a regra `r-rotina-ops` (seletor `script_sha256`), e isso aparece como cobertura reduzida. Tudo é
fictício:

- conjunto aprendido (`inv_exec_trust_learned`) dos dois hosts: executáveis com hash, um script pelo interpretador,
  um binário grande sem hash (regra fraca por caminho), código em linha, o que já é confiável pela procedência e uma
  divergência entre a proposta do agente e a da plataforma;
- eventos `app_control` com as colunas novas: `blocked` (prevenção), `contained` (contenção, inclusive de script),
  `would_block` (observação e uma contenção recusada) e permissões pela exceção `exc-1`;
- exceções: vigente (pedida por `ana-ficticia`, aprovada por `admin`), vencida, recusada e uma aguardando aprovação
  (pedida por `bruno-ficticio`);
- uma proposta de perfil estrito de `ana-ficticia` aguardando outra pessoa aprovar.

Em `/ai/confianca`: "Perfil proposto" (diff e aprovação, que publica uma nova revisão assinada), "Exceções",
"Contenção e prevenção" (a contenção nunca conta como prevenção) e "Cobertura". O assinador valida a v3 com o
parser do agente vendorizado da fase 4B (`signer/vendor/VENDORED.md`); sem o binário do assinador
(`signer/target/debug/openedr-signer` ou `DEMO_SIGNER_BIN`), a entrega fica sem assinatura, como nas outras fases.

Fluxo clicável:

1. Como `ana-ficticia`, num alerta ou na aba Contenções, "Conter a instância…" e depois "Simular no host".
2. Como `bruno-ficticio`, "Autorizar".
3. Qualquer um dos dois: "Executar a contenção…" e depois "Encerrar a instância".
4. Sai o recibo por processo.
5. Na instância teimosa de `ml-ficticio-02`, "Repetir para os sobreviventes…".

## Cadeia de suprimentos (fase 5)

O `seed` chama `scripts/demo/supply5.py`. Em **Governança de IA → Cadeia de suprimentos** aparecem três reavaliações
abertas:

- o modelo `classificador-ficticio.pt`: o pickle passou a importar `posix.system` e o `load_risk` ficou alto;
- a skill `publicar-ficticio/SKILL.md`: ganhou Unicode invisível, e o painel mostra o repositório e a revisão;
- a ferramenta `delete_branch` do servidor fictício: mudou de descrição depois de aprovada por Ana e Bruno. O painel
  mostra a aprovação invalidada, a exceção `excecao-limpeza` (fixada na identidade antiga) e a sessão que usou a
  versão anterior.

A aba também exporta a AI-BOM (CycloneDX 1.7) e mostra o mapeamento de controles.

## Navegador e dados (fase 4A)

`browser4a.py` semeia `/ai/navegador` (botão "Navegador e dados" no topo de `/ai`). Tudo pela interface pública, como
seria em produção:

1. A política do navegador `bdp-demo-4a.1` é salva pela API (administrador de demo).
2. Um token de ingestão é emitido. Ele fica em `.state/browser_token.txt`, só desta demo.
3. Os lotes da extensão são enviados ao gateway em `POST /api/ext/browser/events` com esse token.

Os perfis da extensão (fictícios):

| Host | Navegador | Cobertura |
|---|---|---|
| `dev-ficticio-01` | Chrome | coberto, com 11 decisões e 23 envios limpos permitidos |
| `ml-ficticio-02` | Edge | só relata (auditoria, revisão anterior) |
| sem referência | Chrome | sem cobertura: perfil não gerenciado |
| `web-ficticio-04` | Chrome | sem cobertura: política recusada (`classifiers.custom[0].pattern`) |
| `notebook-ficticio-06` | Chrome | sem cobertura: extensão inativa (batimento de 5 h atrás) |

As 11 decisões de `dev-ficticio-01`:

- mascarada (CPF, CNPJ);
- recusada (conta pessoal, segredo, anexo `.pdf` não lido, app bloqueado);
- orientada, nos dois desfechos;
- relatada (digitar);
- resposta de conta pessoal, que a regra pediria recusar mas só relata.

O inventário de pacotes mostra o Chrome em `ml-ficticio-02`, que só relata pelo Edge (sem extensão), e o Firefox em
`notebook-ficticio-06` (navegador não suportado).

`dev-ficticio-01` e `ml-ficticio-02` também anunciam `aiNetworkAttribution="1"` e mandam o pacote `net_ai_attribution`:

- seis janelas de 5 min com o nome pelo SNI (alta);
- uma com o nome pela consulta DNS do mesmo processo (média);
- uma ambígua com dois candidatos (baixa);
- uma só do processo, em loopback, com o limite de possível proxy.

`refresh.sh` faz os perfis vivos baterem de novo. Sem isso, depois de 15 min (3 batimentos de 300 s) eles passam a
"extensão inativa", como deve ser.

## Investigação de conversas com IA

`conversas.py` semeia `/ai/conversas` (botão "Sessões de IA" no topo de `/ai`) pelos caminhos públicos. A seção
`governance.conversation_capture` (a do agente) vem na política v2 da governança: conteúdo (`full`) na organização, só
metadados no grupo `servidores` (`conversation_capture_groups`) e desligada para `carla-ficticia` (`exclusions`). Os
hosts com governança anunciam `aiConversationCapture="1"`, e o feed `ai_conversation_event` usa o esquema v1 do
agente.

| Sessão | O que mostra |
|---|---|
| `dev-ficticio-01`, Codex, `ana-ficticia` (a instância "grafo", com o alerta OEDR-BHV-0427) | pergunta e resposta em dois turnos; a ferramenta MCP `run_script` inicia `bash`, que chama `cat` (lê `~/.ssh/id_ed25519` fictícia) e `curl` (envia a `relatorios.example.net`); um subagente pede `delete_branch`, negado pela governança; `[AWS_KEY]` mascarada pelo produtor e outra chave mascarada pela plataforma (`late_mask`); um CPF fictício no resultado |
| `dev-ficticio-01`, Claude Code | `rm -rf` permitido (ferramenta destrutiva) |
| `build-ficticio-03`, Claude Code pelo gateway | só metadados (grupo `servidores`) e três eventos perdidos no produtor |
| `dev-ficticio-01`, extensão (`chat_interno`) | uma conversa com segredo mascarado pela extensão (`[SEGREDO-password_assignment]`) e outra com a resposta em fluxo interrompida (`partial`) |
| `ml-ficticio-02`, `estagiario-ficticio` | apagada pela exclusão por titular, que o gateway executa no primeiro ciclo |

O seed também concede `ai_content:view` à `ana-ficticia`, define a retenção em 120 dias e registra um acesso
justificado com uma leitura, na aba Privacidade. Os outros analistas veem só metadados. A chave da sessão principal
fica em `.state/conversa_principal.txt`.

## Limitações

- Sem o agente simulado (`--sem-agente`), as ações ficam paradas na fila, como numa plataforma sem signer. A aba
  "IA e aplicativos" mostra "Aguardando o host responder…".
- O agente simulado só conhece as instâncias semeadas e as tabelas `app_executions` e `ai_assets`. Outras ações
  (isolar, coletar arquivo, Live Response) ficam na fila.
- O plano e a autorização valem 15 min. Passado esse tempo, as ordens semeadas mudam para "plano vencido" e
  "autorização vencida", e a pendente expira. Rode `refresh.sh` para renovar.
- A sessão do agente simulado dura 7 dias (`OPENEDR_AGENT_SESSION_TTL_S`, só na demo). O sensor silenciado fica
  desligado, para o host offline de propósito não virar alerta.
- O cookie de renovação da console é `Secure`. O Chrome o aceita em `http://127.0.0.1`; em outro navegador, recarregar
  a página pode pedir login de novo.
