# História do incidente

A partir de uma detecção (ou de qualquer processo de um dispositivo, pelo `process_guid`), a plataforma monta a
história do incidente: os ancestrais e os descendentes do processo em vários níveis, os outros processos que cada
ancestral iniciou (os irmãos da cadeia, um nível), o que cada processo fez (arquivos,
conexões, consultas DNS) e as detecções e observações do motor comportamental penduradas em cada nó, com a prevalência
do hash, da imagem e da linha de comando na organização.

- Backend: `backend/openedr/incident_story.py` (montagem), `backend/openedr/api/routes_story.py` (rotas).
- API: `GET /api/alerts/{id}/incident-story` e `GET /api/devices/{id}/incident-story?guid=…` (analista ou acima;
  cada leitura vai para a auditoria como `search.incident_story`). Detalhe em [API_CONSOLE.md](../API_CONSOLE.md).
- Console: aba **Investigação** do detalhe da detecção (`/alerts/{id}?tab=investigation`), a página avulsa
  `/alerts/{id}/story` e `/devices/{id}/story?guid=…` (link no processo da árvore de processos). As três
  mostram a mesma história, como grafo ou como lista (ver "No console").

## No console

A história abre como **grafo** (`web/src/pages/investigation/StoryGraph.tsx`, modelo em `storyGraphModel.ts`): uma
árvore da esquerda para a direita, quem iniciou quem. A mesma história existe como **lista** (um cartão por processo
com tudo o que ele fez), a alternativa textual para leitor de tela e para copiar. A vista, a leitura e o nó
selecionado ficam na URL (`view=list`, `mode=full`, `node=<id do nó>`): um link abre a investigação onde o analista
estava.

- **Faixa do caminho**, acima do grafo: dispositivo → primeiro processo observado → processo da detecção → detectado →
  **cobertura** ("Sem aviso" ou "N avisos", com a janela). "Primeiro observado" é onde a visibilidade começa, não a causa
  raiz: o vetor inicial só é afirmado com evidência.
- **Primeira dobra**: os avisos de janela, limites e cobertura (`storyIssues`) ficam recolhidos sob uma linha
  ("Telemetria no período · janela de 6 h · 2 avisos podem deixar o quadro incompleto"), aberta pela etapa de
  cobertura da faixa. A barra do grafo tem só Vista, Leitura, "Atividade e filtros" (painel que abre no clique),
  Ampliar e "Anexar ao caso" (compacto, no fim da barra). Quando o grafo inteiro não cabe, o canvas enquadra a
  **cadeia** (`framePath`): inteira no maior zoom legível, ou pelo lado do disparo, com os primeiros ancestrais à
  esquerda.
- **Inspetor redimensionável**: divisor entre canvas e inspetor (arrastar, setas, Home/End, duplo clique volta ao
  padrão), de 18 a 40 rem, lembrado por navegador. Abaixo de 1100 px o inspetor vai para baixo do canvas.
- **Seleção fora do desenho**: um nó selecionado na árvore completa, na linha do tempo ou por link que a leitura atual
  não desenha é dito acima do canvas ("python3 (PID 930) está fora do caminho exibido"), com **Mostrar no grafo**
  (`revealPlan`: abre só os ramos entre ele e a cadeia, e a atividade quando é um grupo). O inspetor mantém a seleção.
- **Caminho da detecção** (leitura padrão): só a cadeia até a detecção, numerada passo a passo, em linha reta, com o
  evento que disparou no fim. Os outros filhos de um processo ficam atrás de um contador (`+ N`) que abre o ramo: os
  filhos do processo da detecção e, em cada ancestral, os outros processos que ele iniciou (os irmãos, ver
  "Irmãos e árvore completa").
- **Explorar árvore** mantém o caminho em destaque. A partir de nove filhos fora do caminho, o contador dá
  acesso a uma lista pesquisável por executável, PID ou GUID. **Localizar processos** busca em toda a história.
  Selecionar um item revela seu ramo até a cadeia. Para histórias com mais de 16 processos, **Desenhar todos os
  processos** expande a visão completa sob demanda. O inspetor pode ser recolhido para liberar o canvas.
- **Quando a árvore completa é o próprio caminho** (nenhum processo fora da cadeia), a opção fica indisponível
  (`aria-disabled`, com a descrição e a dica do motivo) e uma linha discreta ao lado diz por quê, de `tree.reason`:
  "Nenhum outro processo na janela da detecção", "A telemetria de processos está desligada neste host", "A cadeia veio
  da linhagem do alerta (sem telemetria de processos)", "Os processos não trazem identificador (guid)" ou "Os limites
  da história deixaram os outros processos de fora". Um link com `mode=full` abre o caminho com esse aviso
  ("Mostrando o caminho da detecção. …"). A legenda conta os processos e quantos estão fora do caminho ("7 processos
  (4 fora do caminho) · 3 no grafo").
- **Atividade**: o que um processo fez é um nó por tipo (arquivos, conexões, DNS, outras detecções, observações em
  sombra), nunca um nó por evento. Um item só mostra o próprio valor (`203.0.113.44:443`); vários mostram a contagem
  e a lista fica no inspetor. Por padrão só a atividade do processo da detecção vira nó; os demais mostram contadores
  no próprio cartão. "Atividade no grafo" e as caixas por tipo mudam isso.
- **Ligação observada × associada × mista**: linha contínua quando todos os itens listados trazem o guid do processo;
  tracejada quando a ligação é por PID dentro da vida do processo (`pid_window`); traço longo-curto quando o grupo tem
  os dois (`mixed`, com "observados/total" no nó); pontilhada quando o disparo vem do registro da detecção (`alert`,
  sem linha na telemetria). Um grupo nunca fica contínuo porque um item tem guid (`evidenceOf` em
  `storyGraphModel.ts`), e uma aresta só tem verbo ("conectou-se a", "gravou") quando tudo é observado. A legenda fica
  logo abaixo do canvas, mostra só os tipos desenhados e conta as arestas de cada um; o inspetor do grupo abre com a
  contagem ("1 observado pelo GUID, 2 associados por PID e horário") e cada item repete o selo ("observado",
  "associado", "registro da detecção"). As arestas fora do caminho usam `--graph-edge` (≥ 3:1 sobre o canvas nos dois
  temas).
- **Inspetor** (à direita, sempre visível): para um processo, as pistas, a linha de comando, a identidade (usuário,
  PID/PPID, quem o iniciou, vida, guid, origem do nó), a prevalência na organização, o que ele fez e os pivôs (eventos
  do processo, árvore, história a partir dele, atividade do usuário na frota). Para um grupo de atividade, os itens
  com horário, selo da ligação e pivô de caça (caminho, IP, domínio, hash). Para o evento disparador, regra, MITRE
  ATT&CK, origem do veredicto, hash e cadeia comportamental.
- **Pistas** (`storySignals.ts`) são leituras da própria história para orientar a triagem, nunca veredictos:
  executável em diretório temporário ou em pasta de usuário, imagem ou linha de comando vistas só neste host,
  ferramenta de uso duplo, execução como root/SYSTEM, conexão a endereço público, troca de imagem (`exec`), PID
  reutilizado, nó anterior à telemetria. Cada uma diz só o que o dado sustenta: "endereço público" é fora das faixas
  privadas (o console não conhece o perímetro da organização) e diz quantas conexões são associadas; "execução como
  root" nomeia a conta, sem concluir alcance. Os veredictos do produto são as detecções.
- **Sem o processo** (`found: false`): a tela mantém a detecção, o horário do disparo (e se veio do registro da
  detecção), o dispositivo, a janela consultada e a cobertura, com pivôs para os eventos próximos ao disparo, os
  eventos do dispositivo na janela e a ampliação da janela.
- **Teclado**: Tab entra no grafo; as setas andam pela árvore (esquerda volta ao pai, direita segue para o próximo
  passo, cima e baixo entre irmãos). Cada processo diz quem o iniciou ("iniciado por sshd") no nome acessível; a
  seleção é anunciada ("Selecionado: …") e "Ir para os detalhes do item selecionado" (visível no foco) leva ao
  inspetor. Os controles do grafo (aproximar, afastar, ajustar, centralizar) são uma barra de ferramentas APG: uma
  parada de Tab, setas e Home/End entre eles. A barra de vista é um grupo, não uma barra de ferramentas. Na lista, cada
  processo tem `aria-level` pelo recuo.
- **Telas estreitas**: abaixo de 720 px a investigação abre na lista (sem `view` na URL); o grafo fica a um clique,
  com **Ampliar** para ocupá-lo na tela (Esc fecha). Abaixo de 560 px cada linha da linha do tempo empilha
  deslocamento e horário sobre o texto do evento, que usa a largura toda.

- **Linha do tempo** (`StoryTimeline.tsx`), sob o grafo e em sincronia com ele: início e saída de cada processo,
  detecções, observações e os arquivos, conexões e consultas DNS listados, em ordem. O deslocamento de cada linha é
  contado a partir da detecção que abriu a história ("−31 s", "+44 s"). Clicar numa linha seleciona o nó no grafo;
  selecionar um processo no grafo acende as linhas dele. Ela mostra o que a história carregou: lista cortada pelo
  limite de itens aparece cortada aqui também, e a linha do tempo diz quantas foram.
- **Anexar investigação ao caso**: quando a detecção está em um caso, o botão guarda a história como evidência (ver
  "A história como evidência de um caso").

O grafo não pede nada novo à API: é outra leitura da resposta descrita abaixo. Trocar de leitura só redesenha.

## Irmãos e árvore completa

O caso comum de uma detecção é um processo que não iniciou nada na janela: sem outros ramos, a árvore completa seria
o caminho de novo. O que o analista quer ver ao lado da cadeia é o que mais aquele shell, aquele `sshd` ou aquele
serviço iniciou. Por isso a história traz os **irmãos** (`relation: sibling`): para cada ancestral da cadeia, os
outros filhos diretos (`parent_guid` = guid do ancestral) que começaram na janela da história, menos o próximo passo
da cadeia.

- **Uma consulta** agregada para todos os ancestrais (`parent_guid IN <ancestrais>`, um agrupamento por processo com
  o início, a imagem mais recente e o número de execs), não uma por ancestral. O guid passa pela mesma validação dos
  descendentes e um processo que a história já tem não volta como irmão.
- **Um nível**: o que um irmão iniciou não é percorrido, só contado (`children_total`, outra consulta agregada). Para
  ver esse ramo, "Abrir a história a partir deste processo".
- **Tetos**: até 25 irmãos por ancestral, os mais antigos primeiro (`SIBLINGS_PER_PARENT`), e 150 no total, o
  ancestral mais próximo primeiro (`SIBLINGS_MAX`), sempre dentro do teto de nós (`nodes`), depois dos descendentes.
  O que ficou de fora é contado: `siblings` (`shown`, `omitted`, `per_parent`, `max`) e `truncated.siblings`.

Campos novos da resposta:

| Campo | Significado |
| --- | --- |
| `nodes[].children_total` | processos que o nó iniciou que a história conhece (na janela, mais o próximo passo da cadeia num ancestral); `null` quando uma página cheia de filhos não deixa saber |
| `siblings` | `shown`, `omitted` (cortados pelos tetos), `per_parent`, `max` |
| `tree` | `has_more_than_path` (há processo fora da cadeia até a detecção), `off_path` (quantos) e `reason` (só quando não há nenhum) |

`tree.reason`, calculado no servidor a partir do que a história tem e de `coverage`:

| `reason` | Quando |
| --- | --- |
| `limits` | os tetos (`nodes`, `depth`, irmãos) deixaram os outros processos de fora: nunca lido como "nenhum" |
| `process_telemetry_off` | nenhuma linha de processo do dispositivo na janela nem na retenção da fonte, e o processo não está na telemetria |
| `guid_missing` | há linhas de processo na janela, mas nenhuma traz o guid: nada se liga ao pai |
| `root_from_lineage` | o processo da história só existe na linhagem do alerta (sem exec na telemetria) |
| `no_other_processes` | a janela não mostra outro processo ligado à cadeia |

A cadeia, para o servidor e para o console, é a mesma: os ancestrais, o processo e, quando a detecção está num
descendente (história aberta num pai do processo do alerta), o caminho até ele.

## Subida até a raiz do host (`ancestry`)

PID e PPID sozinhos não bastam para montar a cadeia:

- **O PID é reciclado.** Quando um processo sai, o kernel entrega o número a outro. "O processo mais recente com o
  PID do pai" pode ser outro processo, que nasceu depois ou que já tinha saído quando o filho começou.
- **O pai pode ser mais velho que o agente.** Um `sshd`, um `containerd` ou um `svchost` da hora do boot não tem exec
  na telemetria: só o PID dele aparece no filho.

Por isso cada passo para cima usa a ligação mais forte que existe e diz qual usou (`nodes[].link_to_parent`):

| Ligação | Quando | Como aparece |
|---|---|---|
| `guid` | o filho traz `parent_guid`. O guid carrega o PID e o início, então nenhum reuso de PID engana | o exec do pai na telemetria; senão o nó na `lineage` deste alerta; senão o nó desse guid na `lineage` de **outra** detecção do host; senão um nó **só pelo guid** (`source: guid`) |
| `lineage` | sem `parent_guid`, mas a `lineage` do alerta tem o próximo nó (o agente leu o pai na tabela de processos e conferiu que ele começou antes do filho), mesmo sem guid | linha contínua |
| `ppid` | sem guid nenhum: o exec mais recente do PID do pai até `PPID_WINDOW` (24 h) antes do filho, e só se a linha mais recente desse PID antes do filho for esse exec (uma saída no meio quer dizer que o PID estava livre) | linha **tracejada**: associação, não observação |
| `inferred` | Linux, PPID 1: o pai é o `init` do host (PID 1 no namespace do agente) | nó `init (PID 1)`, `source: inferred` |

Um nó **só pelo guid** é um processo mais velho que a telemetria. A plataforma tira do guid o PID e, no Windows, o
instante de criação (`win:<pid>:<FILETIME>`); a imagem vem de uma detecção em que ele foi o pai (`parent_exe`) ou de
uma linha de arquivo, rede ou DNS que ele fez. O que está acima dele não é conhecido, e a história diz isso.

`ancestry` resume a subida:

| Campo | Conteúdo |
|---|---|
| `complete` | a cadeia chegou à raiz do host: Linux `init` (PID 1) ou `kthreadd` (PID 2); Windows `wininit`, `services.exe`, `smss`, `csrss`, `winlogon` ou System (PID 4) |
| `stop` | `root`; `parent_before_telemetry` (o pai só é conhecido pelo guid); `parent_unknown` (há um PPID, mas nada que o ligue a um processo); `pid_reused` (o "pai" começou depois do filho); `no_parent`; `limits`; `process_not_found` |
| `missing_pid` | o PID do pai que faltou, quando há |
| `links` | quantos passos cada ligação fez |

Custo: por passo, uma busca do exec pelo guid (duas com o início do processo) e no máximo uma pelo PID. A busca de um
pai só pelo guid em outras linhas é **uma** consulta (`UNION ALL` com `LIMIT` em cada parte, janela de
`IDENTITY_WINDOW` = 31 dias), no máximo `IDENTITY_LOOKUPS` (8) por história. A raiz do host não ganha irmãos: ela
iniciou tudo no host, e os outros filhos dela não dizem nada da cadeia.

O que a plataforma não resolve sozinha, porque o dado não chega: o pai anterior ao agente que não aparece em nenhuma
`lineage` nem fez arquivo, rede ou DNS. Para isso o agente precisa mandar a cadeia inteira na detecção e um retrato dos
processos vivos: a primeira parte está no agente (`lineage` lida do `/proc` para os ancestrais fora da tabela do
motor); o retrato é o aditivo proposto no §9 do contrato `deteccao-contexto` do agente.

## Como os itens se ligam ao processo

Cada item diz como foi ligado ao processo (`link`), para que uma ligação fraca não seja lida como causalidade:

| `link` | Força | Onde | Regra |
| --- | --- | --- | --- |
| `guid` | forte | processos (`ev_process`), detecções (`ev_detection`), observações (`ev_av`, `kind=behavior_observation`); arquivos, conexões e DNS **quando a linha traz o guid** | a linha traz o `process_guid` do nó (filhos: `parent_guid` = guid do pai) |
| `pid_window` | fraca | arquivos (`ev_file`), conexões (`ev_network`) e DNS (`ev_dns`) sem guid, e detecções de agentes antigos sem guid | a linha é do processo quando o pid é o dele e o horário cai na vida do processo no host |

Uma linha com guid só é ligada pelo guid: se ela nomeia um processo que a história não mostra, não é atribuída a
outro pelo PID. `coverage.sources[].identified` diz quantas linhas de cada fonte, na janela, nomeiam o processo.

A vida do processo vai do exec até o primeiro registro posterior do mesmo pid por outro processo (`end_reason:
pid_reused`), a saída do próprio processo (`exit`, Windows) ou o fim da janela da história (`window`). `exe_match` diz
se o executável da linha é a imagem do processo (diferente = provável pid reutilizado que a telemetria não viu).

A vida é lida desde o início do nó mais antigo (até 24 h antes da janela, `LIFE_LOOKBACK`), e não só dentro da janela:
um processo que começou antes dela pode ter terminado antes dela, e o pid pode já ser de outro. Nesse caso a vida do
nó acaba antes da janela e nada da janela é ligado a ele. Um processo mais antigo que esse alcance continua sujeito
ao limite da ligação fraca (por isso `link` e `exe_match` acompanham cada item).

## Janela e evento que abriu a história

A janela (`window`: `from`, `to`, `anchor`, `anchor_at`) depende de onde a história foi aberta:

| Aberta por | `anchor` | Centro da janela |
| --- | --- | --- |
| uma detecção (`/api/alerts/{id}/incident-story`, ou `alert_id` na rota do dispositivo) | `alert` | o momento em que a detecção disparou |
| um processo, sem detecção | `process` | o início do processo |

Antes a janela era sempre centrada no início do processo: a detecção recente de um processo iniciado horas antes
(um shell aberto desde a manhã) ficava fora das 6 h padrão, e a história abria sem a detecção que levou até ela. A
ancestralidade nunca depende da janela (cada pai é procurado antes do início do filho). Os descendentes e os itens
são os da janela; `before_window: true` avisa que o processo começou antes dela e que o que ele fez antes de
`window.from` não está listado (amplie `window_h`).

O **evento disparador** está sempre na resposta, em `trigger`, qualquer que seja a janela ou o limite de itens:

| Campo | Significado |
| --- | --- |
| `event_id`, `observed_at` | o evento da detecção |
| `node` | guid do nó em cuja lista de detecções ele está (`null`: o processo dele não faz parte desta história) |
| `source` | `telemetry` (a linha de `ev_detection`) ou `alert` (reconstruído do alerta do console) |
| `in_window` | se o evento cai na janela |
| `reason` | `null`, `not_in_telemetry` (a telemetria não tem mais a linha, por retenção, ou ainda não tem, por ingestão atrasada), `process_not_in_story` (história aberta em outro processo do alerta) ou `process_not_found` |

Na lista do nó, o item traz `trigger: true` (e `outside_window: true` quando foi buscado fora da janela). Se o limite
de itens o cortaria, ele ocupa o lugar da detecção mais nova entre as outras; a lista mantém o tamanho e a ordem, e
`total` continua contando tudo. Reconstruído do alerta, o item tem `link: alert`: o vínculo vem do registro do alerta,
não de uma linha da telemetria.

Ancestrais mais antigos que a telemetria (um `sshd` de semanas) vêm da `lineage` que o agente fotografou no alerta
(`source: lineage`); os demais nós são execs da telemetria (`source: telemetry`).

## Cobertura: o que a janela enxergou

"Nenhuma conexão listada" não pode ser lido como "nenhuma conexão feita". A resposta traz `coverage`:

| Campo | Significado |
| --- | --- |
| `sources[]` | por fonte (`process`, `files`, `network`, `dns`, `detections`): `rows` (linhas do dispositivo na janela), `identified` (as que nomeiam o processo pelo guid), `first`, `last`, `retention_days` e `expired` (`all`: a janela inteira é anterior à retenção; `part`: parte dela; `null`) |
| `agent` | o que o próprio agente relata sobre a entrega, do último status: `as_of`, `reported_after_window`, `sensor_degraded`, `datafeed_enabled`, `backlog_seconds`, `pending_batches`, `dropped_rows`, `queue_losses` (contrato do agente `telemetria-perdas` §1), `sensor_lost_samples`, `sensor_lost_since_last_status`. `null` enquanto o agente não mandou status |

Dois cuidados de leitura:

- `rows: 0` diz que a plataforma não tem evento daquela fonte na janela. Pode não ter havido atividade, ou a fonte não
  cobria o host. O console escreve "nenhum evento", sem concluir por um dos dois.
- Os contadores de `agent` são **atuais** do dispositivo (`as_of`), e os de perda valem desde a criação da fila. Eles
  dizem que o dispositivo tem lacunas, não que esta janela tem. O que foi perdido na janela está em `losses`.

A retenção por fonte está em `incident_story.COVERAGE_SOURCES` e acompanha os `TTL` de `datalake/migrations`.

### Perdas da janela (`coverage.losses`)

Os contadores de perda do agente são totais: desde o início do sensor, desde a criação da fila em disco, desde o
início do daemon. Um total não diz **quando**. Por isso o gateway guarda o que cada status acrescenta a esses
contadores, com o intervalo (`openedr/loss_history.py`, tabela `device_loss`, migração 0053), e a história responde
o que alcança a janela:

| Campo | Significado |
| --- | --- |
| `tracked_since` | quando começa o histórico do dispositivo (o primeiro status tratado por esta versão). `null`: nenhum status ainda |
| `covers_window` | o histórico começa no início da janela ou antes: "nada registrado" vale para a janela inteira |
| `collection` | o que deixou de ser coletado: `sensor_samples`, `sensor_events`, `sensor_alerts`, `dropped_rows` (linhas descartadas antes da fila), `sensor_restarts`, e os limites dos intervalos (`from`, `to`) |
| `queue` | lotes que saíram da fila do agente sem entrega: `queue_batches`, `queue_items`, por motivo (`queue_ttl`, `queue_quota`, `queue_corrupt`, `queue_too_large`), e `from`/`to` |

Os dois grupos alcançam o tempo de forma diferente:

- **Coleta**: perdida quando aconteceu, entre o status anterior e o que mostrou a perda.
- **Fila**: o lote foi descartado nesse intervalo, mas o que ele continha é mais antigo. `from` recua até a idade do
  lote mais antigo pendente no status anterior (`oldestPendingAgeSecs`); para um agente que não a informa, recua o
  TTL da fila (14 dias). É um limite superior: a perda **pode** incluir eventos da janela.

Regras do registro:

- O primeiro status só fixa a base: o que o agente já tinha perdido antes não ganha data.
- Status repetido (reenvio) e status entregue fora de ordem (`<meta timestamp>` anterior ao último aceito) não contam.
- Contador menor num status mais novo reiniciou do zero (fila recriada, daemon reiniciado): o que ele mostra foi
  perdido desde então.
- Só há linha quando há perda, e status seguidos com perda viram uma linha por hora no máximo. Uma frota saudável
  não escreve nada; um dispositivo que perde a cada status não faz a tabela crescer sem limite.
- As linhas saem depois de 365 dias (a maior retenção da telemetria), na varredura periódica da API.

O console mostra as perdas da janela. Os totais do dispositivo (`agent`) só aparecem quando o histórico não cobre a
janela inteira, e são nomeados como totais.

### Lacunas do sensor (`coverage.losses.gaps`)

Desde o contrato do agente `telemetria-perdas` §4–§9 (PRs #133–#137 do agente), o `computerStatus` traz
`<telemetryLoss>`: os descartes que o `<sensorHealth>` não leva e, em `<gap>`, **quando** cada fonte do sensor perdeu
eventos. A plataforma (migração 0059):

- guarda cada lacuna uma vez por dispositivo e `id` (`device_loss_gap`; a entrega é "pelo menos uma vez");
- responde as lacunas que cruzam a janela em `gaps`: `tracked_since` (desde quando o agente manda lacunas),
  `covers_window`, `items` (`source`, `detail`, `scope`, `from`, `to`, `count`, no máximo 200) e `truncated`;
- com `covers_window`, tira de `collection` as somas do sensor (`sensor_samples`, `sensor_events`, `sensor_alerts`,
  `sensor_restarts`), que as lacunas já contam com o intervalo exato; `dropped_rows` continua;
- soma em `collection.gaps_evicted` as perdas que o agente contou sem lacuna e em `queue.rows_pruned` as linhas
  podadas do diário local antes da fila (`<datafeed rowsLostPruned>`, alcance de perda de fila).

O console dá um aviso por tipo: sem coleta (`restart`, que vale para todas as fontes), eventos de processo (a árvore
pode ter nós faltando), eventos fora do motor (`engine_queue`), limite na origem (`kernel_rate`/`kernel_pressure`,
com o tipo e o `scope` limitado) e o resto. A saúde do dispositivo julga os mesmos contadores por status
(`lossWindow`, `openedr/loss_window.py`): `engineQueueDropped` é ruim; processo perdido, limite na origem, linhas
cortadas ou recusadas e perda sem lacuna são atenção.

### Identidade do processo nos feeds de arquivo, rede e DNS

A plataforma lê `process_guid` em `file_events`, `network_connections` e `dns_events` (ClickHouse 0013: coluna em
`ev_file`, `ev_network` e `ev_dns`, pesquisável na busca de eventos). **Nenhum agente publicado envia essa coluna
nesses feeds**: para eles o valor é vazio e nada muda. A coluna existe para que o vínculo deixe de ser inferido no dia
em que o agente a enviar, sem outra mudança na plataforma.

O que a plataforma espera do agente (proposta para o contrato; a decisão é do repositório do agente):

- O mesmo valor de `process_events` e `detections` (`<kboot8>:<pid>:<start_ticks>` no Linux,
  `win:<pid>:<CreateTime>` no Windows), na coluna `process_guid`. Ausente quando o agente não tem certeza.
- **Vazio é melhor que errado.** A plataforma trata o guid como fato observado. O agente só deve enviá-lo quando a
  identidade do processo veio do kernel ou foi conferida; um palpite a partir de um cache por PID volta a ser a
  associação fraca, só que apresentada como forte.
- O guid entra na **chave de agregação** dessas tabelas. Hoje a chave é o PID: dois processos com o mesmo PID na
  mesma janela de agregação viram uma linha só.
- Em `network_connections` a linha sai no fechamento da conexão: o guid é o do processo que **abriu** a conexão.
- Em `dns_events` o processo é o que emitiu o pacote. Quando a aplicação usa um resolvedor local, a consulta ao
  resolvedor externo é do resolvedor, não da aplicação. O guid não muda isso.

## A história como evidência de um caso

`POST /api/alerts/{id}/incident-story/snapshot` (analista ou acima), corpo `{"case_id", "note"?}`, com os mesmos
parâmetros de limite da leitura. A telemetria sai do data lake pela retenção; o que o analista viu precisa continuar no
caso.

- A história é montada **no servidor**, pelo mesmo código da tela. Nada vem do cliente.
- Vira um documento versionado: `schema` (`segark.incident-story/1`), `captured_at`, `captured_by`, `alert`,
  `redaction` e `story` (a resposta inteira, com `window`, `limits`, `truncated`, `coverage` e `trigger`).
- É guardado como anexo do caso (`case_attachment`, `application/json`), com SHA-256, sob as regras de acesso e a cota
  de evidência do caso (8 MiB por anexo, 64 MiB por caso). Caso fechado responde 409.
- **Redação**: as credenciais reconhecíveis das linhas de comando são mascaradas na cópia (`openedr/redaction.py`).
  O documento diz quantas foram (`redaction.command_line_secrets_masked`). A telemetria não é alterada, e a leitura
  ao vivo continua mostrando o que o agente mandou. São reconhecidos:
  - flags e variáveis com nome de segredo, a senha de `-u usuário:senha` e de URLs, o valor de `Authorization` e de
    cabeçalhos de chave de API, parâmetros de URL com nome de segredo;
  - o argumento de ferramentas conhecidas que recebem o segredo sem um nome que o denuncie: `mysql -pSenha`,
    `sshpass -p`, `psexec -p`, `plink -pw`, `7z -p`, `zip -P`, `openssl -pass pass:`, `net user <nome> <senha>` e
    `ConvertTo-SecureString`.
- A redação é conservadora, não uma garantia: senha passada como argumento posicional a uma ferramenta fora dessa
  lista não é reconhecida. O console diz isso ao lado da contagem.
- **Leitura no console**: a nota do caso oferece "Abrir investigação" (`/cases/:id/evidence/:anexo`,
  `CaseEvidencePage.tsx`). A cópia é desenhada com o mesmo grafo, linha do tempo e inspetor, sem consultar a
  telemetria: continua abrindo depois que a retenção removeu as linhas. A página diz que é uma cópia, quem a fez e
  quando, e compara o SHA-256 do arquivo recebido com o registrado no caso, que o download envia no cabeçalho
  `X-Evidence-SHA256` (por isso um link aberto direto, em outra aba, também é verificado): **Verificada**,
  **Divergente** (mostra os dois valores) ou **Referência indisponível** (servidor antigo, sem o cabeçalho e sem o
  estado da página do caso). Um anexo que não é um documento deste esquema não é desenhado.
- Fica registrado como nota do caso (`case.note` na auditoria, com `evidence: incident_story`, o alerta, o esquema e
  o hash) e a leitura da história continua auditada (`search.incident_story`).

## Limites

Tudo é limitado, e a resposta repete os limites (`limits`) e diz o que foi cortado.

| Parâmetro | Padrão | Máximo | O que limita |
| --- | --- | --- | --- |
| `ancestors` | 32 | 32 | ancestrais acima do processo (o mesmo teto da `lineage` do agente) |
| `depth` | 4 | 8 | níveis de descendentes |
| `nodes` | 150 | 500 | nós no total (ancestrais + processo + descendentes + irmãos); os ancestrais mais próximos e, em cada nível, os descendentes mais antigos primeiro; os irmãos com o que sobrar |
| `window_h` | 6 | 72 | horas antes e depois do centro da janela: a detecção que abriu a história, ou o início do processo quando não há detecção (descendentes, vidas e itens) |
| `items` | 20 | 100 | itens por nó e por tipo (arquivos, rede, DNS, detecções, observações), os mais antigos primeiro |
| `prevalence_days` | 30 | 90 | janela da prevalência, terminando agora |

`truncated` da história: `ancestors` (há ancestral além do limite), `nodes` (o teto de nós cortou um nível ou uma
página de filhos encheu), `depth` (há filhos abaixo do último nível), `items` (alguma lista foi cortada) e `siblings`
(os tetos dos irmãos, ou o de nós, deixaram irmãos de fora: quantos em `siblings.omitted`). Cada lista de um nó traz
`total` e `truncated`.

## Prevalência

Por nó, em toda a organização e na janela de prevalência:

- **hash** (`sha256`): o de uma detecção ou observação do nó e, sem elas, o da própria execução (`ev_process.sha256`,
  quando o agente já tinha o hash em cache: [processos detalhados](processos-detalhados.md)); hosts distintos e
  ocorrências no índice `ioc`;
- **imagem** (`path`): hosts distintos e execuções no índice `ioc` (só linhas `process_events`);
- **linha de comando** (`cmdline`): hosts distintos e execuções em `ev_process` com a mesma linha exata.

## Confiança × gravidade

A gravidade é a da detecção. A confiança só existe onde a regra a informa: observações em sombra e alertas L2/W2
(`summary.behavior.confidence`: baixa, média, alta). As demais detecções não têm confiança: a resposta traz `""` e o
console mostra "não informada", sempre separada da gravidade.

## Cadeia comportamental

A `behavior_chain` revalidada de um alerta L2/W2 (`summary.behavior.chain`) aparece no detalhe da detecção e no topo
da história; a das observações em sombra aparece em cada observação do nó (passos, eventos por passo e o tempo de cada
passo desde o primeiro).

## Fora do escopo

- Detecções de agentes sem `process_guid`: a história responde 409 `no_process_guid` e o console oferece a árvore de
  processos por PID.
- Ligações entre hosts (movimento lateral) e eventos de autenticação/registro do Windows por processo.
