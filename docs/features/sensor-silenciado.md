# Sensor silenciado e adulteração do agente

Incidente de 06/11/2026: root num host Linux parou os serviços do agente (primeiro o `sensor-agentd`, depois os
outros) e tirou o bit de execução dos binários (`chmod -x`). A plataforma não gerou **nenhum** alerta: os alertas
de autoproteção do agente (`SENSOR-STOPPING`, `SENSOR-DOWN`, `SENSOR-TAMPER-INTEGRITY`, contrato §14.4) não
chegaram porque o enlace morreu antes, e a saúde do dispositivo só mostrava "offline" como aviso (ruim só depois de
24 h). Esta feature fecha as três lacunas:

1. **Interruptor de homem-morto** (`SENSOR-SILENCED`): a própria plataforma alerta quando um dispositivo que estava
   ativo para de falar com ela.
2. **Parada não autorizada**: o `SENSOR-STOPPING` do agente anti-tamper diz se a parada foi autorizada e quem pediu.
3. **Adulteração do agente** (`SENSOR-TAMPER-*`): toda intenção de adulteração vira alerta alto, agrupado no console.

## 1. `SENSOR-SILENCED` (plataforma, `openedr/silence.py`)

A manutenção periódica da API (`openedr/api/app.py`, a cada 30 s) roda o job sob um *advisory lock* de transação
(um worker por ciclo). Três fases:

**Abrir.** Para cada dispositivo `active`, que já foi visto (`last_seen_at`), o **último contato** é o maior de
`device.last_seen_at` (status, feeds, qualquer requisição autenticada), `device_presence.polled_at` (pedido de
comandos), `stream_seen_at` (canal push aberto) e `stream_closed_at` (quando o gateway viu o canal push terminar;
coluna nova, escrita por `push.release`). Passado o limite, nasce um alerta `source=platform`, `policy_id`
`SENSOR-SILENCED`, MITRE `T1685` (ATT&CK v20.1; antes `T1562.001`), e o dispositivo ganha `silenced_since` (= o último contato),
`silenced_kind` e `silence_alert_id`.

| Classe (`device_kind`) | Como se decide | Limite padrão | Severidade |
|---|---|---|---|
| `server` | tag `device_type`/`type`/`class`/`role`/`tipo`/`classe` = `server`/`servidor`; senão `isServer=true`; **ou nunca informado** (o limite mais estrito) | 10 min (`OPENEDR_SILENCE_SERVER_AFTER_S`) | high |
| `workstation` | tag com valor `laptop`/`notebook`/`workstation`/`desktop`/`estacao`, ou uma tag com esse nome (`laptop`), ou `isServer=false` | 60 min (`OPENEDR_SILENCE_WORKSTATION_AFTER_S`) — suspensão é normal | medium (`OPENEDR_SILENCE_WORKSTATION_SEVERITY`) |

Por tenant: `PUT /api/settings/sensor-silence` (admin, auditado `tenant.sensor_silence`) troca os dois limites
(120 s a 7 dias), a severidade das estações e liga/desliga o alerta; `null` volta ao padrão da plataforma.

**Não alerta** (isenções):

- janela de manutenção autorizada: um token de manutenção **assinado** do dispositivo com a janela aberta
  (`routes_maintenance`, `not_before ≤ agora < not_after`);
- dispositivo isolado pela plataforma (`isolation_state` `isolation_pending`, `isolated` ou `release_pending`);
- dispositivo fora de `active`: desinstalado (`deregistered`), revogado, substituído ou bloqueado;
- tenant desabilitado ou com o alerta desligado;
- silêncio mais velho que `OPENEDR_SILENCE_MAX_AGE_S` (7 dias) quando o job o vê pela primeira vez: ligar a feature
  não inunda o console com silêncios antigos (esses já são `offline_long`).

**Sem duplicar.** Um alerta por episódio: `external_id` = `SENSOR-SILENCED:<último contato em epoch s>` (único por
dispositivo) e um dispositivo já silenciado não é reavaliado até voltar a falar. Vários workers da API, ciclos
repetidos ou um reinício não abrem um segundo alerta.

**Volta.** Quando o último contato passa de `silenced_since` (ou o dispositivo sai de `active`), o job limpa
`silenced_*` (a saúde volta na hora; um status ou feed já basta para a saúde, antes do job) e marca o alerta
`silence_state=returned` com `returned_at` e `silence_duration_s`.

**Conclusão.** `OPENEDR_SILENCE_RETURN_GRACE_S` (5 min) depois da volta — tempo para chegar o que o agente gravou
no diário enquanto estava sem enlace —, o job junta os alertas da categoria "Adulteração do agente" do dispositivo
observados de 10 min antes do silêncio até o fim da carência e grava em `summary.reported` e numa nota do sistema
(autor nulo; histórico `system:sensor-silenced`):

| O agente relatou | Resultado (`outcome`) | O alerta |
|---|---|---|
| indício de adulteração: um `SENSOR-TAMPER-*`, um `SENSOR-STOPPING` com `authorized=false` (no desligamento do host, só se a conferência do `boot_id` deu `forged` ou `unverified`), um autorreparo (`SENSOR-SELF-HEALED`/`-FAILED`) | `tamper_reported` | continua aberto; sobe para pelo menos `high` |
| nada suspeito (só `SENSOR-DOWN`, parada autorizada ou nada) | `returned_clean` | se ninguém mexeu (`new`): resolvido automaticamente (auditado `alert.auto_resolve`); em análise: só a nota |
| saiu de `active` durante o silêncio | `device_removed` | revogado/substituído/bloqueado (ação da plataforma): resolvido; `deregistered` (o agente se desinstalou sem janela aberta): continua aberto |

Se o agente relatou um desligamento do host ainda não conferido (`shutdown_state=pending`, ver §2 "Desligamento do
host"), a conclusão espera a conferência (que sempre decide, no máximo uma vida de sessão depois da volta). O
resultado dela vai em `summary.shutdown_check` (`rebooted`, `forged`, `unverified`).

**Host desligado.** Se o dispositivo tem um desligamento anunciado pendente cujas paradas chegaram logo antes do último
contato (de 10 min antes até 10 min depois), o episódio abre **LOW** "Host desligado: sem contato com a plataforma
desde o desligamento anunciado às HH:MM UTC", com `summary.silence_reason=host_shutdown`, `host_shutdown=true` e
`shutdown_alert_id`. Todo episódio guarda o último `boot_id` do kernel provado antes do silêncio
(`boot_id_at_silence`, `boot_seen_at`).

### Saúde (`device_health.py`)

`presence` ganha o código `silenced`: **servidor silenciado = ruim na hora** (não depois de 24 h); estação
silenciada = aviso (e ruim depois de 24 h, como antes). A regra existe em Python (`is_silenced`, `evaluate`) e no
gêmeo SQL (`silenced_expr`, `state_expr`), testados juntos. Um dispositivo silenciado não é `online` (lista,
filtro e facetas). `GET /api/devices[/{id}]` traz `silenced`, `silenced_since`, `silenced_kind` e
`silence_alert_id`.

### Console

- Página do dispositivo: selo **Silenciado** no cabeçalho e o aviso **"Sensor silenciado desde HH:MM"** (com a data
  quando não é de hoje) com o link para o alerta; selo também na lista de dispositivos.
- Saúde: motivo "Sensor silenciado: parou de falar com a plataforma além do limite".

## 2. Parada autorizada ou não (`SENSOR-STOPPING`, contrato do agente §18.2/§18.3)

O agente anti-tamper (`docs/CONTRATO_BACKEND_v1.md` §18) faz **todos** os componentes
(`agentd`, `sensor`, `onaccess`, `responder`, `isolation_watchdog`) mandarem `SENSOR-STOPPING` ao receber
SIGTERM/SIGINT. A plataforma lê as colunas do §18.6 e, na falta delas, os tokens em português do `details`
(`componente=`, `autorizado=`, `base=`, `autorizacao=`, `nota=`, `solicitante_pid|uid|loginuid|sessao|tty|comm|fonte=`);
aceita também o formato provisório `requestedBy` (objeto JSON, que o gateway guarda como texto em vez de recusar o
item). **Falha fechada**: `authorized` presente mas não claramente verdadeiro conta como `false`; `?` e `-` viram
vazio.

| Situação | Título | Severidade |
|---|---|---|
| `authorized=false` | "Parada não autorizada do agente: `<componente>` por `<usuário ou uid>`" | critical |
| `authorized=true` e a plataforma confirma | **não é alerta**: aviso "Parada autorizada do agente: … (janela de manutenção emitida pela console)" ou "(atualização publicada pela plataforma)" na atividade do dispositivo ([atividade-do-agente.md](atividade-do-agente.md)) | — |
| `authorized=true` sem confirmação | "Parada autorizada localmente (não verificada pela plataforma): …" | medium |
| sem a coluna (agente antigo) | como antes ("Sensor parando…") | high |

**Confirmação pela plataforma** (`alerts.confirm_authorization`, na ingestão): o root do host consegue forjar a
base `installer`, e um agente comprometido pode dizer `token`. Por isso só sai da fila de detecções (vai para a
atividade do dispositivo) quando:
- um token de manutenção **assinado por esta plataforma** para o dispositivo cobre o horário do alerta (± 300 s,
  a tolerância do agente) — `authorization_check=platform_token`; ou
- base `installer` + `authorization` em `update`, `promote` (a autoatualização do agente) ou `repair`, quando o
  dispositivo informa uma atualização publicada pela plataforma (`pendingVersion` ou `updateNow` pendente/feito) **ou**
  a versão instalada mudou até 2 h antes ou depois da parada (`device_update_status.version_changed_at`, migração
  0055) — `platform_update`. A parada e o status com a versão nova chegam em qualquer ordem: quando o status chega
  depois, o gateway reconfirma as paradas de atualização ainda `unverified` daquela janela
  (`alerts.confirm_update_stops`, com o registro `system:update-confirmation` no histórico do alerta): o alerta
  ganha o aviso na atividade e, se ainda estava `new`, é resolvido com o motivo.
Assinatura do dispositivo inválida ou de outra chave nunca confirma.

**Desligamento do host**: uma parada não autorizada com `estado_sistema=desligando` nos `details` (o agente recebeu o
SIGTERM com o systemd desligando ou reiniciando o host) vira **LOW** "Agente parado pelo desligamento do host:
`<componentes>`", com `summary.host_shutdown=true`: nunca se mistura com uma parada não autorizada de verdade, que
continua CRITICAL. O mesmo vale para `SENSOR-DOWN` com `authorized=true`. Uma parada `unverified` conta como indício de
adulteração na conclusão do `SENSOR-SILENCED`.

- **Um alerta por desligamento** (lab 15/12/2026, agente 3.3.0-dev.933: 7+ alertas LOW por reinício, um por
  componente): as paradas com a marca a até 10 min umas das outras são um desligamento (`alerts._fold_host_shutdowns`,
  inclusive entre lotes e através da janela de 10 min). O alerta lista `components`, `stopped` (`componente:pid`),
  `stop_events` e `stops`; a assinatura pior entre as paradas fica em `device_signature`. O mesmo componente parando de
  novo com **outro pid** foi iniciado de novo: é o próximo desligamento (outro alerta). Reentrega não muda nada.
- **Conferência depois do fato pelo `boot_id` do kernel** (`silence.verify_shutdowns`, no mesmo ciclo do job; como a
  Referência 2, que confere a terminação depois pelo boot). Fonte: a prova de posse da sessão
  (`device_identity.last_boot_id`, `/proc/sys/kernel/random/boot_id` assinado pela chave do dispositivo). O `bootId`
  do `<sensorHealth>`/`<telemetryLoss>` é o da execução do sensor e muda a cada reinício do serviço: não serve.
  - `shutdown_boot_id`: o último boot provado **antes** da primeira parada; se a prova registrada já é posterior
    (paradas entregues só na volta), vale o `boot_id_at_silence` do episódio de silêncio que seguiu o desligamento.
  - Na volta, uma prova feita 5 min ou mais depois da última parada (antes disso ainda pode ser o host descendo):
    boot **diferente** = `rebooted`, o alerta LOW é resolvido automaticamente (auditado, `system:host-shutdown`);
    boot **igual** = `forged`, **HIGH** "Parada com desligamento forjado: o host não reiniciou" (ex.: `systemctl start
    shutdown.target --no-block` e depois cancelar, para o agente parar com a marca de desligamento); sem boot de antes
    para comparar, ou o dispositivo voltou a falar e não provou o boot em uma vida de sessão
    (`OPENEDR_AGENT_SESSION_TTL_S`) + 15 min = `unverified`, **HIGH** "Parada no desligamento do host sem confirmação de
    reinício" (a leitura conservadora de parada não autorizada: nunca descartada). Um alerta já fechado é reaberto.
  - Funciona com ou sem episódio de silêncio: um agente religado em poucos minutos no mesmo boot também é pego.
- **Os `systemctl` do próprio instalador** durante a atualização (`OEDR-LNX-0108`/`0114`, lab 18/12/2026) seguem o
  mesmo princípio, mas para regras do catálogo: um alerta por rajada e, com a atualização registrada pela plataforma,
  encerrados como autorizados. Veja [alertas agrupados](alertas-agrupados.md).
  - Limites: um host que fica calado depois de um desligamento anunciado fica "host desligado" LOW até voltar (a
    plataforma não tem como distinguir um host desligado de um agente parado que nunca volta); dois desligamentos
    seguidos sem prova no meio comparam o boot de antes do primeiro com o de depois do segundo.

**Acomodação depois de uma atualização publicada** (lab-linux-01, 29–30/11/2026: 5 de 8 atualizações deixaram alertas
HIGH de 80 s a 9 min depois das paradas já confirmadas):
- a morte de componente vista pela vigia das units do agente (`SENSOR-TAMPER-STOP`, `via=systemd`) por saída com
  erro (`died_exit`), watchdog do systemd (`died_watchdog`) ou OOM (`died_oom`) é falha do componente, não alguém
  parando o agente: "Componente do agente terminou sem aviso (`<componente>`): saiu com erro | travou (watchdog do
  systemd) | morto por falta de memória (OOM)", **MEDIUM** nas duas primeiras (a severidade que o agente manda). Morte
  por sinal (`died_signal`, `died_unknown`) continua "Adulteração do agente: tentativa de parar o agente", HIGH;
- até 15 min depois de uma parada confirmada como `platform_update`, `SENSOR-DOWN` e `SENSOR-TAMPER-*` (fora o de
  integridade) ganham `summary.after_platform_update` (o instante da parada) e o sufixo "(logo após atualização
  publicada)" no título; o `SENSOR-DOWN` cai para **MEDIUM** no máximo. Os outros mantêm a severidade: quem esperar uma
  atualização para agir continua visto, agora com o contexto. Nada é descartado. Se a confirmação chegar depois
  (lote atrasado ou a versão nova confirmando a parada), os alertas já gravados da janela são rotulados, com o
  registro `system:update-settle` no histórico.

Do lado do agente, a janela de acomodação e o health-check mais longo do `promote` estão no PR irmão
`fix/acomodacao-pos-atualizacao` do `segark-edr-agent`. Comparação com as referências (Ref1 Windows: carência de saúde
pós-atualização de 3.600 s que fecha quando os serviços voltam ao estado esperado; Ref1 Linux: pausa durante a
atualização + 20 s): é a mesma ideia, com janela curta e sem esconder morte por sinal.

O resumo leva `authorized`, `authorized_by` (token|installer|none), `authorization`, `authorization_note`,
`authorization_check`, `component`, `tamper_*` e `requested_by_*` (`uid`, `loginuid`, `session`, `tty`, `pid`,
`comm`, `exe`, `cmdline`, `source`, `age_ms`; `user` só do formato provisório).

### Assinatura do dispositivo (§18.6)

As linhas de anti-adulteração trazem `device_sig`/`device_key`: Ed25519 da chave da prova de posse do dispositivo
(pacote D) sobre `openedr-tamper-alert-v1\n<alert_id>\n<policy_id>\n<event_ts>\n<sha256 hex de details>\n<authorized>`.
A ingestão confere com a chave **registrada** (`device_identity.public_key`), nunca com a que veio na linha:
`summary.device_signature` = `verified`, `invalid` (alerta alterado), `key_mismatch` (assinado por outra chave),
`no_registered_key` (dispositivo legado) ou `absent`. Inválida ou de outra chave também conta como indício de
adulteração no `SENSOR-SILENCED`. O console mostra "Assinatura do dispositivo verificada" (ou o problema).

### Modo manutenção (token `maintenance`)

`POST /api/devices/{id}/maintenance-tokens` com `{"purpose":"maintenance"}` passa a valer para Linux (antes só a
redefinição de senha do Windows, que continua exigindo a capacidade anunciada): admin com MFA, código novo,
motivo, 1 a 24 h, auditado (`device.maintenance_token.issue`). O assinador já emite o
`MaintenanceAuthorization` com `{"purpose":"maintenance"}` (§15.2). No host, `sensor-installer maintenance start
--token <arquivo>` abre a janela até o `expiresAt` (`systemctl stop sensor-*` passa e cada componente relata
`autorizado=true base=token`); `maintenance end` fecha. A janela do token assinado é a mesma que isenta o
`SENSOR-SILENCED` e que confirma a parada autorizada. No console: aba Administração do dispositivo, cartão "Token
de manutenção", "Para quê: Modo manutenção (parar o agente com autorização)" e a duração da janela.

## 3. `SENSOR-TAMPER-*` (§18.1) e a categoria "Adulteração do agente"

Alertas de intenção do sensor eBPF, emitidos antes de o serviço cair. Todos **high** (critical se a linha disser;
nunca abaixo de high), `T1685` + as técnicas da linha em v20.1 (docs/AGENT_FEEDS.md §5.1), um por dispositivo, regra, operação, alvo e "quem" na
janela de 10 min (`SENSOR-TAMPER-<X>:<hash>:<janela>`; "quem" = `loginuid`/sessão/terminal do solicitante, senão o
PID). A mesma ação vista duas vezes (o `sudo` e o comando, um agente antigo que não deduplicava) é um alerta só com
`summary.occurrences` contando, que reabre se tinha sido fechado; dois alvos diferentes na janela são dois alertas
(antes, um por regra e janela juntava alvos diferentes). O resumo leva `rule_id` (a própria regra, também em
`SENSOR-STOPPING`/`SENSOR-DOWN`/`SENSOR-TAMPER-BLOCKED`) e o bloco `context` (processo, linhagem, usuário); quando o
ator é o próprio solicitante, quem logou, sessão e terminal do contexto vêm do solicitante se o agente os mandou
vazios (agentes anteriores à correção correspondente do agente), e o usuário do solicitante vem da coluna `user`. Tabela:

| `policy_id` | Título ("Adulteração do agente: …") |
|---|---|
| `SENSOR-TAMPER-STOP` | tentativa de parar o agente |
| `SENSOR-TAMPER-UNIT` | unit do systemd do agente alterada |
| `SENSOR-TAMPER-FILE` | arquivos do agente adulterados |
| `SENSOR-TAMPER-BPF` | programas eBPF do agente desanexados ou removidos |
| `SENSOR-TAMPER-INJECT` | injeção ou depuração no processo do agente |
| `SENSOR-TAMPER-PRELOAD` | pré-carregamento de biblioteca (ld.so.preload / LD_PRELOAD) |
| `SENSOR-TAMPER-NETBLOCK` | bloqueio de rede para a plataforma |
| `SENSOR-TAMPER-FREEZE` | agente congelado (SIGSTOP / cgroup freeze) |
| `SENSOR-TAMPER-CLOCK` | relógio do sistema alterado |

Outra regra `SENSOR-TAMPER-*` usa o `name` da linha. O título termina com "por `<usuário ou uid>`"; o resumo leva
`tamper_category`, `tamper_operation`, `tamper_target`, `tamper_via`, a autorização e o solicitante. As colunas
do §18.6 não precisam de esquema novo: o feed guarda qualquer coluna texto (mapa do ClickHouse).

`alert.category` = `agent_tamper` para `SENSOR-SILENCED`, `SENSOR-STOPPING`, `SENSOR-DOWN`,
`SENSOR-SELF-HEALED`, `SENSOR-SELF-HEAL-FAILED` e qualquer `SENSOR-TAMPER-*`. `GET /api/alerts?category=agent_tamper`
filtra e `GET /api/alerts/facets` conta (`facets.category`). No console: faceta **Categoria**, selo "Adulteração do
agente" e selo de autorização ("NÃO autorizada", "Autorizada só no host", "Autorizada") na fila, na prévia e no
detalhe; o cartão "Adulteração do agente" mostra autorização, base, conferência da plataforma, assinatura,
categoria, operação, alvo e quem pediu, e, no `SENSOR-SILENCED`, o silêncio e a tabela "O que o agente relatou ao
voltar".

## Configuração

| Variável | Padrão | O quê |
|---|---|---|
| `OPENEDR_SILENCE_JOB_ENABLED` | `true` | liga o job na API (a suíte de testes desliga e o dirige) |
| `OPENEDR_SILENCE_SERVER_AFTER_S` | 600 | limite dos servidores |
| `OPENEDR_SILENCE_WORKSTATION_AFTER_S` | 3600 | limite das estações/notebooks |
| `OPENEDR_SILENCE_WORKSTATION_SEVERITY` | `medium` | severidade das estações |
| `OPENEDR_SILENCE_MAX_AGE_S` | 604800 | silêncio mais velho que isso na primeira vista não alerta |
| `OPENEDR_SILENCE_RETURN_GRACE_S` | 300 | espera, depois da volta, pelos alertas do diário do agente |

Migração `0043`: `device.silenced_since/silenced_kind/silence_alert_id`, `device_presence.stream_closed_at`,
`tenant.silence_*`.

## Observações

- O tempo até o alerta depende dos limites configurados acima e de quando o gateway percebe o fim da conexão.
- Isolamento pela plataforma e janelas de manutenção autorizadas são tratados como silêncio esperado.
- Questões de segurança seguem o processo de *security advisory* descrito em `docs/SECURITY.md`.

Testes: `backend/tests/test_sensor_silenced.py` (job, idempotência, limites, isenções, volta e conclusão, saúde e
gêmeo SQL, parser anti-tamper, gateway com `requestedBy` objeto, categoria e facetas, API de configuração);
`web/src/pages/alerts/agentTamper.test.tsx` e `web/src/pages/devices/silenced.test.tsx`.
