# Alertas agrupados e a atualização do agente

Menos ruído de alertas repetidos sem perder um ataque de verdade. Código: `backend/openedr/alerts.py`
(`_fold_repeats`, `_authorize_agent_update`, `authorize_stored_agent_update`), console em
`web/src/pages/alerts/repeats.ts` e na página da detecção.

## Por que

Lab, 18/12/2026: na atualização automática do agente (3.3.0-dev.933 → 962), o `sensor-installer` antigo reinicia as
units do agente com 7 comandos `systemctl`, e cada um casou duas regras: `OEDR-LNX-0108` "Serviço de segurança ou de
logs parado pelo gerenciador de serviços" (LOW) e `OEDR-LNX-0114` "Operação de ciclo de vida de serviço via systemctl"
(MEDIUM), com o pai `/opt/sensor-spl.previous/bin/sensor-installer`. Eram 14 alertas por host; numa frota de 2.000
hosts, 28 mil por rodada. O agente 3.3.0-dev.981 resolve na origem (a janela de instalação confiável,
`crates/linux/01_ebpf_sensor/agent_window.rs` no repositório do agente), mas os agentes anteriores continuam mandando,
e há outras rajadas do mesmo tipo (um script que roda o mesmo comando várias vezes).

Os avisos do próprio agente na mesma atualização (janela de instalação aberta/fechada e as paradas autorizadas
confirmadas, mais 7 por host) não são alertas desde a migração 0078: vão para a atividade do dispositivo
([atividade-do-agente.md](atividade-do-agente.md)).

## 1. Um alerta por rajada

Na ingestão, depois das exceções de detecção e antes da gravação: as detecções da **mesma regra**, no **mesmo
dispositivo**, do **mesmo processo pai** e com a **mesma disposição** (aberta, encerrada pela mesma exceção ou
autorizada pela atualização do agente), dentro de **10 minutos** a contar da primeira ocorrência do grupo
(`REPEAT_FOLD_WINDOW`), viram **um** alerta:

| Campo | O quê |
|---|---|
| `summary.occurrences` | quantas ocorrências o alerta representa |
| `first_seen` / `last_seen` | a primeira e a última |
| `summary.repeat_targets` | o que cada uma fez (a linha de comando, senão o alvo, senão o programa), distintos, até 16 |
| `summary.repeat_targets_omitted` | quantos alvos distintos a mais não couberam na lista |
| `summary.repeat_ids` | os ids das ocorrências absorvidas (até 128; só no detalhe), para a reentrega não contar duas vezes |

"Mesmo processo pai" é o `parent_guid` do contrato `deteccao-contexto` (pid + início do processo, sem reaproveitamento
de pid); sem ele (agentes antigos), o pid e o executável do pai; sem nada disso, o dispositivo e a regra. Os
descendentes de um processo que já tem alerta da mesma regra continuam com o agrupamento por cadeia
(`_fold_chains`, lab 05/12/2026); este agrupa os irmãos. **Os eventos brutos ficam no data lake**: só o alerta é
agrupado.

O que nunca fica escondido:

- **Severidade maior**: uma ocorrência mais grave que o alerta em que cairia vira **alerta próprio** (as próximas da
  mesma gravidade se juntam a ele). Escolhemos o alerta novo em vez de subir a severidade do agrupado porque um alerta
  novo notifica, vai para o SIEM e entra na correlação de casos como novo; subir a severidade de um alerta que o
  analista talvez já esteja tratando não avisa ninguém.
- **Autoproteção e adulteração**: `SENSOR-*` (parada, silêncio, `SENSOR-TAMPER-*`, integridade, autorreparo…) têm as
  próprias regras (`_counted`, `_fold_host_shutdowns`) e nunca entram. Também ficam de fora malware (`threat_name`),
  RansomGuard e os relatórios de resposta ativa (`RESPONSE:*`).
- **Alerta fechado ou excluído** nunca recebe ocorrência nova (vira outro alerta), exceto o encerrado na chegada pela
  mesma exceção ou pela mesma autorização de atualização.
- Outro dispositivo, outro pai (o shell do intruso) ou fora da janela: outro alerta.

## 2. A atualização do agente (agentes anteriores à 3.3.0-dev.981)

Um `OEDR-LNX-0108` ou `OEDR-LNX-0114` cuja linhagem (o pai ou qualquer ancestral que o agente mandou) contém o
instalador do agente **e** que acontece durante uma atualização do agente **registrada pela plataforma** para aquele
dispositivo chega **encerrado** (`resolved`), **informativo**, com o título "… (autorizado: atualização do agente)", a
resolução "Autorizado: atualização do agente emitida pela plataforma (…)" e `summary.update_authorized` /
`summary.update_installer`.

Instaladores reconhecidos (`AGENT_INSTALLERS`, do contrato do agente): `/opt/sensor-spl/bin/sensor-installer`,
`/opt/sensor-spl.previous/bin/sensor-installer` (o nome que o sensor novo dá ao instalador antigo durante o
`promote`) e `/usr/lib/openedr-agent/sensor-installer` (modo pacote).

Atualização em andamento (`agent_update_in_progress`; o horário do alerta com a tolerância de 300 s do agente):

| `update_authorized` | Registro da plataforma |
|---|---|
| `update_now` | um "Atualizar agora" (`CORE/UpdateNow`) entregue ao dispositivo até 15 min antes |
| `version_confirmed` | o dispositivo informou uma versão **publicada** (release guardado, não retirado) como instalada até 15 min depois (`device_update_status.version_changed_at`) |
| `pending_version` | o dispositivo anunciou uma versão publicada em instalação (`pendingVersion`) num status a até 15 min, sem adiamento (`productDeferred` vazio: janela, pausa ou agendamento = nada rodando agora) |

O alerta e o status com a versão nova chegam em qualquer ordem: quando a versão nova chega depois, o gateway reavalia os
alertas dessas duas regras ainda `new` dos 15 min anteriores (`authorize_stored_agent_update`, registro
`system:agent-update` no histórico).

Caminho não é identidade (o root do host pode criar `/opt/sensor-spl.previous`): por isso a regra vale só para essas
duas políticas, só com o registro da atualização na plataforma e só por minutos. Qualquer outra regra, outra linhagem
(inclusive um caminho parecido, como `/opt/sensor-spl.evil/bin/sensor-installer`), ou sem atualização registrada: o
alerta normal. O evento segue no data lake.

## 3. Console

- Lista de detecções: o "×N" do alerta agrupado diz "N ocorrências em X min" ao passar o mouse; o autorizado leva a
  etiqueta "atualização do agente".
- Página da detecção: "14 ocorrências em 2 min da mesma regra, no mesmo dispositivo e a partir do mesmo processo pai",
  com a lista dos alvos (e quantos não couberam); o autorizado explica o motivo e mostra o caminho do instalador.

## Limites

- A janela é fixa a partir da primeira ocorrência (uma rajada contínua de 30 min gera 3 alertas, não 1).
- Uma reentrega de uma ocorrência absorvida depois de o alerta ser excluído, ou além das 128 lembradas, pode contar de
  novo (o gateway já descarta o lote repetido pelo `batchId`; isto é a segunda barreira).
- A exceção de detecção com condição (pai, ancestral, linha de comando: `detection-exceptions.md`) é o caminho para as
  rajadas benignas conhecidas que não são a atualização do agente.
