# RansomGuard na plataforma: política, alertas, rollback e liberação

Contrato do agente SEGARK: §1 (chunk de política
`ransomguard`), §2 (eventos `ransomware_*` do feed `av_events`, com o contexto da detecção) e §3 (ações
`RansomwareRollback` / `RansomwareRelease`). O RansomGuard é o motor anti-ransomware do serviço on-access: reconhece
um programa (ou um cliente SMB/Samba) cifrando ou destruindo arquivos em sequência, guarda cópias dos arquivos
antes de cada alteração e, em `block`, contém o ataque e desfaz as alterações. **Ligado por padrão em `block`, com
rollback** (padrões seguros, migração 0042; antes: desligado). **No Linux, `block` só chega a agentes com o motor
seguro** (`<policy ransomguardSafe="2">`); um agente anterior recebe `audit` sem rollback até ser atualizado
(seção 1.1).

## 1. Política

Proteção contra ameaças → seção **Proteção contra ransomware (RansomGuard)** (`content.ransomguard`). Cada campo
é o campo do chunk, com as faixas do contrato; o formulário mostra os mesmos limites.

| Campo | Padrão | Faixa |
|---|---|---|
| `mode` | `block` (0042; antes `off`) | `off`, `audit` (só alerta), `block` (contém o ataque). Recomendado: `block`; para só alertar numa política (grupo piloto, programa legítimo que reescreve em massa ainda sem exclusão), escolha `audit` nela. No Linux, `block` só vale com o motor seguro (seção 1.1) |
| `rollback` | `true` | só tem efeito em `block`; no Linux só restaura dados de usuário, nunca caminhos do sistema (seção 1.1) |
| `windows.short_files` / `short_secs` | 5 / 90 s | 1–1000 / 1–3600 |
| `windows.long_files` / `long_hours` | 50 / 24 h | `short_files`–100000 / 1–168, e `long_hours·3600 ≥ short_secs` |
| `backup.max_file_mb` / `ttl_min` | 512 MiB / 30 min | 1–16384 / 1–1440 |
| `backup.quota_permille` / `quota_max_gb` | 50 ‰ / 20 GiB | 1–500 / 1–4096 (vale o menor teto) |
| `backup.memory_mb` | 256 MiB | 16–4096 (só Windows) |
| `backup.preventive_snapshot` | `false` | btrfs/ZFS (Linux), VSS (Windows) ao virar suspeito |
| `exclusions.path_prefixes` | `[]` | até 256 caminhos absolutos, nunca a raiz, sem `.`/`..`, até 1024 caracteres |
| `exclusions.allow_thumbprints` | `[]` | até 1024 SHA-256 em hex minúsculo |
| `canary_dirs` | `[]` | até 64 diretórios absolutos |
| `remote.enabled` / `block_ip` / `drop_session` | `true` | |
| `remote.block_ttl_min` | 1440 | 1–43200 |
| `remote.never_block` | `[]` | até 256 IPs ou CIDRs |

* O backend valida com um espelho estrito (`openedr/policy/ransomguard.py`): campo desconhecido, valor fora da
  faixa, número que não é inteiro JSON (`5.0`, `"5"`, `true`) ou item repetido recusam a versão, com mensagem que
  nomeia o campo. O chunk é guardado com todos os campos explícitos e tem no máximo 64 KiB.
* Mudar `mode` ou `rollback`, ou incluir exclusão de caminho, thumbprint ou item de `never_block`, é mudança
  arriscada: quando a organização liga a aprovação de um segundo administrador (desligada por padrão,
  docs/SECURITY.md), a publicação exige essa segunda aprovação, como as outras opções de proteção.
* Versão salva antes da seção existir compila para o chunk `off`.

### 1.1 Linux: bloqueio só com o motor seguro (`ransomguardSafe="2"`)

**Por quê.** Num incidente em produção, o motor antigo do agente Linux, com o padrão `block` + rollback, conteve o
`dpkg` durante um `apt upgrade` comum e desfez as escritas dele: bibliotecas do sistema foram apagadas e o host ficou
inutilizável. Um gerenciador de pacotes reescreve muitos arquivos em sequência, como o padrão que o motor procura. O
agente corrigiu o motor (numa versão posterior do agente):

* gerenciadores de pacotes e ferramentas de manutenção do sistema (dpkg, apt, rpm, dnf, yum, zypper, pacman, snap,
  flatpak e afins) nunca são contidos nem têm as escritas desfeitas;
* o rollback só restaura ou apaga dados de usuário: nunca `/usr`, `/lib*`, `/bin`, `/sbin`, `/boot`, `/etc`,
  `/var/lib/{dpkg,apt,rpm,...}`, `/var/cache`, `/var/tmp/dracut*` nem as árvores de sistema do rootfs de
  contêineres.

**Contrato (capacidade anunciada).** O agente Linux com esse motor acrescenta ao elemento `<policy .../>` do
`computerStatus` o atributo `ransomguardSafe="2"` (ausente = motor antigo). A plataforma guarda o atributo como
os demais do `<policy>` (no `status_snapshot` do dispositivo, sem migração) e o lê de forma tolerante
(`compiler.ransomguard_safe`: espaços em volta ignorados; 1 a 3 dígitos ASCII; qualquer outra coisa = 0). Inteiro
≥ 2 = motor seguro.

**Na compilação do manifesto de cada dispositivo** (`compiler.compile_device`): a um dispositivo Linux que anuncia
`ransomguard` sem `ransomguardSafe` ≥ 2, o chunk da política efetiva com `mode=block` vai com `mode=audit` e
`rollback=false` (`compiler.gate_ransomguard`); `off` e `audit` vão como estão. A política guardada não muda: os
chunks são endereçados por conteúdo e compartilhados, então o chunk rebaixado é só outra entrada do repositório de
chunks, e o mesmo dispositivo passa a `block` no relatório de status em que anunciar o motor seguro (o gateway
recompila quando essa condição muda, como quando mudam os tipos anunciados). Agentes anteriores (ex.: 3.1.0-dev.316
e dev.330 do laboratório) recebem auditoria automaticamente. O agente Windows não é afetado (motor e contrato
próprios).

**Na console.**

* Página do dispositivo, cartão "Políticas efetivas": "Bloqueio desativado neste host até atualizar o agente",
  quando a política efetiva pede `block` e o agente não tem o motor seguro (`GET
  /api/devices/{id}/effective-policies` → `ransomguard: {safe_engine, downgraded}`).
* Página da política: "RansomGuard: bloqueio desativado em N host(s) Linux até atualizar o agente" (campo
  `ransomguard_downgraded` da política, contado entre os hosts em que ela é a efetiva).
* Formulário: o seletor de modo deixa claro "Auditar (audit): só alerta" e "Bloquear (block): contém o ataque";
  para só alertar num grupo, publique uma política dele com `audit`.
* **Entrega:** o chunk (`ransomguard`, o 16º tipo, último na ordem de assinatura do agente) só vai a agentes que
  anunciam `ransomguard` em `<policy chunkKinds>`; agente que não conhece um tipo recusa a política inteira. Sem o
  chunk, ou com `mode=off`, o RansomGuard do agente fica desligado.
* **Assinador:** o assinador valida cada chunk com o parser do próprio agente (`sensor_wire` vendorizado).
  Uma imagem do assinador anterior ao tipo `ransomguard` recusa o manifesto de um dispositivo que o anuncia
  (`device_policy.status = failed`, "unsupported chunk kind"). Atualize o assinador (`SIGNER_IMAGE`) antes de
  distribuir um agente que anuncia o tipo.

## 2. Alertas

| Evento (`av_events`, `trigger=ransomguard`) | O que a plataforma faz |
|---|---|
| `ransomware_suspect` | Nada nos alertas: evento pesquisável no Data Lake (`ev_av`: `kind`, `rg_*`, `process_guid`…). |
| `ransomware_detected` | Um alerta por `(dispositivo, rg_detection_id)` (`external_id` `ransomware:<id>`, política `openedr.ransomguard`, MITRE T1486). `result=contain` é o **pedido** de contenção: "Ransomware detectado: bloqueio pedido, contenção não confirmada: …" (HIGH) até a confirmação (seção 2.1); `audit`: "Ransomware detectado (só auditoria): …". |
| `ransomware_extended` | Atualiza esse alerta: arquivos e processos novos somados (até 64 arquivos guardados), `files_total`; **reabre** o alerta se estava encerrado (auditado `alert.reopen`). |
| `ransomware_suppressed` / `ransomware_cleared` | `suppressed` vira o estado; `cleared` fica em `lifecycle` (o fim da detecção no agente não diz nada sobre a contenção). |
| `ransomware_response` | Anexa o resultado do rollback (as 8 últimas respostas): `result` (`done`/`partial`/`failed`), `rg_rollback`, `rg_restored`, `rg_removed`, `rg_conflicts`, `rg_unrecoverable`, `rg_restore_failed`, `rg_rollback_steps` (passo, caminho, resultado), `rg_blocked_ips`, `rg_warnings`, falhas de kill e de bloqueio. |

* `detections` `RESPONSE:openedr.ransomguard` (o relatório de kill do sensor, `mortos=[…] recusados=[pid:motivo…]`):
  vira o seu próprio alerta com o que a resposta **fez** ("Resposta ativa falhou: nenhum processo encerrado (… N já
  tinham saído)", crítico; "Resposta ativa: N processo(s) encerrado(s)") e é ligado ao alerta da detecção
  (`summary.ransomware_alert_id`) pelo `detection_id` (quando o agente mandar), pelo pid ou pela ameaça, em qualquer
  ordem de chegada (os dois vêm em feeds e lotes diferentes). Vale para todo `RESPONSE:<regra>`: `mortos=[]` nunca
  aparece como sucesso.
* Atualização nunca cria alerta. Atualização cuja detecção não tem alerta (perdida ou ainda não recebida) fica só
  no Data Lake, com log.
* **Idempotência:** evento reentregue (mesmo `event_id` do agente) não muda nada; o alerta guarda os ids aplicados.
* Cada atualização gera uma entrada no histórico do alerta (`actor=agent`), com o que mudou.
* As colunas `rg_*` são lidas com limites (16 processos, 16 arquivos por evento, 16 passos de rollback,
  12 algoritmos). O contexto do processo principal do ataque (`process_guid`, `parent_guid`, `lineage`, `euser`,
  `login_user`, `target_*`, `context_source`) é guardado como o de uma detecção e aparece nos mesmos cartões.
* A lista de alertas leva as colunas planas (`rg_detection_id`, `rg_mode`, `rg_algorithms`, `rg_files_total`,
  `rg_state`, `rg_response`); o detalhe completo (`ransomware`: processos, arquivos, respostas) só vem no detalhe
  do alerta.

### 2.1 Estado honesto da contenção

Laboratório ubuntu24, 2026-12-09: a console disse "Ransomware contido / rolled_back" com `killed=0`, `restored=0`,
50 processos que "já tinham saído" e todo passo do rollback pulado, enquanto o ataque seguia. Desde então o estado é
avaliado pela plataforma (`alerts.ransom_assess`) a cada fato novo, em qualquer ordem, a partir de:

* relatórios de kill do sensor (acima), inclusive o re-kill da vigia (`OpenEDR.Ransom.Rekill`, ligado à detecção mais
  recente do dispositivo): `mortos`, recusas (`gone`/`reused` = já tinha saído; `alive_after_kill` e o resto = vivo),
  `truncado` (do relatório mais recente) e `contidos_no_kernel=[…]` (agente PR B #226; mostrado na tabela);
* `ransomware_response`: `rg_killed` (vivo no início da resposta e morto no fim), `rg_kill_failed` (vivos), o aviso
  "N processo(s) da detecção já tinham saído", contadores e passos do rollback;
* atividade do grupo depois do kill: `ransomware_extended` de **destruição** (com o motivo "arquivo(s) de sistema
  destruído(s), sem cópia" somado em `system_destroyed`). O `ransomware_extended` de **lote da lista de contenção**
  (agente PR B: mesmo `rg_detection_id`, `threat_name=OpenEDR.Ransom.Extended`, `rg_reason` "lista de contenção da
  detecção N: lote i/n") só acrescenta atores a casar com os relatórios de kill; nunca conta como atividade.

| Estado (`summary.ransomware.state`) | Quando | Gravidade |
|---|---|---|
| `detected` | bloqueio pedido, nada confirmado ainda | alta |
| `containment_failed` | nenhum processo do ataque encerrado (já tinham saído, recusa, kill não permitido), o grupo agiu mais de 5 s depois do último encerramento, ou seguiu agindo 30 s depois da detecção sem nenhuma confirmação | **crítica** |
| `containment_partial` | algum encerrado, mas outro seguiu vivo, ou o agente disse que a lista foi truncada | **crítica** |
| `contained` | ≥ 1 encerrado, nenhum vivo e nenhuma atividade depois | alta |
| `rolled_back` | contido, e o rollback restaurou sem perdas nem falhas | alta |
| `partially_rolled_back` | contido, rollback restaurou parte (sem cópia, conflito, falha) | alta |
| `irreversible` | contido, mas nada restaurado e algo perdido (passos pulados/falhos, arquivo de sistema sem cópia) | **crítica** |
| `audit` / `suppressed` | política só audita / programas liberados | alta |

* O porquê vai em `summary.ransomware.why` (pt-BR) e aparece no topo do cartão; `containment` e `recovery` são as
  duas dimensões (a console mostra a recuperação como selo mesmo quando a contenção falhou).
* A gravidade só sobe sozinha (nunca é rebaixada pela plataforma); o título acompanha o estado; a mudança vai ao
  histórico do alerta e, se o alerta está num caso, ao caso (`containment_changed`; caso automático sobe a
  prioridade, `priority_changed`).
* `summary.contained` é `true` só com contenção confirmada. Alertas gravados antes (sem `containment`) aparecem na
  console como "Bloqueio pedido (contenção não verificada)" e são reavaliados no próximo evento da detecção.
* Agente PR B (#226): no `ransomware_detected`, `processes` são só os atores (o gatilho primeiro) e o `pid` é quem
  fechou o gatilho (`summary.ransomware.actor`). Nenhuma coluna `rg_*` nova. Agente anterior: a lista pode ter
  processos que não eram o atacante (no laboratório, os 16 escritores do preparo), sem `contidos_no_kernel`; tudo o
  mais é lido igual.

### 2.2 Sensor fora durante o incidente

Com um alerta de ransomware ou de adulteração do agente (`SENSOR-TAMPER-*`) aberto, alto ou crítico e visto nas
últimas 6 h:

* o `computerStatus` com `sensorHealth state=disconnected` (ou `never_connected`), ou um reinício planejado
  (`services@sensorPlannedRestarts` subiu desde o status anterior), gera na
  hora o alerta da plataforma `SENSOR-OUT-DURING-INCIDENT` ("Sensor fora durante incidente aberto …", crítico; um por
  incidente, boot do sensor e tipo), ligado ao caso do incidente e anotado no alerta do incidente
  (`sensor_out_*`, histórico) — sem esperar o `SENSOR-DOWN` do agente (que só sai depois da janela de 300 s do
  reinício planejado) nem o `SENSOR-SILENCED` (10 min, e só quando o agentd para de falar);
* `SENSOR-DOWN` (motivos novos do PR A #227: `reexec_failed`, `exec_failed`, `spawn_failed`), `SENSOR-RESTART-FAILED`
  (PR A: o reinício planejado não voltou; `componente=agentd|sensor`, `motivo=…`) e a parada não autorizada viram
  críticos com o sufixo "— durante incidente aberto" e `summary.incident_alert_id`;
* `SENSOR-TAMPER-POLICY` (PR A: política ou estado do agente adulterados) é sempre crítico.

**Data Lake:** a migração 0009 do ClickHouse acrescenta ao `ev_av` as colunas pesquisáveis (`rg_detection_id`,
`rg_group`, `rg_mode`, `rg_algorithms`, `rg_files_total`, `rg_remote_clients`, `rg_reason`, `process_guid`,
`parent_guid`, `euser`, `login_user`, `target_kind`, `target_path`, `context_source`). A view muda no lugar
(`MODIFY QUERY`): nenhuma linha se perde durante a aplicação. A linha bruta de `events` guarda todas as colunas
(passos do rollback e avisos inclusive).

## 3. Página do alerta e ações

O alerta de ransomware mostra o cartão **Ransomware (RansomGuard)**: estado, id da detecção, modo do agente,
algoritmos, o que confirmou, cliente remoto, processos (`pid`, início em ticks, imagem), arquivos afetados e a
resposta mais recente, com os passos do rollback em tabela. Tudo ali vem do agente e é mostrado como texto.

| Botão | Ação (app `AV`, assinada) | Payload | Papel |
|---|---|---|---|
| **Refazer rollback** | `RansomwareRollback` | `{"detectionId": <rg_detection_id>}` | responder |
| **Liberar** | `RansomwareRelease` | `{"detectionId": <rg_detection_id>}` | responder |

* As duas pedem motivo (auditado em `action.create`) e entram na fila direto. A liberação espera um segundo
  administrador só quando a empresa exige (`policy_settings.require_second_approval`, desligado por padrão),
  como a restauração e a exclusão da quarentena. As duas são assinadas pelo assinador, que aceita exatamente
  `{"detectionId": <inteiro 1..2^64-1>}`.
* A API só as aceita para uma detecção que aquele dispositivo reportou (alerta `ransomware:<id>` no dispositivo;
  senão `404 detection_not_found`), por enquanto só em dispositivos Linux (o agente Windows ainda não as recebe
  pela nuvem: `400 unsupported_on_windows`), e recusa qualquer outro payload (`400 invalid_payload`).
* O agente Linux responde ao rollback com `{detectionId, queued: true}` e manda o resultado como um novo
  `ransomware_response` no mesmo alerta. Detecção liberada recusa rollback depois (no agente).

## 4. Runbook

**Ligar.** As políticas base já vêm em `block` com rollback; hosts Linux só bloqueiam com o agente atualizado
(motor seguro, seção 1.1) e, até lá, só alertam. Para começar só alertando num grupo, publique a política de
proteção contra ameaças dele com `mode=audit`; acompanhe os alertas, inclua exclusões para programas legítimos que
reescrevem em massa (destinos de backup em `exclusions.path_prefixes`, nunca árvores de sistema inteiras) e depois
volte a `mode=block`. Host com "Bloqueio desativado neste host até atualizar o agente": atualize o agente. Para voltar atrás: publique a versão anterior (ou `mode=off`); o agente
aplica na próxima busca da política (o push o acorda); sem o chunk, ou com `off`, o motor para.

**Contenção falhou ou parcial (crítico).** O agente pediu o bloqueio, mas nenhum processo do ataque foi encerrado,
ou o grupo seguiu agindo. Leia o porquê no topo do cartão e a tabela "Encerramento pelo sensor". Isole o host (se o
isolamento falhar, desligue a rede pelo hipervisor), encerre o processo pela resposta remota se o sensor estiver no
ar e trate o host como comprometido; com "Sensor fora durante o incidente", não há mais detecção nem contenção.

**Ataque contido.** Abra o alerta. Confira os processos, a linhagem (quem iniciou) e os arquivos. Se a resposta
diz `partial` ou lista conflitos, arquivos sem cópia ou falhas, isole o host se for preciso e use **Refazer
rollback** depois de corrigir a causa (ex.: falta de espaço): o agente restaura de novo a partir das cópias que
ainda tem (fixadas até a liberação). Acompanhe a ação na página dela; o resultado novo aparece no mesmo alerta.

**Falso positivo.** Use **Liberar**: o agente tira o grupo da contenção, solta as cópias fixadas e desbloqueia o
IP do cliente. Depois da liberação o rollback não é mais possível. Para o mesmo programa não ser detectado de
novo, inclua o thumbprint dele em **Programas liberados** na política de proteção contra ameaças do grupo (quatro
olhos). O agente ainda não informa o thumbprint no evento, então a console não consegue preenchê-lo sozinha
(proposta de contrato na PR).

**Diagnóstico.** `ransomware_response` sem alerta: procure no Data Lake (`ev_av`) o `ransomware_detected` com o
mesmo `rg_detection_id`. Dispositivo com a política `failed` e "unsupported chunk kind ransomguard": o
`sensor_wire` vendorizado no assinador é anterior ao tipo (seção 1).
