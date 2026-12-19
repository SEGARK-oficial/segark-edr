# Atividade do agente: avisos do ciclo de vida fora da fila de detecções

Os avisos informativos do ciclo de vida do agente vão para a **atividade do dispositivo**, não para a lista de alertas.
São a janela de instalação autorizada e as paradas autorizadas que a plataforma confirmou. Um ataque continua
alertando: tudo o que não é o ciclo de vida que a própria plataforma autorizou continua alerta, com a mesma severidade.
Código: `backend/openedr/device_activity.py`, `alerts.lifecycle_kind` / `_divert_lifecycle` / `confirm_update_stops`,
migração `0078`. No console, o cartão "Atividade do agente" fica na aba **Linha do tempo** do dispositivo.

## Por que

Lab, 19/12/2026: cada atualização do agente gerava, por host Linux, 7 "alertas" de severidade `informational`, todos
legítimos:

- 2 × "Janela de instalação autorizada aberta" (o sensor e o on-access validam a janela, cada um manda o seu) e
  1 × "Janela de instalação autorizada fechada" (`SENSOR-INSTALL-WINDOW`,
  `estado=aberta janela de instalação autorizada aberta: pid=… op=promote versão=… unit=sensor-promote.service até=…`);
- 4 × "Parada autorizada do agente: `<agentd|onaccess|responder|isolation_watchdog>` por systemd (atualização
  publicada pela plataforma)" (`SENSOR-STOPPING`, `sinal=15 … autorizado=true base=installer autorizacao=promote`).

Numa frota de 2.000 hosts são 14 mil itens por rodada na fila de detecções. São trilha de auditoria do dispositivo,
não alerta.

## O que vira atividade (e não alerta)

A regra está em `alerts.lifecycle_kind`, aplicada na ingestão depois das verificações da plataforma (assinatura do
dispositivo e confirmação da autorização). **Falha fechada**: qualquer coisa fora do esperado continua alerta.

| Aviso | Condição | `kind` |
|---|---|---|
| Janela de instalação aberta/fechada | `SENSOR-INSTALL-WINDOW` com severidade `informational` e `estado=aberta` ou `estado=fechada` nos `details` | `install_window` |
| Parada autorizada confirmada | `SENSOR-STOPPING` com `authorized=true` e `authorization_check` `platform_update` (atualização publicada) ou `platform_token` (janela de manutenção assinada pela console), fora de desligamento do host | `authorized_stop` |

Nos dois casos, uma assinatura do dispositivo inválida ou feita com outra chave (`device_signature` `invalid` /
`key_mismatch`) mantém o alerta.

A janela de instalação é validada pelo próprio agente: o arquivo pertence ao root, o instalador está vivo com o mesmo
`starttime` e roda numa unit `sensor-promote`/`sensor-repair`. A plataforma registra no aviso
`summary.update_in_progress`, que diz se ela tinha uma atualização do agente em andamento naquele dispositivo
(`update_now`, `pending_version`, `version_confirmed`). Vazio quer dizer que não tinha: foi um reparo feito pelo
operador, ou o caso merece um olhar. O console mostra "sem atualização da plataforma em andamento".

## O que continua alerta, como antes

- Parada **não autorizada** (`authorized=false`): critical.
- Parada autorizada **só pelo host**, sem atualização publicada nem janela de manutenção (`authorization_check=unverified`): medium,
  "Parada autorizada localmente (não verificada pela plataforma)". Ela vira atividade se a confirmação chegar depois
  (veja abaixo).
- Parada no desligamento do host (`estado_sistema=desligando`): low, um alerta por desligamento, verificado depois pelo
  `boot_id` ([sensor-silenciado.md](sensor-silenciado.md)).
- Sensor fora do ar (`SENSOR-DOWN`), inclusive com `authorized=true`; falha de reinício; sensor silenciado
  (`SENSOR-SILENCED`).
- Toda adulteração (`SENSOR-TAMPER-*`), integridade, autorreparo e descarte de alertas.
- Janela de instalação em qualquer outro estado (recusada, inválida, desconhecida) ou com outra severidade. Hoje o
  agente só registra a recusa no log do host.

A janela de acomodação depois de uma atualização publicada continua funcionando. Uma parada confirmada que foi para a
atividade ainda marca os alertas de autoproteção dos 15 minutos seguintes com "(logo após atualização publicada)" e
rebaixa o sensor fora do ar para medium, como antes.

## Confirmação que chega depois

Quando a versão nova chega depois das paradas, `alerts.confirm_update_stops` já confirmava as paradas `unverified` da
janela de 2 h. Agora cada parada confirmada também:

- ganha o seu aviso na atividade, ligado ao alerta (`alert_id`);
- se ainda estava `new`, é **resolvida** com o motivo "Resolvido automaticamente: parada autorizada confirmada pela
  plataforma (atualização publicada), registrada na atividade do dispositivo.";
- recebe o registro `system:update-confirmation` no histórico, com `moved_to: device_activity`. Uma parada que um
  analista já estava tratando (`in_progress`) não é fechada por trás dele.

## Alertas já guardados (migração 0078)

A migração cria `device_activity` e trata os alertas existentes que a ingestão nova não criaria, pela mesma regra
congelada no SQL:

- cada um ganha o seu aviso na atividade, com `alert_id`, inclusive os já encerrados, para que o histórico do
  dispositivo fique completo;
- os que ainda estavam `new` são resolvidos com o motivo "Resolvido automaticamente: aviso do ciclo de vida do agente
  (…), agora na atividade do dispositivo.", recebem uma entrada `system:agent-lifecycle` no histórico e têm
  `updated_at` atualizado, para que o SIEM veja o fechamento.

Nada é apagado. Alertas excluídos ficam como estão. Rodar de novo não muda nada. O downgrade remove a tabela, mas os
alertas resolvidos continuam resolvidos.

## Onde consultar

- **Console**: dispositivo → aba **Linha do tempo** → cartão "Atividade do agente", do mais recente para o mais antigo,
  com o botão "Mostrar mais antigos". Mostra tipo, aviso e detalhe: operação, versão, unit e motivo do fechamento da
  janela; componente e confirmação da parada.
- **API do console**: `GET /api/devices/{id}/activity?limit=&kind=&cursor=` (viewer+, ver
  [API_CONSOLE.md](../API_CONSOLE.md)).
- **SIEM**: `GET /api/integrations/v1/device-activity?from=&to=&limit=&cursor=`, com escopo `alerts:read`
  ([siem-integration.md](siem-integration.md)).
- **Data lake**: a linha do agente continua no feed `detections` (`policy_id` `SENSOR-INSTALL-WINDOW` /
  `SENSOR-STOPPING`), como sempre.
- **Sensor silenciado**: a conclusão de um silêncio lista os avisos da atividade no período ("[autorizada]"), que nunca
  contam como indício de adulteração.

## Efeito no SIEM

`GET /api/integrations/v1/alerts` deixa de trazer esses avisos novos, porque eles não são mais alertas. Os alertas
antigos resolvidos pela migração reaparecem uma vez, com `status=resolved`. O contrato do endpoint não muda: nenhum
campo sai e nenhum muda de significado. Para continuar recebendo os avisos, o coletor lê o endpoint aditivo
`/api/integrations/v1/device-activity`, com a mesma conta e o mesmo escopo. Quem consome os eventos brutos do feed
`detections` não percebe diferença.

## Limites

- A atividade não tem retenção própria. Como os alertas, fica enquanto o dispositivo existir, e sai junto com ele.
- Os avisos não entram em casos, não abrem incidente e não contam em "detecções abertas" do dispositivo.
