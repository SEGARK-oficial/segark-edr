# Exclusão lógica de detecções, casos e dispositivos

Um administrador pode excluir uma **detecção**, um **caso** ou um **dispositivo**. A exclusão é lógica: o item some
de todas as leituras do console e da API, mas continua no PostgreSQL por `deleted_retention_days` (padrão **90 dias**)
e pode ser restaurado nesse prazo. Depois disso, a manutenção periódica da API o remove de vez.

Código: `backend/openedr/deletion.py` (regras, restauração e remoção definitiva), `backend/openedr/api/routes_deletion.py`
(rotas), `backend/openedr/models.py` (o filtro global), migração `0061_logical_delete`. Console: botão **Excluir** nas
páginas da detecção, do caso e do dispositivo (`web/src/components/DeleteItem.tsx`) e a página **Excluídos** em
`/trash` (`web/src/pages/admin/TrashPage.tsx`).

## Quem e por quê

- Só o papel **admin** exclui e restaura (os três tipos). Os demais papéis recebem 403.
- Todo pedido leva um **motivo** de 4 a 500 caracteres, que vai para a auditoria junto com o estado anterior do item.
- No console, o botão **Excluir** (contorno vermelho) fica na página de cada item, no painel lateral da detecção e na
  barra de seleção das filas de Detecções e de Dispositivos (até 100 de uma vez). Só aparece para administradores.

## O que some

`alert`, `investigation_case` e `device` ganharam `deleted_at`, `deleted_by` e `delete_reason`. Enquanto
`deleted_at` estiver preenchido, o item não aparece em nenhuma leitura:

- **Detecções e casos**: o filtro é global. Toda consulta ORM que cita `Alert` ou `InvestigationCase` recebe
  `deleted_at IS NULL` automaticamente (listas, facetas, contagens, histogramas, painel, `critical_unassigned`,
  `open_alerts` do dispositivo, API de integração SIEM, detecções de um caso, busca global, reputação e história do
  incidente, `GET` por id). Só o que precisa ver o excluído pede isso explicitamente (`INCLUDE_DELETED`: a lixeira, a
  restauração, a remoção definitiva e a deduplicação da ingestão). SQL bruto e `exists()` do Core não passam pelo
  filtro e filtram por conta própria; `tests/test_deletion.py` falha se um novo trecho desses esquecer.
- **Dispositivos**: o filtro é explícito (`Device.visible()`), porque o gateway precisa continuar encontrando o
  dispositivo (ele responde 410 ao agente) e as detecções de um dispositivo excluído continuam na fila. Cobre a lista
  e as facetas, o `GET` e toda rota que nomeia o dispositivo (404 `not_found`, igual a um id desconhecido), o painel,
  os grupos de falha, alvos do Live Discover, membros de grupos, anéis de atualização, alvos de política e o
  inventário de isolamento de contêineres. A restrição `ck_device_deleted_retired` garante que um dispositivo excluído
  nunca esteja `active` nem `blocked`: assentos e licença (`seats.py`, `licensing.py`), compilação de política,
  rollouts e o sensor silenciado, que só olham dispositivos ativos, nunca o veem.

Um item excluído responde **404 `not_found`** no `GET` por id, exatamente como um id que não existe.

O que fica de fora de propósito: o histórico de ações e sessões de Live Response já executadas e os resultados de
consultas do Live Discover passadas continuam mostrando o nome do host (são registro do que foi feito); o relatório de
uso (`usage_report.py`) continua contando o tempo de assento do dispositivo enquanto ele estava ativo; e a contagem
de detecções do sinal de rollback de conteúdo (`content_rings.py`) inclui as excluídas, como inclui qualquer status.

## Ingestão

A ingestão nem ressuscita nem esconde:

- Uma **reentrega** do mesmo `external_id` continua deduplicada pela restrição única e a detecção continua excluída.
- Uma **nova ocorrência** tem seu próprio `external_id` e vira uma detecção nova e visível, no mesmo grupo
  (`group_key`).
- Nas janelas que acumulam ocorrências (adulteração do agente, `SENSOR-TAMPER-*`), uma ocorrência nova não atualiza a
  detecção excluída: ganha uma detecção própria (`<external_id>~<id da excluída>`).
- Uma atualização do RansomGuard (`ransomware_extended`…) de uma detecção excluída não chega a nenhum alerta: fica só
  no data lake, como acontece com uma detecção sem alerta.

## Sem segundo administrador

Decisão do dono do produto (27/11/2026): **um administrador exclui, na hora**, mesmo com o modo de dois
administradores do tenant ligado (`policy_settings.require_second_approval` vale só para a publicação de políticas). A
fila de pedidos da primeira versão (`deletion_request`) saiu na migração `0062`.

## Por tipo

### Detecção

Some de todas as filas e contagens e **sai do caso** em que estava: `case_id` fica nulo, o caso que ela deixou fica em
`alert.left_case_id` e a linha do tempo do caso registra a saída (`unlinked_alert`, `via: "alert_deleted"`).

- Se era a **última detecção do caso**, o caso é excluído junto (`case.delete` com `auto: true` e `alert_id`;
  `investigation_case.deleted_with_last_detection`). A resposta da exclusão diz `case_deleted: true`.
- **Restaurar** a detecção traz de volta status e responsável e a religa ao caso que ela deixou, se ele existir. Se o
  caso foi excluído junto com ela, ele é restaurado também. Um caso que um administrador excluiu de propósito não volta
  com a detecção: ela fica sem caso.

### Caso

Excluir um caso **libera as detecções dele**: elas voltam à fila sem caso (`case_id` nulo, `left_case_id` = o caso) e
podem entrar em outro caso. Restaurar o caso religa as que ainda estão livres; uma que entrou em outro caso fica lá.
Na remoção definitiva, `left_case_id` vira nulo (`ON DELETE SET NULL`).

### Dispositivo

- Excluir um dispositivo `active` ou `blocked` também o **revoga** (estado `revoked`, sessões revogadas, igual a
  `POST /api/devices/{id}/revoke`): a plataforma deixa de aceitar o agente (410 `device_revoked`). O agente **não é
  desativado no host**: a proteção continua funcionando offline, sem enviar nada. O console avisa antes de confirmar.
- As detecções do dispositivo **não** são excluídas: continuam na fila com o nome do host, e o link do dispositivo
  vira o texto "dispositivo excluído" (`device_deleted: true` na API). A história do incidente de uma detecção dele
  continua abrindo, porque lê a telemetria do data lake; a página do dispositivo, a árvore de processos e as ações
  de resposta, não.
- Restaurar limpa só a exclusão: o estado continua o que era depois dela (`revoked`, `deregistered` ou `superseded`).
  O host precisa de uma **nova inscrição** para voltar a reportar. Não há opção de "reativar", por decisão.

#### Token contra adulteração por 90 dias

O agente instalado continua protegido contra adulteração mesmo depois que o dispositivo é excluído (e revogado): se ele
foi excluído antes de ser desinstalado, quem administra tem a janela de retenção (90 dias) para pegar o token e
desinstalá-lo. O
"token de desinstalação" é o token de manutenção assinado (`routes_maintenance.py`, propósito `uninstall` ou
`maintenance`), verificado pelo agente sem rede com a chave de ações, pedido com MFA, código TOTP novo e motivo.

Antes ele só saía para dispositivos `active`. Agora sai também para um dispositivo **excluído enquanto estiver
dentro da janela de retenção** (e só então). O assinador aceita o dispositivo excluído (`signer/src/db.rs`). Depois
da janela, ou da remoção definitiva, o dispositivo responde 404. Um dispositivo revogado que não foi excluído
continua sem token (409 `invalid_state`), como antes.

**Nada estático é guardado**: cada token é assinado na hora do pedido, vale para aquele dispositivo, por no máximo
24 h, e é entregue uma única vez (o envelope é apagado ao baixar). Na página **Excluídos**, a aba Dispositivos tem o
botão **Token de desinstalação** enquanto a janela está aberta.

## Retenção e remoção definitiva

A cada ciclo (30 s), a manutenção da API (`openedr/api/app.py`) chama `deletion.purge_once`: por tipo, até 200 itens
excluídos há mais de `deleted_retention_days` (`OPENEDR_DELETED_RETENTION_DAYS`, de 1 a 365, padrão 90) são apagados
de vez, cada tipo na sua transação, cada item auditado. Casos primeiro, depois detecções, depois dispositivos.

- A remoção de um **dispositivo** é em cascata no PostgreSQL: vão junto as detecções que restarem dele, ações,
  tokens, sessões e o resto do que tem FK para `device` (todas são `ON DELETE CASCADE` ou `SET NULL`). O número de
  detecções removidas vai na auditoria (`alerts_removed`).
- A **telemetria no ClickHouse não é apagada**: segue a retenção do data lake (TTL). A busca no data lake continua
  encontrando eventos de um dispositivo excluído até o TTL vencer.
- Depois da remoção, restaurar responde 404. Passada a janela mas antes do ciclo de remoção, também (a restauração
  só vale dentro da janela).

## Auditoria

| Evento | Quando | `detail` |
|---|---|---|
| `alert.delete`, `case.delete`, `device.delete` | exclusão feita | `reason`, `previous` (estado anterior), `purge_at`; num dispositivo vivo, `revoked: true`; numa detecção com caso, `case_id` e `case_deleted`; num caso, `alerts_freed` (e `auto`, `alert_id` quando saiu com a última detecção) |
| `device.revoked` | a exclusão revogou o dispositivo | `via: "delete"`, `previous_state` |
| `alert.restore`, `case.restore`, `device.restore` | restauração | `reason`, `previous` (quando e por quem foi excluído, motivo); `case_id` / `case_restored` numa detecção; `alerts_linked` num caso |
| `alert.purge`, `case.purge`, `device.purge` | remoção definitiva (ator `system`) | `label`, `deleted_at`, `deleted_by`, `reason`, `previous`, `retention_days`; num dispositivo, `alerts_removed` |

## API

Todas sob `/api`, papel admin:

| Método | Rota | O quê |
|---|---|---|
| POST | `/alerts/{id}/delete`, `/cases/{id}/delete`, `/devices/{id}/delete` | `{reason}` → `{state: "deleted", purge_at, revoked, case_deleted}` |
| POST | `/alerts/bulk-delete`, `/cases/bulk-delete`, `/devices/bulk-delete` | `{ids, reason}` (1 a 100) → `{deleted, ids, not_found, revoked, cases_deleted, purge_at}`: a mesma exclusão para cada item, numa transação só, com a auditoria de cada um; um id desconhecido ou já excluído vai em `not_found` e o resto segue |
| POST | `/alerts/{id}/restore`, `/cases/{id}/restore`, `/devices/{id}/restore` | `{reason}` → `{state: "restored"}`; 404 fora da janela ou depois da remoção |
| GET | `/deleted?kind=alert\|case\|device&limit&offset` | itens com `kind`, `id`, `label` (título ou hostname), `deleted_at`, `deleted_by_name`, `reason`, `purge_at` |
| GET | `/deletion-settings` | `{retention_days}` (o que o diálogo do console avisa) |

A API de integração SIEM nunca entrega uma detecção excluída e não avisa a exclusão: o coletor só deixa de recebê-la.
