# Isolamento de rede de um contêiner

O agente Linux isola a rede de **um contêiner** sem tocar no host nem nos outros contêineres: ele prende um programa
`cgroup_skb` no cgroup v2 do contêiner, que descarta todo o tráfego dele, exceto o loopback e as exceções assinadas. A
plataforma pede, acompanha e mostra só o que o agente confirmou, como no isolamento do host.

Código: `backend/openedr/container_isolation.py` (estado, reconciliação e inventário), `backend/openedr/actions.py`
(`ContainerIsolationPayload`, catálogo), tabela `container_isolation` (migração 0057), parser
`<containerIsolation>` em `backend/openedr/gateway/status_xml.py`, signer `signer/src/actions.rs` (valida com o próprio
módulo do agente, `sensor_wire::container_isolation`), console `web/src/pages/devices/ContainerIsolation.tsx`,
`web/src/lib/containerIsolation.ts`. Contrato: `crates/linux/17_sensor_wire/container_isolation.rs` do agente.

## A ação

`app_id = "ISOLATION"`, `kind = "ContainerIsolation"`. Papel responder, motivo obrigatório, sem segundo operador (como
o isolamento do host). Payload camelCase, campos desconhecidos recusados (pela API, pelo signer e pelo agente):

| campo | regra |
| --- | --- |
| `containerId` | id OCI (12 a 64 hexadecimais minúsculos; prefixo único no host) ou nome LXC/nspawn `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`. Hexadecimal com menos de 12 caracteres é recusado |
| `enabled` | `true` isola (ou atualiza exceções e prazo de quem já está isolado); `false` libera |
| `exclusions` | opcional, até 64; a mesma regra do isolamento do host (`exclusion_cidr_error`: ≥ /16 IPv4, ≥ /48 IPv6, bits de host zerados, sem curinga, loopback, multicast, broadcast nem IPv4 mapeado) |
| `expiresAt` | opcional, segundos Unix, até 30 dias à frente e ao menos 22 min (1320 s): o agente exige 5 min a partir do `issuedAt` do envelope, que pode sair até 15 min (o TTL da ação) depois do pedido, mais 2 min de folga de relógio. A console manda `durationSeconds` e a plataforma carimba `expiresAt` com o próprio relógio |

A liberação (`enabled=false`) não leva `exclusions` nem `expiresAt`. O signer revalida o prazo no relógio da assinatura:
um `expiresAt` que ficou a menos de 5 min não é assinado.

**Quem recebe.** Só o dispositivo Linux cujo agente anuncia `<capabilities schema="1" containerIsolation="true"/>`
(senão 400 `container_isolation_unsupported`), num host que não reportou `<containerIsolation supported="false">`
(cgroup v1, por exemplo: 409 com o motivo do agente). Um isolamento novo acima do teto do agente (256 contêineres
isolados ou em isolamento no host) é recusado com 409 `container_isolation_limit`; atualizar ou liberar um que já está
isolado continua valendo. Um prefixo que casa com mais de um contêiner conhecido: 409 `container_ambiguous`. Com o
registro do agente ilegível (`locked="true"`, abaixo): 409 `container_isolation_locked` com o motivo.

**Resultado** (`action_result.data`): `{containerId (id completo), state: isolated|released|not_isolated, changed,
runtime?, cgroup?, persistence?: pinned|legacy|memory, since?, expiresAt?, exclusions}`. Falhas comuns (contêiner não
encontrado, id ambíguo, cgroup v1, teto de 256, cgroup do próprio agente) chegam como `failed`/`rejected` com mensagem.
A página da ação mostra o estado, a persistência ("fixado no kernel (sobrevive ao reinício do agente)", "anexo antigo",
"em memória (reaplicado no reinício)"), o prazo e o número de exceções.

## Estados

`container_isolation` guarda uma linha por (dispositivo, contêiner), com os mesmos estados do host:
`not_isolated | isolation_pending | isolated | release_pending | unknown`.

- Criar a ação põe a linha em `isolation_pending`/`release_pending` e guarda o último estado confirmado (`prior_state`).
- A ação que termina `succeeded` confirma (`isolated` com origem `console`, prazo e exceções do payload; ou `not_isolated`
  com `ended_reason = released`). `failed`, `rejected`, `expired` ou `cancelled` devolvem a linha ao `prior_state`, a
  não ser que uma ação mais nova do mesmo contêiner esteja em voo (essa é quem decide).
- Só a ação mais recente da linha (`last_action_id`, ou uma criada depois dela) muda o estado: o resultado atrasado de
  uma ação mais antiga fica só no histórico dela.
- A linha criada por um prefixo vira o id completo quando o resultado chega com `data.containerId`, chegue o ack ou o
  resultado primeiro. Uma ação de contêiner em voo nunca segura o rollback do isolamento do host.
- A linha nasce com `INSERT … ON CONFLICT DO NOTHING` seguido de `SELECT … FOR UPDATE` (dois pedidos ao mesmo tempo não
  dão erro). Por dispositivo: no máximo 1000 linhas; as encerradas há mais de 30 dias saem, e no teto as encerradas mais
  antigas abrem espaço (isoladas e pendentes nunca saem). O status não cria linha isolada acima de 256 por dispositivo.

## Reconciliação pelo status

O `<containerIsolation>` de cada `computerStatus` é a fonte de verdade:

```xml
<containerIsolation schema="1" supported="true" count="1">
  <container id="<id completo>" runtime="docker" cgroup="/system.slice/docker-<id>.scope" source="console|policy"
             actionId="<opcional>" rule="<opcional>" since="1800000000" expiresAt="<opcional>"
             persistence="pinned|legacy|memory" droppedEgress="12" droppedIngress="3"
             exclusions="10.0.0.0/16,2001:db8::/48" enforced="true|false" waiting="<opcional, unix s>"/>
</containerIsolation>
```

- `enforced="false"`: o registro manda isolar, mas o anexo não está no kernel agora (o sensor está reaplicando, ou o
  contêiner está reiniciando). A console mostra "Isolamento não aplicado agora (reaplicando)" em destaque.
- `waiting`: o cgroup do contêiner sumiu nesse instante e o sensor espera até 10 min que o mesmo id volte (reinício do
  Docker/Podman) para isolá-lo de novo; depois sai da lista com `isolation_container_gone`. A console mostra "Contêiner
  parado; o isolamento volta se ele reiniciar". Ausentes, valem `enforced="true"` e sem espera.
- `locked="true"` (com `supported="true"` e `reason="registro ilegível: …"`): o arquivo de estado do sensor está
  ilegível e ele recusa isolar e liberar até ser corrigido. A console mostra o erro no dispositivo e no alerta, não
  oferece as ações e a plataforma não reconcilia nada desse status.

- Um contêiner listado fica `isolated` (inclusive a contenção automática das políticas, `source="policy"`, que não tem
  ação); runtime, cgroup, persistência, prazo, exceções e descartes vêm do agente. A mudança é auditada
  (`container.isolation_reported`).
- Uma linha `isolated` que o agente deixou de listar vira `not_isolated` com `ended_reason` = `expired` (o prazo passou,
  com 120 s de tolerância de relógio) ou `container_gone`.
- Nunca move uma linha pendente, nem uma confirmada há menos de 90 s (um status montado antes da ação pode chegar depois
  do ack), nem encerra nada de uma lista que não seja completa: só com `supported="true"`, sem `locked`, e com `count`
  presente e igual ao número de filhos, todos legíveis. Repetir o mesmo status não muda nada.
- O snapshot do dispositivo guarda só o resumo (`supported`, `reason`, `locked`, `count`); `device.container_isolation`
  = `{capability, supported, reason, locked, isolated_count}`.

**Linha do tempo.** A telemetria `container_events` traz `action` = `isolated`, `released`, `isolation_expired` ou
`isolation_container_gone`, além do ciclo de vida (`start`, `seen`, `stop`). Esses eventos chegam atrasados e fora de
ordem: só refinam o `ended_reason` e preenchem nome e imagem do contêiner, nunca o estado.

## Inventário: `GET /api/devices/{id}/containers`

Papel viewer. `?days=` 1 a 30 (padrão 7), `?limit=` até 500, `?state=isolated`, `?running=true|false`. Os contêineres de
`container_events` na janela (último nome, imagem, runtime, pod e namespace, primeira e última vez visto, em execução
pelo último evento de ciclo de vida, detecções do contêiner), junto do estado de isolamento. Agente anterior a
22/11/2026 não manda `runtime`, `pod` nem `namespace`: pod e namespace vêm então das detecções do contêiner e o runtime
do status do isolamento. Os isolados aparecem mesmo fora da janela. Com o data lake fora do ar, a resposta traz só as
linhas de isolamento (`datalake_available: false`).

O inventário da frota inteira (página "Contêineres", aba Imagens e o cartão da visão geral do dispositivo) está em
[container-inventory.md](container-inventory.md).

## Console

- **Alerta, card "Ativos afetados"**: com contêiner na detecção, papel responder e agente com suporte, "Isolar contêiner"
  ou "Liberar contêiner" pelo estado da plataforma. O modal pede o motivo (já preenchido com a detecção), a duração
  opcional e as exceções opcionais, e avisa: "O contêiner perde a rede (exceto loopback e as exceções). O host e os
  outros contêineres não são afetados. No Kubernetes o orquestrador pode recriar o pod, e a réplica nova não herda o
  isolamento." O estado só muda depois que o agente confirmar.
- **Dispositivo Linux, aba "Contêineres"**: a tabela do inventário com estado, origem (console/política), prazo,
  persistência e descartes, filtros "Só isolados" e "Só em execução", e as ações por linha. A faixa "N contêiner(es)
  isolado(s) neste host" aparece no topo quando há algum.
  - **A aba só aparece em host de contêiner.** Conta como host de contêiner o que mandou telemetria `container_events`
    nos últimos 30 dias (`device.containers_seen_at`, gravado no máximo uma vez por hora) ou o que mantém um contêiner
    isolado. É o `container_isolation.container_host` do dispositivo.
  - Um servidor sem runtime de contêiner não ganha a aba. Um link direto para `?tab=containers` ainda abre a aba, e
    ela mostra o estado vazio explicando de onde vem o inventário.
- **Executar ação** (menu do dispositivo): "Isolar contêiner da rede" e "Liberar contêiner", com o id, só quando o agente
  anuncia o suporte.

## Resposta automática pelas políticas

Proteção contra ameaças, seção "Resposta automática do sensor":

- `response.container_isolation_enabled`: "Isolar automaticamente o contêiner do processo detectado (auditoria: registra
  o que isolaria)". Sozinha, o sensor só registra.
- `response.container_isolation_enforce`: "Isolar de fato (exige o aceite de prevenção)". É flag de prevenção
  (`prevention.PREVENTION_FLAGS`): o agente só age com `prevention.opt_in`.

As duas ficam desligadas por padrão, e uma versão de política gravada antes delas continua compilando o mesmo chunk.
A ação manual do operador não depende delas (como o isolamento do host).

## Limites

- No Kubernetes o orquestrador pode recriar o pod: a réplica nova é outro contêiner e não herda o isolamento.
- Sem cgroup v2 o host não atende (o agente diz `supported="false"` com o motivo).
