# Inventário de contêineres da frota

Os contêineres e as imagens que os agentes Linux viram, na frota inteira e por host, junto do isolamento de rede de
cada contêiner ([container-isolation.md](container-isolation.md)).

Código: `backend/openedr/container_inventory.py` (agregação e junção), `backend/openedr/api/routes_containers.py`
(rotas), console `web/src/pages/containers/ContainersPage.tsx` (página "Contêineres"),
`web/src/pages/devices/DeviceContainersCard.tsx` (cartão da visão geral do dispositivo), `web/src/api/containers.ts`.
Testes: `backend/tests/test_container_inventory.py`, `web/src/pages/containers/containers.test.tsx`.

## De onde vêm os dados

- **Telemetria `container_events`** (data lake): uma linha por evento de ciclo de vida (`start`, `seen`, `stop`) e da
  linha do tempo do isolamento. Colunas `time, container_id, action, pid, executable, image, name, eid` e, nos agentes
  a partir de 22/11/2026, `runtime` (`docker`, `containerd`, `cri-o`, `podman`, `cri`, `lxc`, `systemd-nspawn`), `pod`
  e `namespace` (Kubernetes), vazias quando o agente não sabe. A plataforma lê as colunas pelo nome.
- **Detecções** (`feed='detections'` com `container_id`): a contagem de detecções do contêiner na janela e, para os
  agentes que ainda não mandam `pod`/`namespace`, o `pod_name` e o `namespace` da detecção.
- **Tabela `container_isolation`** (Postgres): o estado de isolamento confirmado pelo agente e, para agente antigo, o
  `runtime` que o status do isolamento informou. A linha do tempo também preenche o `runtime` de uma linha de
  isolamento que ainda não o tinha.

Ordem de preferência por campo: o valor da telemetria; senão o das detecções (pod e namespace) ou o da linha de
isolamento (runtime); senão vazio.

**Uma consulta agregada por pedido.** O data lake agrupa as linhas da janela por (dispositivo, contêiner): o último
nome, imagem, runtime, pod e namespace, a primeira e a última vez visto, o último evento de ciclo de vida (em execução =
o último não é `stop` e o contêiner não terminou isolado) e as detecções. O resultado vem do mais recente para o mais
antigo, limitado a 20.000 pares (`truncated: true` quando passa: valem os mais recentes; filtre por host ou diminua a
janela). Busca textual, hostname, estado de isolamento, runtime de agente antigo e as facetas são resolvidos sobre
esse resultado, junto das linhas de isolamento.

**Isolados fora da janela.** Um contêiner isolado (ou com ação em andamento) aparece mesmo que não tenha telemetria na
janela, com o nome e a imagem que a plataforma guardou. Os contêineres com isolamento já encerrado só aparecem se
foram vistos na janela (a aba do dispositivo mostra também os encerrados).

**Data lake fora do ar.** Nenhuma rota falha: a resposta traz só os isolamentos registrados na plataforma, com
`data_incomplete: true` (e `datalake_available: false`), e a console avisa.

**Tenant.** Toda consulta é do tenant do usuário: filtro no Postgres e a política de linha do data lake. Um
`device_id` de outro tenant é 404.

## Rotas (papel viewer)

### `GET /api/containers`

Um item por (host, contêiner) da janela, com o isolamento.

| parâmetro | regra |
| --- | --- |
| `days` | 1 a 30 (padrão 7) |
| `q` | até 128 caracteres; procura (sem diferenciar maiúsculas) no nome, imagem, id, hostname e pod |
| `device_id` | um host do tenant (404 se não for) |
| `image` | a referência completa (`nginx:1.27`); `image=-` = imagem desconhecida |
| `runtime` | `docker`, `containerd`, `cri-o`… (o efetivo: telemetria ou status do isolamento) |
| `namespace` | namespace do Kubernetes |
| `state` | `isolated`, `pending` (isolamento ou liberação aguardando o agente) ou `not_isolated` |
| `running` | `true` ou `false` (pelo último evento de ciclo de vida) |
| `sort` | `last_seen` (padrão, mais recente primeiro), `name`, `image`, `host` |
| `limit`, `offset` | `limit` 1 a 500 (padrão 100); `offset` ≥ 0 |

Resposta: `{items, total, limit, offset, window_days, truncated, datalake_available, data_incomplete, facets}`. Cada
item tem os campos da aba do dispositivo (`container_id`, `short_id`, `name`, `image`, `runtime`, `pod`, `namespace`,
`first_seen`, `last_seen`, `running`, `detections`, `state`, `isolation`) mais `device_id`, `hostname` e `device:
{hostname, os, state, container_isolation: {capability, supported, locked, reason}}` (o que as ações por linha
precisam). `facets`: `runtime`, `namespace` (10 maiores), `state` e `running`, `[{value, count}]`; a contagem de uma
faceta ignora o próprio filtro e respeita os outros.

### `GET /api/container-images`

Por imagem da janela: `{image, repository, tag, digest, containers, running, hosts, first_seen, last_seen, isolated,
detections, runtimes}`. `repository`/`tag`/`digest` separam a referência (`registry:5000/time/api:2.1@sha256:…`); um id
de imagem `sha256:…` é o próprio repositório, sem tag. `isolated` conta os contêineres da imagem isolados agora, também
os vistos antes da janela (uma imagem só com isolados fora da janela aparece com `containers: 0`).

Parâmetros: `days`, `q` (parte do nome da imagem), `runtime` (o da telemetria), `sort` (`containers` padrão, `hosts`,
`detections`, `isolated`, `last_seen`), `limit` ≤ 500, `offset`. A imagem desconhecida vem à parte em `unknown` (ou
`null`), fora da paginação.

### `GET /api/devices/{id}/containers/summary`

O resumo de um host para o cartão da visão geral: `{window_days, seen, running, isolated, pending, detections,
last_seen, runtimes, images (5 maiores, a desconhecida por último), image_count, namespaces (5), pods (5), truncated,
datalake_available, data_incomplete, container_isolation}`. Uma consulta ao data lake, só deste host, e só quando a
visão geral do dispositivo é aberta: a lista de dispositivos nunca consulta o data lake.

## Console

- **Menu "Endpoints" → "Contêineres"** (`/containers`), com duas abas. Todos os filtros ficam na URL (compartilhável).
  - **Contêineres**: nome e id curto, imagem (link para os contêineres da imagem), host (link para a aba Contêineres do
    dispositivo), runtime, pod/namespace, em execução ou parado, isolamento (os mesmos selos da aba do dispositivo),
    visto por último e detecções. Facetas de isolamento, execução, runtime e namespace; busca; janela (1, 7, 14 ou 30
    dias); ordenação; paginação. "Agrupar por namespace" agrupa a página atual. Quem é responder isola ou libera pela
    linha, com o mesmo modal da aba do dispositivo, quando o agente do host anuncia o suporte.
  - **Imagens**: repositório, tag, contêineres, em execução, hosts, isolados, detecções, runtimes e visto por último. O
    clique numa imagem abre a aba Contêineres filtrada por ela (`/containers?image=…`); a imagem desconhecida fica na
    última linha (`image=-`).
- **Dispositivo, visão geral, cartão "Contêineres"**: só em host de contêiner (`container_isolation.container_host`,
  o mesmo critério da aba). Em execução, vistos em 7 dias, isolados (em destaque quando há algum), visto por último,
  runtimes, imagens mais usadas (link para a aba Imagens), namespaces e pods, e "Ver todos" para a aba Contêineres do
  dispositivo. Host sem contêiner e Windows não mostram o cartão.

## Limites

- O inventário é o que a telemetria viu: um contêiner que não gerou evento na janela (agente sem sensor, telemetria de
  contêineres desligada) não aparece, a não ser que esteja isolado.
- O agrupamento por namespace é da página exibida; para ver um namespace inteiro, use o filtro.
- `hosts` de uma imagem com isolados fora da janela é o maior entre os hosts da janela e os hosts dos isolados.
