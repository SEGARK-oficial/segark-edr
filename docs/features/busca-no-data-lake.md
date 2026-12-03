# Busca no data lake (histórico)

Console: **Investigação → Busca de eventos** (`/investigation`). A caça com **SQL** no data lake (views de hunting, variáveis `$$…$$`,
execução assíncrona, histograma e pivôs) fica em **Investigação → Consultas** (`/investigation/queries`, ver [console.md](console.md#consultas-investigationqueries)).
`/investigation/data-lake` sem parâmetros abre "Consultas" no data lake; com `catalog=`, `feed=`, `saved=`… (os links antigos) abre esta busca.
Backend: `openedr/search.py`, `openedr/saved_searches.py`, `openedr/datalake_library.py`,
`openedr/api/routes_search.py`, `openedr/api/routes_saved_searches.py`. API: [API_CONSOLE.md](../API_CONSOLE.md#saved-searches-and-the-data-lake-catalog-routes_saved_searchespy).

## Ao vivo × data lake

O console tem dois jeitos de perguntar algo à frota, e o menu deixa a diferença explícita:

| | Consultas ao vivo (endpoints) | Busca no data lake (histórico) |
|---|---|---|
| Onde roda | no agente (Live Discover, SQL local) | na plataforma (ClickHouse), sem tocar nos endpoints |
| Quais dispositivos | só os **online** no momento | **todos**, inclusive os offline, os desligados e os já removidos |
| Que dados | o estado de **agora** (processos, sockets, arquivos, configuração) | a telemetria **guardada** (processos, rede, DNS, arquivos, autenticação, contêineres, detecções…) |
| Janela | o instante da consulta (e o buffer curto do sensor) | até 31 dias por busca (`/search/ioc`: até 366) |

Para perguntas que a busca estruturada não faz (agregar, contar por dispositivo, juntar processo com rede e
arquivo, prevalência na frota), há o **hunting com SQL** sobre as mesmas tabelas, por views de nomes estáveis e
com o mesmo isolamento por tenant: [hunting-sql.md](hunting-sql.md) (`/api/hunt`, tela **Consultas**).

O Live Discover não lê o data lake e o data lake não pergunta aos agentes ([live-discover.md](live-discover.md)).
Os dois se ligam por atalhos (abaixo). O cabeçalho da página de busca explica isso e leva às consultas ao vivo.

## Abas

- **Catálogo** (padrão quando a URL não pede outra coisa): buscas prontas, por categoria.
- **Buscas salvas**: as suas e as compartilhadas com a organização.
- **Busca livre**: fonte, dispositivo, período e texto. Abra **Opções da busca** para informar o ID do dispositivo, definir o tamanho da página ou escolher as colunas.
- **Indicadores (IOC)**: onde um IP, domínio, hash, caminho ou usuário apareceu, por dispositivo e fonte.

Todo o estado fica na URL (`tab`, `category`, `q`, `owner`, os campos do construtor, `catalog`, `v.<param>`,
`saved`): voltar, recarregar ou compartilhar o link traz a mesma tela. Os links antigos (`/investigation?feed=…`,
`?device_id=…`, `?tab=ioc&type=…&value=…`) continuam abrindo o construtor ou a busca de indicador.

## Catálogo

`backend/openedr/data/datalake_library.json`, versionado com o código, servido por `GET /api/datalake/library`
(`engine: "datalake"`). Cada entrada é uma *definição* de busca (a mesma forma das buscas salvas) com parâmetros
tipados: `{{nome}}` num valor de filtro, numa lista `in` ou no valor do indicador é trocado pelo que o analista
digitou, depois de conferido pelo tipo:

| Tipo | Aceita | Normaliza |
|---|---|---|
| `ip` | IPv4 ou IPv6 | forma canônica |
| `cidr` | rede IPv4 ≥ /8 ou IPv6 ≥ /16 (endereço sozinho = /32 ou /128) | zera os bits de host |
| `sha256` | 64 hexadecimais | minúsculas |
| `domain` | nome DNS | minúsculas, sem o ponto final |
| `port` | 1–65535 | número |
| `path` | absoluto (`/…`, `C:\…`, `\\…`) | — |
| `guid` | GUID de processo do agente | — |
| `container` | ID (ou o início dele) | minúsculas |
| `user`, `process`, `image`, `text` | texto sem caracteres de controle | — |

Um parâmetro opcional deixado vazio remove os filtros que o usam (ex.: *Falhas de login*, IP de origem opcional).

Categorias: IOC, Rede, Processos, Autenticação, Persistência, Contêineres. Exemplos: conexões com um IP ou com
uma faixa CIDR, porta remota, SNI e DNS de um domínio; onde um hash, IP, domínio ou usuário apareceu; detecções de
um hash; quem gravou ou criou um arquivo (pela detecção do antimalware ou pela atividade de arquivo); filhos de um
processo (por GUID), execuções de um programa ou de um diretório, linha de comando; logins de
um IP, sessões de um usuário, falhas de login, contas criadas/removidas; arquivos escritos sob um caminho, cron,
unidades systemd, `authorized_keys`, chaves Run do registro (Windows); contêineres de uma imagem, detecções numa
imagem, conexões de um contêiner; execuções de um hash. *Onde um hash apareceu* usa o índice de indicadores
(detecções, antivírus, integridade de arquivos e execuções de processo). O hash de uma execução só existe quando o
agente já o tinha em cache, e a primeira execução de um binário novo costuma vir sem ele
([processos detalhados](processos-detalhados.md)).

O catálogo organiza as consultas em uma lista por categoria, pesquisável por título, descrição e MITRE.
Abra uma consulta para ver a fonte, os filtros e preencher os parâmetros e o período (padrão 7 dias).
**Buscar no data lake** executa com esses valores. **Usar como modelo** abre um rascunho para edição.
A faixa “Do catálogo: …” mostra de onde veio a definição.

`tests/test_datalake_library.py` valida cada entrada contra o esquema da busca (mesmo código que monta o SQL), os
exemplos de cada parâmetro e os vínculos com o Live Discover (consulta e variáveis existem na biblioteca do
sistema indicado). `POST /api/datalake/library/{id}/resolve` devolve a definição com os valores, para automação.

## Buscas salvas

Tabela `saved_search` (migração `0058`): `tenant_id`, `owner_id`, `name` (3–120, único por dono sem diferenciar
maiúsculas), `description` (≤1000), `visibility` (`private` | `tenant`), `kind` (`events` | `ioc`), `definition`
(JSONB, ≤16 KiB), `tags` (≤10), `created_at`, `updated_at`, `updated_by`, `last_run_at`, `run_count`. Índices por
dono e por tenant+visibilidade; até 200 buscas por pessoa.

A `definition` é validada pelas regras de `openedr.search` (fonte, campos tipados, operadores, formas de valor,
colunas) antes de ser guardada e de novo ao rodar. Janela relativa (`{"preset": "7d"}`, resolvida a cada execução)
ou absoluta (`{"preset": "custom", "from", "to"}`, ≤31 dias). Não há ordenação a salvar: o resultado é sempre do
mais recente para o mais antigo (paginação por cursor).

Permissões: qualquer papel lê as compartilhadas e as próprias; analista salva e executa (executar é uma busca no
data lake, que já exige analista); só o dono ou um administrador altera ou apaga. Busca privada de outra pessoa ou
de outro tenant responde 404. Auditoria: `saved_search.create|update|delete` (campos e operadores dos filtros, nunca
os valores, que podem ser indicadores); cada execução entra como `search.events`/`search.ioc` com `saved_search_id`.

Na tela: **Salvar busca** no construtor e na busca de indicador (nome, descrição, visibilidade “Só eu” / “Toda a
organização”, etiquetas). Com uma busca salva aberta, o padrão é **Atualizar** a busca (dono ou admin) ou **Salvar
como nova**. A aba **Buscas salvas** lista com filtro *Todas / Minhas / Da organização* e busca por nome ou
descrição. Clique no nome para inspecionar a definição, em **Editar consulta** para alterar ou em **Executar** para rodar.
O link compartilhado aponta para a abertura sem execução. Os links antigos (`/investigation?saved=<id>`)
continuam executando ao abrir. A definição original roda via `POST /saved-searches/{id}/run` e registra a
execução. Uma edição pode ser testada na busca livre antes de atualizar a definição.

## Campos e curingas

O construtor lê `GET /api/search/schema`, que lista as fontes e os campos com o tipo. **Campos da fonte**
abre essa lista e permite inserir um filtro. Os resultados apresentam um inspetor com os campos do evento.
No filtro de um campo de texto, **curinga (*)** aceita `texto*` (prefixo sensível a maiúsculas) ou
`*texto*` (trecho, sem distinguir maiúsculas). As buscas salvas registram os operadores correspondentes,
`prefix` e `contains`. O catálogo mantém seus parâmetros tipados.

## Atalhos entre os dois mundos

**Data lake → ao vivo.** Uma entrada do catálogo pode declarar `live_discover: {id, vars, sistema}`; com os valores
preenchidos, o formulário e a faixa “Do catálogo” mostram **Conferir agora nos endpoints**, que abre:

```
/investigation/live-discover/query/<id da consulta>?v.<variável>=<valor>&os=linux|windows
```

(ex.: *Conexões com um endereço IP* → `hunt:ioc_connections_to_ip` com `v.ip`). As variáveis não mapeadas ficam com
o padrão da consulta (ex.: `hours`). Sem todos os valores mapeados, o botão não aparece.

**Ao vivo → data lake (contrato estável para outras telas):**

```
/investigation/data-lake?catalog=<id do catálogo>&v.<parâmetro>=<valor>[&run=1]
```

Abre o catálogo com o formulário da entrada preenchido; com `run=1` e todos os valores válidos, vai direto aos
resultados (janela padrão de 7 dias). Com `device_id=<id>`, a busca fica restrita àquele dispositivo.

**Detecção → quem gravou o arquivo.** Uma detecção com caminho de arquivo (`target_path`, ou o `path` de uma
detecção do antivírus) tem **Mais → Quem gravou este arquivo**. O atalho abre `file_writer_from_detections` com o
caminho, o SHA-256 e o dispositivo da detecção. Ele existe porque a linha de quarentena do antivírus não traz o
processo. Quem traz é a detecção do antimalware ao fechar a escrita (`E_SCAN_TYPE_ON_ACCESS_CLOSE`), com
`process_guid`, linha de comando, usuário e pai, também em `/tmp`. Já `file_events` só cobre os diretórios
observados (`data_collection.tables.file_events.paths`; padrão `/etc`, `/root`, binários, systemd, cron e chaves
SSH). Para esses diretórios há *Quem criou ou alterou este arquivo (atividade)*. A linha de qualquer resultado abre
a árvore do processo exato pelo `process_guid` (PID e instante quando não há guid). Os ids e parâmetros estão em `datalake_library.json`; a busca de indicador
também aceita `/investigation?tab=ioc&type=<ip|domain|sha256|path|user>&value=<valor>&range=7d`.

## O que não faz

- Não agenda buscas nem alerta sobre resultados (uma busca salva é executada por alguém).
- Não há ordenação configurável nem agregações (contagem por campo): o resultado é a lista de eventos. Para isso,
  use o [hunting com SQL](hunting-sql.md).
- O `cidr` exige rede de pelo menos /8 (IPv4) ou /16 (IPv6); uma faixa mais larga é quase a frota toda e fica cara.
- O filtro de domínio do DNS e do SNI é “contém” (pega subdomínios, e também nomes que só contêm o texto).
