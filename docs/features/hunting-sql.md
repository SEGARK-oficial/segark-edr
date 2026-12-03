# Hunting com SQL no data lake

SQL livre (dialeto ClickHouse) sobre a telemetria guardada, com variáveis `$$Nome$$` no estilo do Live Discover,
agregações (`GROUP BY`, `count`, `groupArray`, `min`/`max`), CTEs e JOINs entre views de
nomes estáveis. Uma biblioteca única junta as consultas do data lake, as do Live Discover (ao vivo, nos endpoints)
e as salvas pela equipe.

- Backend: `openedr/hunt.py` (validação, variáveis, execução), `openedr/api/routes_hunt.py` (rotas),
  `openedr/device_dim.py` (nomes dos dispositivos nas views), `datalake/migrations/0017_hunt_views.sql` (views),
  `openedr/data/hunt_schema.json` (esquema servido ao console), `openedr/data/hunt_datalake_library.json`
  (biblioteca de sistema), migração Alembic `0066_hunt_sql`.
- Console: tela **Consultas** (`/investigation/queries`), em PR separado.
- API: [API_CONSOLE.md](../API_CONSOLE.md#hunting-com-sql-routes_huntpy).

Fora desta versão: agendamento, promoção para regra de detecção, consultas entre tenants e escrita no data lake.

## Segurança

Três camadas, cada uma testada sozinha contra o ClickHouse 24.3 real (`tests/test_hunt_security.py`):

1. **RBAC do ClickHouse: o "hunter" do tenant (barreira principal).** Toda consulta de hunting roda com um usuário
   próprio por tenant, `<db>_h_<hex>`, diferente do leitor da busca estruturada. O papel dele, `<db>_hunter`, só tem
   `SELECT` em `<db>_hunt.*` (as views), nada em `<db>.*`, nada em `system.*` (além das colunas de
   `system.processes` abaixo), nenhuma função de tabela (`URL`, `REMOTE`, `FILE`, `CREATE TEMPORARY TABLE`…). As
   views são `SQL SECURITY DEFINER` (rodam como o dono que aplicou a migração) e filtram
   `tenant_id = getSetting('SQL_openedr_tenant')`; esse setting é **CONST** no perfil do hunter, então nenhum
   `SETTINGS`, parâmetro HTTP ou texto de SQL troca o tenant. Resultado: mesmo uma SQL que passasse pelo validador
   não conseguiria ler tabela crua, tabela de sistema nem outro tenant. Toda view, inclusive as internas, mantém o
   filtro de tenant: é ele que isola.
2. **Verificação pelo parser do ClickHouse (autoritativa, no caminho de execução).** Antes de cada execução (e no
   `/validate`), o backend pede `EXPLAIN AST` da SQL compilada ao próprio hunter e percorre a árvore: toda
   `TableIdentifier` precisa ser view de hunting ou CTE da consulta, sem banco; função de tabela só
   `numbers`/`zeros` (e `values`) com inteiros literais ≤ 1 000 000; nenhuma função proibida, qualquer que seja a
   grafia (escapes viram o nome real na árvore); nenhum identificador qualificado com banco; o segundo argumento de
   `IN` que for nome é tratado como tabela. Se as views/CTEs da árvore divergirem das que o tokenizer achou, a
   consulta é recusada.
3. **Validador do backend** (`hunt.analyze`), com linha e coluna no erro:
   - uma instrução só, começando por `SELECT` ou `WITH`; comentários `--` e `/* */` aceitos e **removidos**;
   - fora de textos e comentários só ASCII imprimível (NBSP e outros espaços Unicode são recusados); identificador
     entre aspas/crases sem `\` e só ASCII;
   - proibidos: `SETTINGS`, `FORMAT` (a função `format(...)` é aceita), `INTO OUTFILE`, `INSERT`, `ALTER`, `CREATE`,
     `DROP`, `TRUNCATE`, `KILL`, `SET`, `OPTIMIZE`, `ATTACH`, `DETACH`, `GRANT`, `REVOKE`, `RENAME`, `DELETE`,
     `UPDATE`, `SYSTEM`, `USE`; `system.`, `information_schema`;
   - funções de tabela e de saída do contrato (`url`, `remote`, `file`, `s3`, `mysql`, `postgresql`, `executable`,
     `merge`, `view`…), `dictGet*`, `joinGet`, `sleep*` e as de identificação do servidor (`version`, `hostName`,
     `uptime`, `serverUUID`, `filesystem*`, `hasColumnInTable`, `currentUser`/`user`, `currentDatabase`/`database`,
     `getMacro`…);
   - toda posição de tabela é conferida: o item depois de `FROM`, de **cada** vírgula da cláusula FROM (inclusive
     depois de `ON …` e `USING (…)`) e de cada `JOIN`; `ARRAY JOIN` só quando `ARRAY` não é um apelido
     (`AS array`); `IN nome`. Só views de hunting e CTEs; as internas (`_device`, `_proc_image`, `_proc_context`) são
     recusadas;
   - `X.Y` só quando `X` é view, CTE ou apelido declarado na consulta (`x.1` de tupla é aceito); para o Map use
     `columns['chave']`;
   - chaves `{ }`, `$` fora de `$$Nome$$` e `#` são recusados; até 32 KiB.
4. **A SQL enviada é reconstruída** a partir dos tokens validados (comentários saem, textos reemitidos com os mesmos
   limites) e **envolvida**: `SELECT * FROM (<sql>) LIMIT <limit + 1>` (`limit` ≤ 10 000, padrão 1 000).
5. **Janela obrigatória.** `from`/`to` (ISO 8601 UTC; padrão as últimas 24 h; no máximo 31 dias) chegam às views
   pelos settings `SQL_openedr_from` / `SQL_openedr_to`. `SETTINGS` é proibido; sem esses settings as views não
   respondem (`Unknown setting`).
6. **Variáveis nunca viram texto de SQL.** `$$Nome$$` vira parâmetro ligado `{v_<slug>:<Tipo>}`; dentro de um texto
   (`'%$$Device$$%'`) o texto vira `concat('%', {v_device:String}, '%')`.
7. **Nunca com o dono.** Com credenciais de dono (sem os hunters por tenant), o hunting responde 503
   `hunting_unavailable`; só a suíte de testes liga `OPENEDR_HUNT_OWNER_FALLBACK` (ignorado em produção).
8. **Autoverificação.** Na primeira consulta de cada tenant (e a cada 5 min) e no `openedr provision-roles`, o hunter
   tenta `SELECT 1 FROM system.query_log LIMIT 0`: tem de ser negado (497, ou 60 quando o 24.3 esconde a tabela sem
   grant). Se não for, o hunting fica desativado (503) e o log diz o que ligar: no 24.3 da imagem do deploy e do CI
   `access_control_improvements.select_from_system_db_requires_grant` já vem ligado; num **ClickHouse externo**
   ([BANCO-EXTERNO.md](../BANCO-EXTERNO.md)) confira essa opção, senão o hunting não funciona (e com ela desligada
   qualquer usuário leria o `system.query_log` de todos os tenants).
9. **Limites** (o ClickHouse é dividido com o ingest): perfil do hunter com `max_memory_usage` 2 GB,
   `max_memory_usage_for_user` 4 GB, `max_threads` 4, `max_concurrent_queries_for_user` 8, `max_rows_to_read` 5 bi,
   `max_bytes_to_read` 500 GB, `max_result_bytes` 64 MiB, `max_execution_time` 30 s — todos como restrição (a SQL
   não sobe) — e uma QUOTA por hora (1 200 consultas, 50 bi de linhas lidas, 4 GB de resultado, 2 h de execução).
   Com 4 GB por usuário e 8 consultas simultâneas por usuário, deixe folga de memória para o ingest no servidor do
   ClickHouse (o `deploy/docker-compose.yml` limita o contêiner a 4 GB: num servidor dedicado, reserve ao menos
   o dobro do que o hunting de um tenant pode usar). No backend: 3 execuções ativas por usuário (429
   `too_many_runs`), 6 por tenant (`too_many_runs_tenant`, numa fila de 16 threads), 30 execuções por minuto por
   usuário (`rate_limited`) e 512 MiB de resultados guardados por tenant em 24 h (`result_quota`). O resultado é lido
   em streaming e cortado em 10 000 linhas / 8 MiB, sem carregar o resto na memória da API. Recomenda-se também um
   limite de memória no contêiner da API.
10. **Auditoria**: `hunt.run.start` na criação, **com o texto da SQL** (fica pelo prazo do audit log, não só pelos
    30 dias do `hunt_run`), e `hunt.run` ao fim (sha256, nome, `query_ref`, `ref_matches`, variáveis, janela, views,
    linhas, bytes, duração, status, também quando uma execução órfã é fechada); `hunt.export`;
    `hunt.query.create|update|delete`.
11. **Papéis**: `analyst` executa, valida, exporta e salva consultas privadas; só `admin` compartilha com a
    organização (`visibility = tenant`) — também pelo Live Discover, onde a consulta salva por um analista passa a
    nascer privada — e altera ou apaga consultas de outros. Uma execução só é vista pelo autor e pelos
    administradores. Nomes de consultas salvas são únicos **por dono** (um 409 não revela o título da consulta
    privada de outra pessoa).
12. **Mensagens de erro** chegam ao console em português e sem nome de banco, SQL das views internas ou caminhos do
    servidor; o texto original do ClickHouse fica só no log.

### Grants que o `provision-roles` cria

```sql
CREATE ROLE <db>_hunter;                              -- REVOKE ALL antes
GRANT SELECT ON <db>_hunt.* TO <db>_hunter;           -- só as views
GRANT SELECT(query_id, user, query, read_rows, read_bytes, elapsed, total_rows_approx) ON system.processes
    TO <db>_hunter;
CREATE ROW POLICY <db>_hunter_own_queries ON system.processes USING user = currentUser() TO <db>_hunter;
CREATE SETTINGS PROFILE <db>_hunter_limits SETTINGS readonly = 2, max_memory_usage = … MIN 1 MAX …, … TO <db>_hunter;
CREATE QUOTA <db>_hunter_quota KEYED BY user_name FOR INTERVAL 1 hour MAX queries = 1200, … TO <db>_hunter;
CREATE USER <db>_h_<hex> …; GRANT <db>_hunter TO <db>_h_<hex>;   -- um por tenant, senha derivada do mestre
CREATE SETTINGS PROFILE <db>_hp_<hex> SETTINGS SQL_openedr_tenant = '<tenant>' CONST TO <db>_h_<hex>;
REVOKE SELECT ON <db>_hunt.* FROM <db>_tenant_reader;  -- o leitor da busca não lê as views
GRANT INSERT ON <db>.device_dim TO <db>_ingest;        -- o gateway mantém os nomes dos dispositivos
```

O progresso e o cancelamento usam o **próprio hunter do tenant** (ele vê e mata só as suas consultas): a API de
produção não tem a senha do dono do ClickHouse (só o job `migrate` tem).

### Dados pessoais (LGPD)

Para o inventário de tratamento e o DPIA:

- `hunt_run.result` (PostgreSQL) guarda por **24 h** as linhas devolvidas, que podem conter dados pessoais da
  telemetria (contas, linhas de comando, IPs, nomes de arquivo, hostnames); depois das 24 h só o registro da
  execução (sem as linhas) fica, por 30 dias.
- O audit log guarda, pelo seu próprio prazo, o texto da SQL (`hunt.run.start`) e os **valores das variáveis**
  (`hunt.run`), que podem ser dados pessoais digitados pelo analista (um usuário, um IP).
- O CSV exportado sai do controle da plataforma: o `hunt.export` registra quem exportou, quantas linhas e quando.
- Tudo fica no tenant: só o autor e os administradores do tenant veem uma execução.

## Views

Todas trazem `time` (`DateTime64(3)` UTC), `device_id`, `device_name`, `device_os` (`linux`/`windows`) e
`event_id`. O esquema completo (tipo, descrição e exemplo de cada coluna) sai de `GET /api/hunt/schema`.

| View | Colunas |
|---|---|
| `process` | `action` (`exec`, `snapshot`, `start`, `exit`, `image_load`), `process_pid`, `process_guid`, `process_name`, `process_path`, `process_command_line`, `process_sha256`, `process_uid`, `process_euid`, `process_gid`, `process_egid`, `user_name`, `group_name`, `user_sid`, `integrity`, `parent_pid`, `parent_guid`, `parent_path`, `parent_name`, `parent_command_line` |
| `file` | `action`, `file_path`, `file_dest_path`, `count`, `container_id`, `process_pid`, `process_guid`, `process_path` (absoluto), `process_name`, `process_exe_raw`, `process_command_line`, `process_sha256`, `user_name`, `process_uid`, `parent_path`, `parent_name` |
| `network` | `direction`, `protocol`, `src_port`, `dst_ip`, `dst_port`, `sni`, `bytes_in`, `bytes_out`, `count`, `container_id` + o bloco de processo de `file` |
| `dns` | `query`, `query_type`, `resolver`, `count` + o bloco de processo de `file` |
| `auth` | `feed`, `type`, `action`, `user_name`, `uid`, `src_ip`, `terminal`, `message`, `process_pid`, `process_path` |
| `detection` | `alert_id`, `rule_id`, `rule_name`, `severity`, `mitre` (Array), `process_*`, `parent_*`, `target_path`, `lineage` |
| `av` | `kind`, `threat_name`, `file_path`, `file_sha256`, `action`, `blocked`, `process_guid`, `process_path` |
| `fim` | (Windows Server) `change`, `target_kind`, `path`, `value_name`, `value_type`, `user_name`, `process_name` |
| `events` | genérica: `feed`, `columns` (`Map(String, String)`): pacotes agendados, syslog, `action_result`… |

**Processo resolvido.** O pai de um processo vem do último exec/start/snapshot do `ppid` no mesmo dispositivo até o
instante do evento; nos feeds de arquivo, rede e DNS o processo vem do último exec do `pid` (ASOF JOIN). Quando o
evento (ou o filho) traz um guid e o processo achado tem outro, o resultado é descartado (melhor vazio que errado).
A busca do processo olha a janela **e mais um dia antes dela**, para achar processos que começaram na véspera; o
inventário diário de processos ([inventario-de-processos.md](inventario-de-processos.md)) cobre os mais antigos.
Os agentes ainda não preenchem `process_guid` em arquivo/rede/DNS ([AGENT_FEEDS.md](../AGENT_FEEDS.md)); quando
preencherem, a validação pelo guid passa a valer sem mudança aqui.

**Nome do dispositivo.** `device_dim` (ClickHouse, `ReplacingMergeTree(updated_at)`) é uma cópia de hostname, `os` e
`os_name` do PostgreSQL. O gateway grava no enroll e quando um status muda hostname ou sistema (sem nunca falhar a
requisição do agente); `openedr sync-device-dim` (também rodado pelo `openedr migrate`) copia o que estiver faltando
ou diferente, e apaga antes as linhas datadas no futuro (relógio errado), que ganhariam para sempre o `argMax` e as fusões. Um dispositivo sem linha em `device_dim` aparece com `device_name = ''`.

**Custo.** Cada view lê só a janela (poda por partição diária e pela chave `tenant_id`; conferido com
`EXPLAIN indexes = 1`), e os JOINs de processo montam uma tabela hash com os processos da janela + 1 dia. Em teste
com 500 000 processos e 500 000 conexões num dia, `SELECT count() FROM network` (com o processo resolvido) leva
~0,2 s. Janelas de 31 dias numa frota grande podem chegar aos limites de 30 s / 4 GB: filtre por dispositivo ou
encurte o período.

## Variáveis

`$$Nome$$` (letras, números, espaço e pontuação simples, até 64; ex.: `$$Command Line$$`,
`$$Ignore when > N Duplicates$$`). Tipos:

| Tipo | Parâmetro | Aceita |
|---|---|---|
| `string` | `String` | texto até 1024, sem caracteres de controle |
| `int` | `Int64` | inteiro |
| `float` | `Float64` | número finito |
| `datetime` | `DateTime64(3, 'UTC')` | ISO 8601 (sem fuso = UTC) |
| `ip` | `String` | endereço IPv4/IPv6 (normalizado) |
| `sha256` | `String` | 64 hex (minúsculo) |
| `list_string` | `Array(String)` | lista (ou texto separado por vírgula/linha), até 1000 itens; use `has($$Lista$$, coluna)` |

Valor vazio: usa o padrão da variável; um `string` ainda vazio usado em `LIKE`/`ILIKE` vira `'%'` (tudo);
qualquer outro vazio é 422 `variable_required`. Uma variável na SQL que não está declarada é 422
`variable_unknown` (com linha e coluna); ao validar um rascunho (`/validate`) ela é tratada como texto.

## Execução

`POST /api/hunt/runs` valida (tokenizer e depois `EXPLAIN AST` do ClickHouse, como o hunter), aplica os limites,
grava um `hunt_run` e o audit `hunt.run.start`, devolve `202 {id, status: "running"}` e executa numa thread do
processo da API (16 threads, no máximo 6 execuções de um mesmo tenant), com `query_id = hunt-<id>`. Com
`query_ref` e uma SQL diferente da referência, o run fica com `ref_matches: false` e o nome `<título> (modificada)`. Qualquer worker da API responde `GET /api/hunt/runs/{id}`: o progresso
(`read_rows`, `read_bytes`, `elapsed_ms`) vem de `system.processes` enquanto roda; `DELETE` faz `KILL QUERY` pelo
`query_id`. O resultado (≤ 10 000 linhas, ≤ 8 MiB) fica em `hunt_run.result` por 24 h; o registro sem as linhas
fica 30 dias (alimenta "Executadas recentemente"). `time_column` é a primeira coluna `DateTime` do resultado (o
console monta o histograma com ela). Uma execução cuja thread morreu (reinício da API) vira `error` /
`interrupted` depois de 2 min.

## Biblioteca unificada

`GET /api/hunt/library` junta:

- a biblioteca de sistema do data lake (`hunt_datalake_library.json`, `ref = system:<id>`);
- a biblioteca do Live Discover (`source: live`, `ref` = o id atual; executa por `/api/live-discover/runs`);
- as consultas salvas do tenant das duas fontes (`ref = saved:<uuid>`): as compartilhadas e as privadas do usuário.

Categorias (ícone = token do design system): `process` Processos, `file` Arquivos, `network` Rede, `dns` DNS, `auth`
Logins e contas, `persistence` Persistência, `privilege` Privilégios, `evasion` Evasão, `detection` Detecções,
`malware` Malware/AV, `container` Contêineres, `device` Dispositivo, `windows_registry` Registro (Windows), `custom`
Da equipe (todas as salvas), `recent` Executadas recentemente (virtual: o que o usuário rodou, data lake e ao vivo).
As categorias do Live Discover são mapeadas (`execution`/`triage` → `process`, `credential_access` → `privilege`,
`lateral_movement`/`command_and_control` → `network`, `discovery`/`inventory`/`compliance`/`vulnerability` →
`device`, tabelas de registro → `windows_registry`).

### Consultas de sistema do data lake

| ref | O que responde |
|---|---|
| `system:dl_process_generic_linux` / `_windows` | **Busca genérica de processos**: agrupa por usuário, pai, processo, linha de comando, sha256 e caminho, com `Devices_With_Observable`, `Device_List`, `FirstSeen`, `LastSeen`, `Counter`, `PID_LIST` e `Parent_PID_LIST` (guids); variáveis Device, Command Line, Process Name, Parent Process Name, User Name (padrão `%`) e Ignore when > N Duplicates (1000) |
| `system:dl_process_events_linux` / `_windows` | eventos de processo um a um (equivalente a `running_processes_linux_events`) |
| `system:dl_ssh_authorized_keys_changes` | quem alterou `authorized_keys`, com caminho absoluto, linha de comando e pai |
| `system:dl_rare_binaries` | binários vistos em ≤ N dispositivos (prevalência) |
| `system:dl_process_from_tmp` | execuções de `/tmp`, `/var/tmp`, `/dev/shm` e das pastas temporárias/públicas do Windows |
| `system:dl_network_by_process` | conexões de saída por processo e destino |
| `system:dl_dns_rare_domains` | domínios consultados por poucos dispositivos |
| `system:dl_remote_logins` | logins com origem remota, com falhas |
| `system:dl_detections_by_rule` | detecções por regra, com dispositivos e exemplos |
| `system:dl_av_by_sha256` | registros do antimalware de um hash |

Cada uma é executada em `tests/test_hunt.py` contra dados sintéticos no ClickHouse de teste.

## Exemplos

Busca genérica de processos (a mesma da biblioteca, resumida):

```sql
SELECT user_name, parent_name, process_name, process_command_line, process_sha256,
       uniqExact(device_id) AS Devices_With_Observable,
       arraySort(groupUniqArray(100)(device_name)) AS Device_List,
       min(time) AS FirstSeen, max(time) AS LastSeen, count() AS Counter
FROM process
WHERE action IN ('exec', 'snapshot')
  AND device_name ILIKE '$$Device$$'
  AND process_command_line ILIKE '%$$Command Line$$%'
GROUP BY user_name, parent_name, process_name, process_command_line, process_sha256
HAVING Counter <= $$Ignore when > N Duplicates$$
ORDER BY Devices_With_Observable DESC, Counter DESC
```

Processo que falou com um IP e o que ele escreveu em disco (CTE + JOIN):

```sql
WITH talked AS (
    SELECT DISTINCT device_id, process_guid FROM network WHERE dst_ip = $$IP$$
)
SELECT f.time, f.device_name, f.process_path, f.process_command_line, f.file_path
FROM file AS f
JOIN talked AS t ON t.device_id = f.device_id AND t.process_guid = f.process_guid
ORDER BY f.time
```

Contas que rodaram `sudo` por dispositivo e hora:

```sql
SELECT device_name, toStartOfHour(time) AS hour, groupUniqArray(user_name) AS users, count() AS n
FROM process
WHERE process_name = 'sudo'
GROUP BY device_name, hour
ORDER BY hour DESC
```

Uma lista (`list_string`) de hashes:

```sql
SELECT time, device_name, process_path, process_sha256 FROM process WHERE has($$Hashes$$, process_sha256)
```

Feeds sem view própria (`events`):

```sql
SELECT time, device_name, columns['message'] AS message
FROM events
WHERE feed = 'syslog_events' AND positionCaseInsensitive(columns['message'], 'segfault') > 0
```

## Consultas salvas

`saved_query` guarda as duas fontes: `source` (`live` | `datalake`), `category`, `description`, `os` (ao vivo),
`default_range`, `mitre`, `visibility` (`private` | `tenant`) e o dono (`created_by`). As consultas salvas antes desta
versão são `source = 'live'`, `visibility = 'tenant'`. O Live Discover continua listando e executando **só** as
`live` visíveis ao usuário; uma consulta `datalake` nunca vai para os agentes. Uma consulta `live` salva por aqui é
conferida com as mesmas regras do Live Discover (`lint_template`).
