# Processos detalhados (Linux e Windows)

O analista vê cada processo com a mesma riqueza nas três frentes: na consulta ao vivo (Live Discover), no data lake
(telemetria de execução guardada) e na história da detecção. Em cada uma ele vê identidade estável, pai, linha de
comando, conta, grupo, integridade (no Windows) e o hash do binário.

## Contrato (versão 1)

Tudo é opcional e chega como texto. Coluna desconhecida é omitida, nunca enviada vazia, como já diz o
`CONTRATO_BACKEND_v1` §6.1 do agente. A plataforma não exige nenhuma das colunas novas. Um agente antigo continua
funcionando e o console mostra "não informado".

### Feed `process_events` (vira `ev_process` no ClickHouse)

| Coluna | Linux | Windows (linha `action=start`) | Observação |
|---|---|---|---|
| `gid` | gid real do processo (eBPF, no commit do exec) | — | Antes era sempre omitido. |
| `euid`, `egid` | uid e gid efetivos (credencial do processo no `setup_new_exec`) | — | Diferem de uid/gid em binário setuid/setgid. |
| `username` | nome da conta do `uid` (`/etc/passwd`, cache recarregado pela data de modificação) | — | Omitido sem entrada local (conta LDAP/SSSD sem NSS). |
| `groupname` | nome do grupo do `gid` (`/etc/group`, mesmo cache) | — | |
| `user`, `user_sid` | — | `DOMÍNIO\nome` e SID do token (já enviados) | A plataforma guarda `user` em `username`. |
| `integrity`, `elevated`, `session_id` | — | já enviados | `integrity`: `untrusted`/`low`/`medium`/`high`/`system`/`protected`. |
| `sha256` | SHA-256 do arquivo executado | SHA-256 da imagem | Hex minúsculo com 64 caracteres. Só sai quando já está no cache de hash do agente. |

**Por que o hash nunca segura o evento.** Calcular o hash na hora do exec custa leitura de disco no caminho quente de
um host movimentado. Por isso o agente segue três regras:

1. Consulta um cache indexado pela identidade do arquivo (Linux: `dev`, `ino`, `size`, `mtime`, `ctime`; Windows:
   volume, índice do arquivo, tamanho, data de escrita e data de alteração, porque um `CopyFile` sobre um arquivo
   existente mantém o índice e copia a data de escrita da origem).
2. No acerto, preenche `sha256`. Na falta, manda o evento sem `sha256` e pede o hash a um trabalhador em segundo
   plano, com fila e teto de tamanho. A próxima execução do mesmo binário já leva o hash.
3. Arquivo modificado há menos de 3 s não usa o cache, para que um binário reescrito não herde o hash antigo.

No Linux o hash do exec usa o mesmo cache e os mesmos trabalhadores do hash dos alertas: com o hash nos alertas
desligado (`program_hash_in_alert: false` ou `SENSOR_HASH_DEADLINE_MS=0`), o exec também sai sem `sha256`. O pedido em
segundo plano nunca ocupa o último trabalhador livre nem atrasa o hash que um alerta espera. Um exec por caminho
relativo (`./x`) só leva o hash quando `/proc/<pid>/exe` aponta para o mesmo arquivo.

A primeira execução de um binário novo (o caso mais interessante) costuma chegar sem hash no feed. O hash dela
aparece por outros caminhos: na detecção (o sensor espera o hash até o prazo do alerta), na consulta ao vivo
`Processos em execução (detalhado)` e na consulta ao vivo do arquivo.

### Live Discover

**Linux** (sem mudança no agente). Duas consultas prontas novas usam `processes`, `users`, `groups` e `hash`:

- `hunt:running_processes_detail`, "Processos em execução (detalhado)": um retrato completo dos processos
  em execução. Traz pid, nome, caminho, linha de comando, pai (pid, nome e caminho),
  uid/usuário, gid/grupo, euid/egid, início, `start_ticks` (a mesma identidade do `process_guid`), binário apagado,
  SHA-1 e SHA-256. O hash é lido uma vez por binário distinto, não por processo.
- `hunt:process_exec_with_hashes`, "Execuções com hash do binário": as execuções da janela (sensor), com conta, grupo e
  os dois hashes do arquivo no momento da consulta.

A tabela `hash` do agente só lê caminhos da lista permitida (`/bin`, `/usr`, `/opt`, `/lib*`, `/etc`, `/boot`…). Um
binário em `/home` vem sem hash. O agente também guarda em cache o resultado da tabela `hash`, com a mesma
identidade de arquivo do sensor: o pacote agendado `exec_process_start_events` deixa de reler o mesmo binário a
cada linha.

**Windows** (agente). A tabela `processes` ganha estas colunas, depois das cinco que já existiam:

| Coluna | Origem |
|---|---|
| `cmdline` | `NtQueryInformationProcess(ProcessCommandLineInformation)`, até 4096 caracteres |
| `user`, `user_sid` | token do processo (`TokenUser` + `LookupAccountSidW` com cache) |
| `integrity`, `elevated` | `TokenIntegrityLevel`, `TokenElevation` |
| `session_id` | sessão do processo |
| `start_time` | início do processo em segundos unix (`GetProcessTimes`) |
| `process_guid` | `win:<pid>:<CreateTime>`, a mesma identidade do feed e das detecções |

Uma coluna que o agente não consegue ler (processo protegido, sem privilégio) vem NULL. A linha do processo continua
aparecendo.

Tabela nova `process_hashes`: o SHA-1 e o SHA-256 da imagem de cada processo em execução. Traz `pid`, `path`,
`size`, `sha1`, `sha256` e `status` (`ok`, `too_large`, `unreadable`, `budget`). Cada imagem distinta é lida uma vez.
Há teto por arquivo (256 MiB) e por consulta (1 GiB). O cache usa a mesma chave do feed, mas cada processo do agente
(o coletor ETW e o agente que responde às consultas) tem a sua cópia em memória; um acerto não gasta o orçamento. Ela é separada de `processes` para
que um `SELECT * FROM processes` não leia o disco. Para juntar as duas:
`processes AS p LEFT JOIN process_hashes AS h ON h.pid = p.pid`.

### Data lake (`ev_process`, migração ClickHouse 0015)

Colunas novas: `gid`, `egid` (UInt32, `4294967295` = não informado, como `uid`/`euid`), `username`, `groupname`,
`user_sid`, `integrity` e `sha256`. O `sha256` só é aceito com 64 caracteres hexadecimais. Ele tem índice bloom,
para caçar um hash em toda a frota. No Windows, `username` é a coluna `user` do agente.

Elas entram na Busca (feed `process_events`), na história do incidente (usuário e hash de cada nó vindos da própria
telemetria, não só de uma detecção) e no catálogo do data lake (`proc_by_sha256`, "Execuções de um hash").
