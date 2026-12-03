# Banco externo: PostgreSQL e ClickHouse fora da stack

Este guia mostra como rodar a plataforma SEGARK EDR com o PostgreSQL e o ClickHouse em
servidores próprios, fora do Docker Compose. Ele serve para quem administra a instalação,
mesmo sem ser DBA. Os comandos são copiáveis. Os endereços são exemplos.

Exemplos usados neste guia:

| Papel | Endereço de exemplo |
|---|---|
| Host da plataforma (onde roda o Docker) | `10.0.0.10` |
| Servidor PostgreSQL | `10.0.0.11` |
| Servidor ClickHouse | `10.0.0.12` |

Troque pelos seus endereços em todos os comandos.

## Quando usar cada modo

Existem dois jeitos de rodar a plataforma.

| Modo | Quando usar | Onde ficam os bancos |
|---|---|---|
| **Um com tudo** (`docker-compose.yml`, o padrão) | Desenvolvimento, teste e instalações pequenas | Dentro da stack, em volumes Docker |
| **Um de produção** (`compose.banco-externo.yml`) | Produção com servidores próprios | Em servidores separados |

No modo de produção, um PostgreSQL pode guardar bancos de vários projetos. O ClickHouse
fica dedicado à plataforma. Isso facilita aumentar a máquina, fazer backup e trocar de
servidor.

Não use o modo externo junto com:

* `ha/compose.ha.yml` (a réplica acompanha o PostgreSQL embutido);
* os exporters de banco do overlay de observabilidade. Monitore os servidores onde eles rodam.

## O que você precisa

* Um host Linux com Docker e Docker Compose v2.24 ou mais novo. O arquivo usa `!reset`.
  Confira com `docker compose version`.
* Um servidor PostgreSQL 15, 16 ou 17, com acesso de administrador.
* Um servidor ClickHouse na versão **24.3**, a mesma da imagem do compose
  (`clickhouse/clickhouse-server:24.3-alpine`).
* Rede: o host da plataforma alcança a porta 5432 do PostgreSQL e a 8123 do ClickHouse.
* Os segredos do `deploy/.env`, gerados pelo `gen-secrets`.
* O cliente `psql` no host da plataforma (para os testes).

## Passo 0: preparar o `deploy/.env`

1. Siga `docs/OPERATIONS.md`, seção **Install**, até gerar o `deploy/.env`, as chaves do
   signer e o certificado (PKI).
2. **Pare antes do `docker compose up -d`.** Este guia faz esse comando no Passo 5.

## Passo 1: PostgreSQL

Estas ações são feitas no servidor PostgreSQL, com um usuário administrador.

**1.1. Crie o dono e o banco.** Conecte como administrador e rode:

```bash
psql -h 10.0.0.11 -U postgres -d postgres
```

```sql
CREATE ROLE openedr LOGIN CREATEROLE;
\password openedr
CREATE DATABASE openedr OWNER openedr TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C.UTF-8';
```

O `ENCODING 'UTF8'` é obrigatório. Servidor instalado sem locale UTF-8 cria os bancos em
`SQL_ASCII`, e a plataforma não funciona assim (veja "Problemas comuns").

No `\password`, digite a mesma senha da variável `POSTGRES_PASSWORD` do `deploy/.env`.
O `openedr` **não** é superusuário. Ele precisa de `CREATEROLE` para as migrações criarem os
papéis `openedr_app` e `openedr_signer`.

Confira:

```sql
SELECT rolname, rolsuper, rolcreaterole FROM pg_roles WHERE rolname = 'openedr';
```

O resultado esperado é `rolsuper = f` e `rolcreaterole = t`.

**1.2. Crie os papéis de serviço.** Ainda como administrador, no mesmo banco:

```sql
\c openedr
CREATE ROLE openedr_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE openedr_signer NOLOGIN;
```

São as mesmas definições das migrações 0004 e 0002. Criados pelo `openedr`, eles não precisam
de nenhum GRANT extra, em qualquer versão do PostgreSQL. O `migrate` deixa a senha deles pronta
no Passo 5.

**1.3. Libere a conexão.** Ainda no servidor PostgreSQL, edite `postgresql.conf`. Veja o
caminho com `SHOW config_file;`.

```ini
listen_addresses = 'localhost,10.0.0.11'
```

Edite `pg_hba.conf` e acrescente uma linha. Ela libera só o banco `openedr` e só o host da
plataforma:

```
# TYPE  DATABASE  USER  ADDRESS        METHOD
host    openedr   all   10.0.0.10/32   scram-sha-256
```

Se o servidor tem TLS e você quer exigir criptografia, use `hostssl` no lugar de `host`. Todos
os serviços negociam TLS sozinhos quando o servidor oferece (`sslmode=prefer`, o padrão):
o `openedr`, o `openedr_app` (console e gateway) e o `openedr_signer`.

```
# TYPE   DATABASE  USER  ADDRESS        METHOD
hostssl  openedr   all   10.0.0.10/32   scram-sha-256
```

O signer pode ir além do `pg_hba.conf`. No `deploy/.env` do host da plataforma:

* **TLS obrigatório.** O signer recusa conectar sem TLS:

  ```bash
  OPENEDR_SIGNER_PG_SSLMODE=require
  ```

* **TLS com o certificado conferido** (`verify-full`). O signer confere se o certificado do
  servidor foi emitido pela sua CA e se ele vale para o endereço de `OPENEDR_PG_HOST`.
  Copie o certificado da CA (PEM) para o host da plataforma e acrescente:

  ```bash
  COMPOSE_FILE=docker-compose.yml:compose.banco-externo.yml:compose.banco-externo-ca.yml
  OPENEDR_PG_CA_FILE=/opt/openedr/pg-ca.pem
  ```

  O arquivo precisa ser legível pelo usuário 65532 do contêiner (`chmod 644`). O endereço de
  `OPENEDR_PG_HOST` precisa estar no `subjectAltName` do certificado do servidor (nome DNS ou
  IP). Use uma CA de verdade, com o certificado do servidor emitido por ela. Um certificado
  autoassinado com `CA:TRUE`, usado ao mesmo tempo como servidor e como CA, é recusado. Nesse
  caso fique com `require`.

> O TLS do signer vem com a imagem do signer publicada depois da `0.1.0`. A imagem `0.1.0`
> conecta sem TLS. Enquanto ela estiver em uso, mantenha uma linha `host` só para o signer:
> `host openedr openedr_signer 10.0.0.10/32 scram-sha-256`, antes da linha `hostssl`.

Se o servidor de banco tem firewall próprio (nftables, iptables, ufw), libere também a porta
5432 para o host da plataforma. A regra do firewall da rede sozinha não basta.

Confirme que a senha é gravada com SCRAM:

```sql
SHOW password_encryption;   -- deve mostrar scram-sha-256
```

Reinicie o PostgreSQL, porque `listen_addresses` exige reinício. Depois recarregue o `pg_hba.conf`:

```bash
sudo systemctl restart postgresql      # o nome do serviço pode variar
```

```sql
SELECT pg_reload_conf();
```

Não libere `0.0.0.0/0` nem o banco `all`. A liberação é só para `openedr` e `10.0.0.10`.

**1.4. Teste a conexão.** No host da plataforma:

```bash
psql "postgresql://openedr@10.0.0.11:5432/openedr" -c "SELECT version();"
```

Digite a senha de `POSTGRES_PASSWORD`. Se a versão aparecer, está pronto.

## Passo 2: ClickHouse

Estas ações são feitas no servidor ClickHouse. Use a versão **24.3**.

**2.1. Gere o hash da senha do dono.** No host da plataforma, sem mostrar a senha na tela:

```bash
PW=$(sed -n 's/^CLICKHOUSE_PASSWORD=//p' deploy/.env)
printf '%s' "$PW" | sha256sum | cut -d' ' -f1      # no macOS: shasum -a 256 | cut -d' ' -f1
```

Copie o hash que aparecer. Ele não é a senha.

**2.2. Crie o usuário `openedr`.** No servidor ClickHouse, crie o arquivo
`/etc/clickhouse-server/users.d/openedr.xml`. Troque `COLE_O_HASH_AQUI` pelo hash do passo
anterior e `10.0.0.10` pelo IP do host da plataforma:

```xml
<clickhouse>
    <users>
        <openedr>
            <password_sha256_hex>COLE_O_HASH_AQUI</password_sha256_hex>
            <networks>
                <ip>10.0.0.10</ip>
            </networks>
            <profile>default</profile>
            <quota>default</quota>
            <access_management>1</access_management>
        </openedr>
    </users>
</clickhouse>
```

`access_management` deixa o `openedr` criar os usuários de serviço (`openedr_ingest` e os
leitores por tenant) no Passo 5.

**2.3. Remova o usuário `default`.** Copie o arquivo do repositório
`deploy/clickhouse/no-default-user.xml` para o servidor, em
`/etc/clickhouse-server/users.d/zz-no-default-user.xml`. Ele remove o usuário `default`, que
não tem senha.

**2.4. Deixe o ClickHouse aceitar conexão da rede.** Por padrão o ClickHouse só aceita
conexão local. Crie `/etc/clickhouse-server/config.d/openedr-rede.xml`:

```xml
<clickhouse>
    <listen_host>0.0.0.0</listen_host>
</clickhouse>
```

Se a máquina tiver mais de uma rede, troque `0.0.0.0` pelo IP da rede interna.

**2.5. Limite memória e logs internos.** Crie `/etc/clickhouse-server/config.d/openedr-limites.xml`.
Ele limita o uso de memória do servidor e apaga os logs internos após 14 dias. Sem isso, os
logs crescem sem fim.

```xml
<clickhouse>
    <max_server_memory_usage_to_ram_ratio>0.8</max_server_memory_usage_to_ram_ratio>
    <query_log>
        <database>system</database>
        <table>query_log</table>
        <ttl>event_date + INTERVAL 14 DAY DELETE</ttl>
    </query_log>
    <part_log>
        <database>system</database>
        <table>part_log</table>
        <ttl>event_date + INTERVAL 14 DAY DELETE</ttl>
    </part_log>
    <trace_log>
        <database>system</database>
        <table>trace_log</table>
        <ttl>event_date + INTERVAL 14 DAY DELETE</ttl>
    </trace_log>
    <metric_log>
        <database>system</database>
        <table>metric_log</table>
        <ttl>event_date + INTERVAL 14 DAY DELETE</ttl>
    </metric_log>
</clickhouse>
```

> Este trecho segue a sintaxe da documentação do ClickHouse. Ele não foi testado neste repositório.
> Confirme no seu servidor com `SELECT count() FROM system.query_log` depois de algum tempo.

Se o ClickHouse roda em Docker, esses arquivos vão para o volume ou bind mount de
configuração do contêiner, não para `/etc`.

**2.6. Reinicie e teste.** Reinicie o ClickHouse:

```bash
sudo systemctl restart clickhouse-server    # o nome do serviço pode variar
```

No host da plataforma, teste o usuário. A senha vem do `deploy/.env` e não aparece na tela:

```bash
PW=$(sed -n 's/^CLICKHOUSE_PASSWORD=//p' deploy/.env)
curl -sS --user "openedr:$PW" --data-binary 'SELECT currentUser()' http://10.0.0.12:8123/
```

A resposta esperada é `openedr`. Se aparecer `Code: 516`, veja "Problemas comuns".

## Passo 3: Rede

Libere só o host da plataforma. Nada de liberar para a internet.

No servidor PostgreSQL:

```bash
sudo ufw allow from 10.0.0.10 to any port 5432 proto tcp
```

No servidor ClickHouse:

```bash
sudo ufw allow from 10.0.0.10 to any port 8123 proto tcp
```

Se você usa outro firewall, a regra é a mesma: origem `10.0.0.10`, portas 5432 e 8123.

Teste do host da plataforma:

```bash
nc -vz 10.0.0.11 5432
nc -vz 10.0.0.12 8123
```

Os dois precisam responder `succeeded` ou `open`.

> O endereço que o servidor vê é o do host Docker (`10.0.0.10`), não o IP interno do contêiner.
> O Docker troca o endereço de origem ao sair do host.

> Atenção: o ClickHouse por HTTP envia a senha sem criptografia. Use uma rede interna isolada.
> O código aceita `https://` em `OPENEDR_CH_URL`, mas este guia não cobre o certificado do
> ClickHouse. Esse caminho não foi testado.

## Passo 4: Configurar a plataforma

No `deploy/.env` do host da plataforma, acrescente:

```bash
COMPOSE_FILE=docker-compose.yml:compose.banco-externo.yml
OPENEDR_PG_HOST=10.0.0.11
OPENEDR_PG_PORT=5432
OPENEDR_CH_URL=http://10.0.0.12:8123
```

Três pontos importantes:

* No `COMPOSE_FILE`, o separador é `:` no Linux e no macOS.
* `POSTGRES_PASSWORD` continua sendo a senha do `openedr` no PostgreSQL externo.
* `CLICKHOUSE_PASSWORD` continua sendo a senha do `openedr` no ClickHouse externo.

Confira a configuração. A lista não deve mostrar `postgres` nem `clickhouse`:

```bash
cd deploy
docker compose config --services
```

> `docker compose config` mostra os segredos. Não cole a saída em lugar nenhum.

## Passo 5: Subir e conferir

**5.1. Teste os dois bancos antes de subir:**

```bash
cd deploy
docker compose run --rm migrate python -m openedr.cli check-config
```

A saída esperada é `postgres: ok; clickhouse: ok`.

**5.2. Suba a stack:**

```bash
docker compose up -d
```

O serviço `migrate` roda `migrate` e depois `provision-roles`. Ele cria as tabelas, define a
senha de `openedr_app` e `openedr_signer` e cria os usuários do ClickHouse. Esse processo leva
alguns minutos na primeira vez.

**5.3. Confira o estado:**

```bash
docker compose ps
docker compose logs migrate | tail -n 30
```

Resultado esperado:

* `migrate` aparece como `Exited (0)`. Se mostrar outro código, leia "Problemas comuns".
* `gateway`, `api`, `signer`, `nginx`, `relay`, `release-sync` e `intel-exporter` aparecem
  como `running`. Os que têm verificação de saúde ficam `healthy` em até 60 segundos.

Confira se o signer conectou com TLS. A linha `connected` mostra `"tls":true`:

```bash
docker compose logs signer | grep '"connected"' | tail -n 1
```

Com `"tls":false`, o servidor não ofereceu TLS e o signer usou o padrão `prefer`. Veja o Passo 1.3.

Verificação direta da API e do gateway:

```bash
docker compose exec api python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health/ready', timeout=4); print('api ok')"
docker compose exec gateway python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=4); print('gateway ok')"
```

**5.4. Confira a entrada dos agentes.** O gateway responde `202` quando um agente envia
telemetria (`POST /devices/{id}/feeds/{feed}`). Isso só acontece com um agente real inscrito.
Instale um agente de teste pelo instalador do console e confira se os eventos chegam ao console.

**5.5. Confira o console.** Abra `https://127.0.0.1:9443` no host da plataforma. Se é a
primeira vez, crie o primeiro tenant com o `bootstrap` (ver `docs/OPERATIONS.md`, seção Install):

```bash
docker compose run --rm migrate python -m openedr.cli bootstrap \
    --tenant-slug <slug> --tenant-name "<nome>" --admin-username <usuario>
```

**5.6. Confira a trilha de auditoria:**

```bash
docker compose run --rm migrate python -m openedr.cli verify-audit
```

## Migrar uma instalação que já roda

Use uma janela de manutenção. Os agentes guardam eventos por até 14 dias, então uma parada
curta não perde dados. Faça o backup antes de tudo.

**M1. Backup completo, com a stack ainda embutida:**

```bash
cd deploy
./backup/backup.sh /var/backups/openedr/antes-do-banco-externo-$(date -u +%Y%m%dT%H%M%SZ)
```

**M2. Pare tudo que escreve no banco.** Os dois bancos continuam no ar:

```bash
cd deploy
docker compose stop $(docker compose config --services | grep -vE '^(postgres|clickhouse)$')
```

**M3. Copie o PostgreSQL:**

```bash
cd deploy
docker compose exec -T postgres pg_dump -U openedr -d openedr -Fc > /var/backups/openedr/openedr.dump
```

**M4. Prepare o servidor PostgreSQL novo.** Faça o Passo 1 inteiro: `openedr`, o banco e os
papéis `openedr_app` e `openedr_signer`.

**M5. Restaure o banco:**

```bash
pg_restore -h 10.0.0.11 -p 5432 -U openedr -d openedr --no-owner /var/backups/openedr/openedr.dump
```

Mensagens sobre papéis ou dono, sem erro fatal, costumam ser inofensivas. Se o restore parar,
guarde o log e leia "Problemas comuns".

Confira o banco restaurado:

```bash
psql "postgresql://openedr@10.0.0.11:5432/openedr" -c "SELECT count(*) FROM tenant;"
```

**M6. Copie o ClickHouse.** O servidor ClickHouse precisa estar parado para essa cópia. Os
dados ficam no volume `openedr_ch-data`. O nome vem do projeto `openedr`, definido no topo do
compose. Confira com `docker volume ls`.

```bash
cd deploy
docker compose stop clickhouse
mkdir -p /var/backups/openedr/ch-copia
docker run --rm -v openedr_ch-data:/var/lib/clickhouse:ro -v /var/backups/openedr/ch-copia:/copia \
    alpine tar -C /var/lib/clickhouse -cf /copia/ch-data.tar .
```

Copie `ch-data.tar` para o servidor ClickHouse, por exemplo com `scp`. No servidor ClickHouse,
com o serviço parado e a versão 24.3:

```bash
sudo systemctl stop clickhouse-server
sudo mv /var/lib/clickhouse /var/lib/clickhouse.antes      # guarde a pasta antiga por enquanto
sudo mkdir /var/lib/clickhouse
sudo tar -C /var/lib/clickhouse -xf /caminho/para/ch-data.tar
sudo chown -R clickhouse:clickhouse /var/lib/clickhouse    # o dono é o usuário que roda o ClickHouse
sudo systemctl start clickhouse-server
```

Antes de subir a stack, faça o Passo 2 neste servidor: `users.d`, `listen_host` e os limites.

**M7. Aponte a plataforma para os servidores novos.** Faça o Passo 4 e depois o Passo 5.
O `migrate` vai encontrar as tabelas já criadas e só ajustar senhas e usuários.

**M8. Confira.** Faça o Passo 5 inteiro e, por fim, `verify-audit`. Só então libere os agentes.

## Backup

**No modo externo, os scripts `deploy/backup/*` não cobrem os bancos.**

| O que deixa de valer | Por quê |
|---|---|
| `backup/backup.sh` (PostgreSQL e ClickHouse) | **Funciona no modo externo:** faz `pg_dump` pela rede com um cliente PostgreSQL 17 (imagem `OPENEDR_PG_CLIENT_IMAGE`, que pode ser trocada no `.env`) e lê o ClickHouse pela HTTP de `OPENEDR_CH_URL`. É o backup que o deploy roda antes de migrar. |
| `backup/pg-basebackup.sh`, `pg-wal-export.sh`, `pg-pitr-restore.sh` | Usam o contêiner `postgres` e o volume `pg-wal-archive`. |
| Arquivamento de WAL (`OPENEDR_PG_ARCHIVE`) | O wrapper de WAL só existe no contêiner `postgres` embutido. |
| `e2e/run.sh dr` | Testa a recuperação da stack embutida. |

Os scripts também não cobrem `packages`, `collected-files` e `keyrings`, os volumes de arquivos
da plataforma. O backup dessas pastas é responsabilidade do operador.

O backup passa a ser responsabilidade de cada servidor de banco:

**PostgreSQL.** Escolha uma das opções:

* `pg_dump` diário, por banco, em outra máquina:

  ```bash
  pg_dump -h 10.0.0.11 -U openedr -d openedr -Fc --no-owner -f /var/backups/pg/openedr-$(date -u +%Y%m%d).dump
  ```

* pgBackRest, ou backup base mais arquivamento de WAL, para recuperar até um momento do dia.

Faça também `pg_dumpall --roles-only` de vez em quando, para guardar os papéis.

**ClickHouse.** Escolha uma das opções:

* `BACKUP DATABASE openedr` para um destino configurado no servidor. Veja o comando `BACKUP`
  na documentação do ClickHouse 24.3. Não testado neste repositório.
* Snapshot do volume ou do sistema de arquivos, com o servidor parado ou com snapshot consistente.
  Não copie a pasta de dados com o ClickHouse rodando.

Regras:

* Cópias fora do host, criptografadas. Vale o que está em `docs/OPERATIONS.md`, seção
  "Backups: encryption and off-host copies".
* Sem o `backup.sh`, não existe um ponto único e consistente entre PostgreSQL e ClickHouse.
  Faça as duas cópias no mesmo horário.
* Teste a restauração em outro servidor pelo menos uma vez por mês.

## Voltar atrás

Voltar é seguro **só se nada foi gravado no modo externo**. Os volumes antigos
(`openedr_pg-data` e `openedr_ch-data`) continuam como estavam no dia da migração. Os dados
gravados depois não voltam para eles sozinhos.

1. Pare a aplicação:

   ```bash
   cd deploy
   docker compose stop $(docker compose config --services | grep -vE '^(postgres|clickhouse)$')
   ```

2. Remova do `deploy/.env` estas quatro variáveis: `COMPOSE_FILE`, `OPENEDR_PG_HOST`,
   `OPENEDR_PG_PORT` e `OPENEDR_CH_URL`.

3. Suba a stack de novo:

   ```bash
   docker compose up -d
   ```

Se os agentes já gravaram no modo externo, voltar exige migrar os dados de volta com o mesmo
procedimento, no sentido inverso. Não faça isso às pressas.

## Problemas comuns

**`provision-roles` falha ao trocar a senha de `openedr_app` ou `openedr_signer` (PostgreSQL 16 ou mais novo).**

Acontece quando os papéis foram criados por outro usuário, por exemplo ao restaurar um
`pg_dumpall --roles-only` de uma instalação antiga. No PostgreSQL 16 o dono do banco precisa de
`ADMIN OPTION` sobre esses papéis. Conecte como administrador e rode:

```sql
GRANT openedr_app, openedr_signer TO openedr WITH ADMIN OPTION;
```

Depois rode de novo:

```bash
cd deploy
docker compose run --rm migrate python -m openedr.cli provision-roles
```

**O `migrate` falha com `TypeError: cannot use a string pattern on a bytes-like object`.**

O banco foi criado em `SQL_ASCII`. Confira:

```sql
SELECT datname, pg_encoding_to_char(encoding) FROM pg_database;
```

Se `openedr` não estiver em `UTF8`, apague e crie de novo como no Passo 1 (`TEMPLATE template0
ENCODING 'UTF8'`) e restaure os dados outra vez. Para os próximos bancos do mesmo servidor,
vale refazer o `template1` em UTF-8.

**O `migrate` mostra `Network is unreachable` ao conectar no banco.**

Falta o arquivo `compose.banco-externo.yml` no `COMPOSE_FILE`. Ele liga o `migrate` e o `signer`
à rede `bancos`; sem ela, os dois ficam só na rede interna, que não tem saída.

**O `migrate` não conecta ao PostgreSQL.**

O `migrate` não espera mais o PostgreSQL subir. Se ele falhar, o `gateway`, a `api` e o
`signer` nem sobem. Confira com `docker compose logs migrate`:

| Mensagem | Causa | Ação |
|---|---|---|
| `Connection refused` ou `timeout expired` | Firewall, `listen_addresses` ou IP errado | Teste com `nc -vz 10.0.0.11 5432` (Passo 3) e confira `listen_addresses` |
| `no pg_hba.conf entry for host` | Linha do `pg_hba.conf` não casa com o IP de origem | A linha deve ter o IP do host Docker, `10.0.0.10`, e `scram-sha-256`. Depois recarregue (Passo 1.3) |
| `password authentication failed for user "openedr"` | `POSTGRES_PASSWORD` diferente da senha do PostgreSQL | No PostgreSQL, rode `\password openedr` com o valor do `.env` |
| `database "openedr" does not exist` | Banco não criado | Passo 1.1 |
| `role "openedr_app" missing: run migrate first` | Restaurou o banco sem os papéis | Passo 1.2, depois o restore |

**O signer não conecta ao PostgreSQL com TLS.**

O signer reinicia sem parar e o erro aparece em `docker compose logs signer`:

| Mensagem | Causa | Ação |
|---|---|---|
| `server does not support TLS` | `OPENEDR_SIGNER_PG_SSLMODE=require` (ou `verify-full`), mas o servidor não tem TLS | Ligue o TLS no servidor (`ssl = on`) ou volte para `prefer` |
| `no pg_hba.conf entry for host "10.0.0.10", user "openedr_signer", database "openedr", no encryption` | Imagem do signer `0.1.0`, sem TLS, e só linha `hostssl` | Troque a imagem do signer ou acrescente a linha `host` do signer (Passo 1.3) |
| `invalid peer certificate: UnknownIssuer` | `OPENEDR_PG_CA_FILE` não é a CA que emitiu o certificado do servidor | Copie a CA certa |
| `certificate not valid for name` | `OPENEDR_PG_HOST` não está no `subjectAltName` do certificado | Emita o certificado com esse nome ou IP, ou use em `OPENEDR_PG_HOST` um nome que está nele |
| `CaUsedAsEndEntity` | Certificado autoassinado com `CA:TRUE` usado como servidor e como CA | Emita o certificado do servidor por uma CA, ou use `require` |
| `sslrootcert /run/openedr/pg-ca.pem: ...` | Arquivo da CA ausente, ilegível para o UID 65532 ou sem certificado PEM | Confira o caminho de `OPENEDR_PG_CA_FILE` e rode `chmod 644` |
| `invalid value for option` (`sslmode`) | Imagem do signer `0.1.0` com `verify-full` | Troque a imagem do signer |

**O ClickHouse responde `Code: 516. Authentication failed`.**

A senha enviada não confere com o que o servidor tem. Causas comuns:

* `CLICKHOUSE_PASSWORD` foi trocada no `.env`, mas o hash no `users.d/openedr.xml` é o antigo.
  Gere o hash de novo (Passo 2.1), atualize o arquivo, reinicie o ClickHouse e teste com `curl`.
* Para `openedr_ingest` ou `openedr_reader`, rode o `provision-roles` de novo. Ele redefine
  essas senhas a partir do `.env`.

**O ClickHouse responde `Code: 192. UNKNOWN_USER`.** O usuário não existe. Confira se o
`users.d/openedr.xml` foi carregado e rode `provision-roles`.

**O host não alcança a porta 8123.** Confira o `listen_host` (Passo 2.4). O padrão só aceita
conexão local.

**`docker compose` não reconhece `!reset`.** A versão do Compose é antiga. Atualize para v2.24
ou mais nova.

**Os logs do ClickHouse crescem sem parar.** Confira se o arquivo `openedr-limites.xml` foi
carregado (Passo 2.5) e reinicie o serviço.

**O backup da stack falha com erro no contêiner `postgres`.** Esperado no modo externo. Veja a
seção "Backup".
