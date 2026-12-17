# Usuário logado no dispositivo

O endpoint mostra sempre o **último usuário visto logado** nele, e a aba **Usuários** lista as contas vistas, com quando,
como e de onde. A plataforma monta isso com a telemetria de sessão que os agentes já enviam: nada foi mudado no agente.

Código: `backend/openedr/device_users.py`, tabela `device_user` e colunas `device.last_user*` (migração 0054),
`web/src/pages/devices/DeviceUsers.tsx`.

## O que é, e o que não é

- É o que o host **registrou** e o agente relatou: um logon é um evento, ou uma sessão vista numa leitura periódica.
- **Não é uma lista de sessões ao vivo.** "Sem registro de saída" quer dizer que a plataforma não viu o logoff, não que o
  usuário esteja logado agora.
- **Não é completo em todo host**: ver "Onde não aparece".
- **Não é uma identidade.** O nome é o que o host gravou. A plataforma não consulta diretório nem IdP.

## De onde vem

| Plataforma | Feed | O que diz |
| --- | --- | --- |
| Linux | `user_events` | sessões do utmp/wtmp (`login`/`logout`/`dead user=… tty=… host=…`) e logons aceitos pelo sshd no log de autenticação ou no journal (`login_ok user=… src=…`) |
| Linux | `priv_login_session_events` | as mesmas linhas, pela consulta agendada do pack (cópia da tabela) |
| Windows | `windows_logged_in_users` | sessões WTS (console e área de trabalho remota): `user`, `domain`, `station`, `state`, com `_op` = `snapshot`, `added` ou `removed` |

O gateway entrega as linhas desses feeds a `device_users.observe_batch` no mesmo passo em que grava o lote. Um feed de
Linux vindo de um host Windows (ou o contrário) é ignorado.

A consulta `priv_remote_login_history` (e a variante diária `priv_remote_login_history_full`) **não** é lida de propósito. Ela vem da tabela `last` do LiveQuery do agente,
cujo leitor de wtmp assume o tamanho de registro do x86_64, e toda sessão que ela lista já está em `user_events`.

## O que fica guardado

Por dispositivo e conta (`device_user`):

| Campo | Significado |
| --- | --- |
| `name`, `domain` | a conta. No Windows a conta é `domínio\nome`, sem diferenciar maiúsculas; no Linux é o nome como o host gravou |
| `account_id` | o uid (Linux, quando o agente resolveu em `/etc/passwd`) ou o SID (Windows, quando o agente enviar). Vazio caso contrário |
| `last_seen_at` | a última vez em que a conta foi vista logada: o momento do logon, ou o da leitura das sessões |
| `kind` | `console`, `ssh`, `rdp`, `remote` (veio de outro host, o registro não diz o protocolo) ou `unknown` |
| `origin`, `terminal` | de onde veio (IP ou host) e o tty ou a estação |
| `last_logon_at`, `last_logoff_at` | os últimos **eventos** de logon e de logoff vistos. Uma sessão que já existia quando o agente olhou não tem logon |
| `session_state` | Windows: o estado da sessão na última leitura (`active`, `disconnected`…); vazio quando não há sessão conhecida |
| `source` | `utmp`, `auth_log` ou `wts` |

A conta vista mais recentemente é copiada para o dispositivo (`device.last_user`, `last_user_at`, `last_user_kind`), e é
isso que a lista e o cabeçalho do endpoint mostram, sem outra consulta.

`session` na resposta:

- `open`: vista logada e sem logoff depois. No Windows, a sessão existia na última leitura.
- `closed`: houve logoff depois, ou a leitura completa seguinte das sessões não a trouxe.
- `unknown`: a fonte só relata o logon (um logon por SSH lido do log de autenticação não tem registro de saída).

## Regras

- **Repetição não muda nada.** O mesmo logon chega várias vezes (utmp e wtmp, a linha do sshd, a cópia agendada da
  tabela). Cada gravação mantém a observação mais nova. Por isso não há contagem de logons: ela contaria entregas.
- **A linha do sshd e o registro do utmp do mesmo logon** (mesma origem, até 2 minutos de diferença) são um logon só,
  por SSH, chegue quem chegar primeiro.
- **O horário é o do evento.** Nas consultas agendadas o horário do item é o relógio do executor, então vale a coluna
  `time` da linha. Linha sem `time` utilizável, com data no futuro ou mais velha que a retenção é descartada.
- **Logout no Linux** traz o terminal e quase nunca o usuário: encerra quem foi visto por último naquele terminal.
- **Leitura completa no Windows** (`_op=snapshot`, uma vez por dia e a cada reinício do agente): as sessões que ela não
  traz estão encerradas. Uma sessão desconectada mantém o tipo com que foi aberta.
- **Não são logons**: painéis de `tmux`/`screen`, falha de login, `sudo`, `su`, e nomes que o agente trocou por
  `<redacted-user>` (costumam ser senhas digitadas no campo de usuário).
- **Limites**: as 200 contas vistas mais recentemente por dispositivo; contas não vistas há 365 dias são esquecidas na
  varredura periódica. O último usuário continua no dispositivo mesmo depois disso.

## Onde não aparece

- Distribuição sem utmp/wtmp (Debian 13, PVE 9): só os logons por SSH, lidos do journal.
- Servidor em que ninguém entra: ninguém, que é a resposta certa.
- Contas de serviço: não abrem sessão.
- Usuário de domínio no Linux: aparece pelo nome, sem uid.
- Windows: a consulta roda a cada hora e só envia o que mudou. Uma sessão que não muda é relida uma vez por dia, e um
  logon seguido de logoff entre duas leituras não é visto. Se a consulta estiver desligada na política de coleta de
  dados, nada chega.
- Contêineres: o utmp do contêiner não é o do host.

## API e console

| Rota | Resposta |
| --- | --- |
| `GET /api/devices` e `GET /api/devices/{id}` | cada dispositivo traz `last_user: {display, seen_at, kind}` ou `null` (nenhum logon visto) |
| `GET /api/devices?user=<conta>` | os dispositivos em que a conta foi vista (`nome`, em qualquer caixa, ou `domínio\nome`), não só como último usuário |
| `GET /api/devices?q=` | a busca passa a casar o hostname **ou** o último usuário |
| `GET /api/devices/{id}/users?limit=` | `{last_user, os, items: [conta], total, kept, retention_days}`, mais recente primeiro |

As três rotas seguem o acesso do dispositivo (qualquer papel do tenant). Nomes de usuário são dado pessoal: ficam no
PostgreSQL da plataforma, por tenant, e somem com o dispositivo.

No console:

- **Cabeçalho do endpoint**, em todas as abas: a conta, como entrou e quando. Sem logon visto, diz "nenhum logon
  observado".
- **Visão geral**: "Último logon observado" entre os fatos principais, com o tipo de acesso, o horário e a fonte
  (telemetria de sessão): diz quem entrou por último, não quem está logado agora.
- **Aba Usuários**: a tabela de contas, com a explicação do que o agente daquela plataforma relata quando está vazia.
- **Lista de dispositivos**: coluna "Último logon observado", busca por hostname ou conta, e o filtro por conta
  (`?user=`), alcançado por "outros dispositivos desta conta".

## O que falta para ser confiável em tempo real (agente)

Hoje a plataforma lê eventos e leituras periódicas. Para afirmar quem está logado **agora** o agente precisa enviar a
lista de sessões no status. Proposta para o contrato (a decisão é do repositório do agente):

- por sessão: nome, uid ou SID, domínio, tipo (console, ssh, rdp), tty ou estação, origem, início e estado;
- o último usuário interativo, mesmo sem sessão aberta;
- no Linux, usar o logind onde não há utmp, e incluir a consulta de sessões no pack padrão;
- no Windows, o SID e o tipo de logon, e os eventos 4624/4634/4647/4778/4779 para ter histórico entre as leituras.

A plataforma precisaria aceitar elementos filhos no status (hoje só guarda atributos) ou receber esse snapshot por feed.

**Políticas por usuário** ficam para depois e dependem disso. O primeiro passo possível só na plataforma é um grupo
dinâmico por conta vista (a tabela `device_user` já responde "em que máquinas esta conta entrou").
