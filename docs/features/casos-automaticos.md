# Casos automáticos e causa raiz

**Por quê.** Na invasão do `ubuntu24` no laboratório (2026-12-04), um único ataque virou dezenas de alertas soltos. Foram
força bruta SSH, `ld.so.preload`, adulteração do agente e sensor silenciado, e cada alerta aparecia sem os outros. O
alerta `RULE-LINUX-LD-PRELOAD-HIJACK` mostrava `/root/.16` como se o arquivo sempre tivesse existido. A telemetria tinha
a história inteira, mas ninguém a juntava:

1. login por senha como `root` vindo de `195.178.110.228`, depois de sete falhas;
2. o `sftp-server` gravou `/root/.16`;
3. `sudo sh -c '/root/.16'` o executou.

## Casos automáticos (`backend/openedr/auto_cases.py`)

A ingestão dos alertas (`alerts.ingest`) correlaciona, na mesma transação, os alertas recentes do dispositivo que ainda
estão sem caso.

| Situação | O que acontece |
|---|---|
| Alerta `high`/`critical` sem caso correlato | Abre um caso **automático**: sem dono, com a prioridade da severidade, título `<alerta> em <host>`. A abertura vai à trilha de auditoria como `case.auto_created`. |
| Alerta `medium`+ que compartilha uma chave com um caso aberto | Entra nesse caso, seja automático ou de analista. |
| Alerta sem chave em comum, até 30 min de um caso automático do mesmo host | Entra no caso automático, com o motivo "mesmo dispositivo, até 30 min". As chaves dele não passam para o caso, para não puxar outros alertas em cadeia. |
| Alerta de outra sessão de login, até 30 min de um caso que tem sessões | Não entra por proximidade: é outro ator. Se for alto ou crítico, abre o próprio caso. |
| Sinal operacional (janela de instalação, parada autorizada, sensor silenciado, descarte, clone) | Nunca abre caso sozinho; só entra em um caso, por chave ou por proximidade. |
| Alerta que o analista tirou de um caso | Nunca volta sozinho, e o caso esquece as chaves dele. |

**Chaves de correlação:**
- **Processo** (`p:`): o mesmo processo ou um ancestral da linhagem. As raízes do host nunca contam: `init`, o listener do
  `sshd`, `cron`, `systemd`, `containerd`, `explorer.exe`, `services.exe`…
- **Sessão** (`s:`): a mesma sessão de login.
- **Executável** (`x:`): o mesmo executável fora dos diretórios do sistema.
- **Hash** (`h:`): o hash desse executável; vale entre dispositivos.
- **Endereço remoto** (`ip:`): o mesmo endereço remoto público; vale entre dispositivos.
- **Grupo do agente** (`g:`): o mesmo grupo de alertas que o agente formou pelas regras (`groupingScope`,
  `propagatingAlertGroup`, `associateWithIncident`); vale só no mesmo dispositivo.

**Linha do tempo do caso:**
- `created`, com `detail.auto = true`;
- um `auto_linked` por lote, com cada detecção e os motivos ("abriu o caso", "mesmo processo ou linhagem", "mesma
  sessão de login"…).

O console mostra o selo **Automático** na lista e no cabeçalho do caso.

**Caso de analista.** Ao vincular uma detecção à mão, o caso guarda as chaves dela (`case_correlation`, `auto = false`).
Uma detecção posterior do mesmo processo ou sessão entra nele. Um caso de analista nunca recebe detecções só por
proximidade de tempo.

**Limites:**
- só alertas sem caso criados nas últimas 2 h, no máximo 500 por lote;
- um caso aceita alertas por até 24 h depois do último e no máximo 500, com até 512 chaves;
- caso fechado ou excluído não recebe nada.

Um `pg_advisory_xact_lock` por dispositivo impede dois lotes de abrirem dois casos para o mesmo ataque. Para desligar
na instalação: `OPENEDR_AUTO_CASES_ENABLED=false`.

**Esquema (migração 0068):**
- `case_correlation`: chaves com índice GIN, dispositivos, contagem e período;
- `alert.case_unlinked_at`;
- índice parcial `ix_alert_uncased_recent`.

## Causa raiz (`backend/openedr/root_cause.py`)

Os endpoints `GET /api/alerts/{id}/origin` e `GET /api/cases/{id}/origin` remontam a origem a partir do contexto do
alerta (linhagem, processo, executável). Usam consultas pequenas e limitadas ao data lake. No caso, a origem é a do
primeiro alerta que traz a linhagem.

- **Entrada:** o `sshd` da sessão na linhagem e o `login_ok` dele em `user_events`, com endereço e usuário. Inclui as
  falhas do mesmo endereço nas 24 h anteriores (força bruta). Sem `sshd`, registra o agendador (`cron`) quando a
  linhagem o mostra.
- **Arquivos:** para cada executável fora do sistema na linhagem, quem o criou (`file_events` com `create`/`rename`
  nos 7 dias anteriores), com a linha de comando do autor. O campo `via` vale `ssh_upload` (`sftp-server`/`scp`),
  `download` (`curl`/`wget`…) ou `local`.
- **Downloads:** execuções de ferramentas de download que citam o nome do executável (`-O .16`).
- **Cadeia:** falhas, login, gravação, execuções da linhagem abaixo da entrada e o alerta, em ordem, com um resumo em
  uma frase.
- **Lacunas:** o que não pôde ser sabido (sem linhagem, fora da retenção, consulta que falhou). Um vínculo só por pid e
  horário é dito como tal.

O console mostra o card **Causa raiz** no detalhe da detecção (quando há contexto de processo) e no caso.

## Pendências

- Permitir que o administrador ligue e desligue os casos automáticos por organização; hoje a chave é só da instalação.
- Juntar à cadeia os eventos de autenticação do Windows (RDP/SMB), quando o agente os enviar com o pid da sessão.
