# Inventário de processos e árvore até a raiz (Linux e Windows)

A árvore de processos sobe pelo `parent_guid` procurando a execução de cada ancestral no data lake. Um processo que
já rodava quando o sensor começou a observar o host nunca teve execução registrada. Isso vale para o `init` (PID 1),
os daemons do boot e o próprio agente depois de um reinício. A cadeia parava nesse processo sem avisar.

Exemplo real (dev, 29/11/2026): o `systemctl show sensor-*.service ...` com PPID 35284 era o `sensor-agentd`
verificando as próprias units. O agentd sobe junto com o `sensor-ebpf`, então o exec dele acontece antes de os probes
estarem anexados. Buscar `pid = 35284` não trazia nada, e a árvore parava no `systemctl`.

## O que muda

1. **Agente: inventário de processos.** Quando o sensor sobe, depois de anexar os probes, o agente envia uma linha
   de `process_events` para cada processo vivo. Repete a cada 24 h para os daemons de vida longa não saírem da
   janela de 31 dias da árvore. A linha tem a mesma identidade de um exec (`process_guid` e `parent_guid` no formato
   do contrato `deteccao-contexto`), mas é marcada como inventário.
2. **Plataforma.**
   - A árvore aceita a linha de inventário como identidade do processo, inclusive quando ela é posterior ao exec do
     filho. O guid é único por boot, então uma linha posterior ainda é o mesmo processo.
   - Quando não acha um ancestral, devolve `gap` em vez de parar calada.
   - Sem alerta aberto, usa a `lineage` da detecção mais recente do dispositivo que tenha um processo da cadeia.
   - Lista cada filho uma vez, mesmo quando ele tem exec e várias linhas de inventário.
3. **Console.**
   - O nó "Pai sem registro" aparece no topo da cadeia, com PID e início (Windows) e o link "Ver a cadeia ao vivo"
     para a consulta `hunt:triage_process_ancestry`.
   - O cartão de um processo visto pelo inventário leva a marca "inventário".
   - Na busca, o evento de processo expandido ganha o botão "Processo pai".

## Contrato (versão 1)

Feed `process_events`, sem coluna nova. Agente antigo continua funcionando: só não há linhas de inventário, e a
árvore mostra o `gap`.

| | Linux | Windows |
|---|---|---|
| Marca de inventário | `mode = snapshot` e `syscall = snapshot` (as colunas da tabela local; um exec leva `execve`) | `action = snapshot`, `source = snapshot` |
| `process_guid` | `<kboot8>:<pid>:<start_ticks>` lido de `/proc/<pid>/stat`, igual ao do exec | `win:<pid>:<CreateTime>` |
| `parent_guid` | Do pai, só se o pai começou antes ou junto com o filho (PID reaproveitado não é pai) | Idem, pelo `CreateTime` do pai |
| Instante (`time`/`observed_at`) | O do inventário, não o início do processo | Idem |
| Demais colunas | `pid`, `parent`, `path` (`/proc/<pid>/exe`, senão o `argv[0]` absoluto), `cmdline` (redigida e truncada como no exec), `uid`/`gid`/`euid`, `username`/`groupname` | `pid`, `parent`, `path`, `cmdline`, `session_id`, `user`, `user_sid`, `integrity`, `elevated` |
| Fora do inventário | Threads do kernel (PID 2 e filhos do `kthreadd`) | O `Idle` (PID 0). Processo que não abre (protegido) entra com pid, pai e o nome do Toolhelp, sem guid |

No ClickHouse (migração `0016_process_snapshot`), `ev_process.action` vale `snapshot` para os dois sistemas.

O instante é o do inventário porque a ingestão troca um `observed_at` com mais de 15 dias pelo de recebimento
(`gateway/feeds.py`, `MAX_AGE`). O PID 1 tem a idade do boot, e o início exato já está no guid (Windows) ou no
`/proc` (Linux).

**Regras do agente**

- **Depois dos probes.** O inventário roda depois que o sensor anexou o exec e o exit. Quem nasce depois é visto pelo
  exec; quem nasceu antes está no `/proc`. Um processo pode aparecer nos dois, e a plataforma deduplica pelo guid.
- **Fora da detecção.** As linhas de inventário não passam pelas regras: um shell antigo não vira alerta na partida.
- **Exclusões.** As exclusões de coleta (`allowlists`) valem como no exec.
- **Fila.** O inventário espera o agentd conectado e enfileira em lotes, sem estourar a fila do ciclo de vida.

## Comparação com as referências

O estudo está no acervo local (`EDR-Research-Archive`, só leitura). O grau de evidência de cada ponto está no
relatório da pesquisa.

| | REF1 Linux | REF2 Linux | REF1 Windows | REF2 Windows | Nós |
|---|---|---|---|---|---|
| Inventário na partida | Sim, pelo `/proc` (`BASELINE_TASK` em `process_events`) | Sim, por iterador BPF `iter/task` ("rundown", eventos sintéticos) | Sim, no driver (`ZwQuerySystemInformation`) | Não confirmado | Sim, `/proc` no Linux e Toolhelp no Windows |
| Repetição periódica | Não | Não | Não encontrada | — | A cada 24 h |
| Partida no boot | `multi-user.target` | `DefaultDependencies=no`, sobe no `sysinit` | Driver de boot e ELAM | ELAM e driver `SYSTEM_START` | Linux: `After=local-fs.target`. Windows: driver de endpoint automático (`StartType=2`) e supervisor automático; o ELAM (`StartType=0`) existe só no laboratório, porque depende da assinatura MVI |
| Linhagem no alerta | Sim | Só pai e avô | Não (junção no servidor) | — | Sim (`lineage`, até 32 nós) |

Conclusão: inventariar na partida é o que as duas referências fazem. Nenhuma pega o PID 1 como exec, porque nenhuma
sobe antes dele (nenhuma tem gancho no initramfs). A repetição diária é nossa, por causa da janela de 31 dias da
árvore.

**Próximos passos de robustez**

- **Linux, inventário por iterador BPF (`iter/task`).** É o que a REF2 faz. Lê as tarefas do kernel, não o `/proc`,
  então um rootkit de modo usuário que esconde entradas do `/proc` não esconde o processo. Exige kernel 5.8, o
  mínimo do sensor.
- **Linux, partida no `sysinit`.** Como a REF2: `DefaultDependencies=no`, com o `tracefs` montado antes. Diminui a
  janela cega do boot. O inventário já cobre o que nasce antes, mas não o que nasce e morre nessa janela.
- **Windows, driver de boot ou ELAM.** Como a REF1, para ver como exec o que hoje só aparece no inventário. O ELAM
  do agente existe no laboratório e depende da assinatura MVI.
- **Linux, caminho do executável.** O sensor não tem `CAP_SYS_PTRACE`, então o `/proc/<pid>/exe` de processo de
  outro usuário é ilegível e o inventário usa o `argv[0]` absoluto. O iterador BPF resolve isso também.

## Depois de um reinício do host

**Linux.** O `systemd` (PID 1), o `journald`, o `udevd` e tudo o que sobe antes do `sensor-ebpf` entram pelo
inventário, logo que o sensor fica pronto. Do sensor em diante, cada execução chega como exec. A árvore de qualquer
processo chega ao PID 1.

**Windows.** `System`, `smss`, `csrss`, `wininit`, `services` e o que o SCM inicia antes do coletor ETW entram pelo
inventário. Do coletor em diante, cada início chega pelo ETW (`Microsoft-Windows-Kernel-Process`). Um pai que já saiu
antes do inventário (o `userinit` do `explorer`, por exemplo) fica como "Pai sem registro", com o início tirado do
guid do filho.
