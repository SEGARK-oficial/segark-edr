# Exceções de detecção

Detecções benignas conhecidas, com escopo, validade e motivo: chegam já encerradas como falso positivo, nunca são
descartadas. Código: `backend/openedr/detection_exceptions.py`, `backend/openedr/api/routes_detection_exceptions.py`
(migrações PostgreSQL `0056` e `0076`), console em `web/src/pages/alerts/DetectionExceptions.tsx`.

## Por que

Um host Docker enche a fila com as mesmas detecções benignas: a montagem por descritor do `runc`, um healthcheck, um
log de texto que casa uma assinatura de script. Antes havia duas saídas ruins: encerrar cada uma à mão ou usar a
supressão de conteúdo do antimalware (`av_suppression`), que vale para a plataforma inteira e cega o motor em todos os
hosts. A exceção é o meio-termo com escopo, aplicada na plataforma.

## O que é

| Campo | Regra |
|---|---|
| Regra (`policy_id`) | obrigatória, exata; nunca `SENSOR-*` (autoproteção e adulteração do agente sempre chegam a um analista; a API recusa e um CHECK do banco também) |
| Processo (`process_path`) | opcional; caminho exato ou prefixo terminado em `*` (`/usr/bin/runc*`) |
| Arquivo (`file_path`) | opcional; idem (`/var/log/*`) |
| Processo pai (`parent_path`) | opcional; o executável de quem rodou o processo, exato ou prefixo com ao menos 4 caracteres antes do `*` (`/*` seria qualquer processo) |
| Ancestral (`ancestor_path`) | opcional; qualquer processo acima na linhagem que o agente mandou (o pai incluído), no mesmo formato; detecção sem linhagem não casa |
| Linha de comando (`cmdline_pattern`) | opcional; a linha inteira, com `*` como único coringa (`systemctl restart acme-*.service`), até 512 caracteres e ao menos 3 que não sejam `*`; sem expressão regular (comparação linear) |
| Escopo | um dispositivo, um grupo estático ou a organização; para a organização, exige uma das condições acima (nunca a regra inteira) |
| Validade | obrigatória, no máximo 365 dias |
| Motivo | obrigatório (10 a 500 caracteres), gravado na auditoria |

As condições se somam (todas precisam casar) e só estreitam a regra nomeada: não existe exceção "qualquer regra sob
este pai". Exemplo (lab 18/12/2026): uma exceção de `OEDR-LNX-0108` só pelo processo `/usr/bin/systemctl` cegaria a
regra inteira, inclusive o atacante que para o serviço de logs; com pai `/opt/acme/bin/deployer` e linha de comando
`systemctl restart acme-*.service`, o `systemctl stop rsyslog` do mesmo pai continua alertando. Para a atualização do
próprio agente não é preciso exceção: veja [alertas agrupados](alertas-agrupados.md).

## Como age

Na ingestão (`alerts.ingest`), depois das checagens da plataforma e antes da gravação, cada detecção que não é de
autoproteção é comparada com as exceções em vigor do dispositivo (as dele, as do grupo e as da organização). Se casar:

- é gravada com `status=false_positive`, `closed_at` e a resolução "Suprimida pela exceção «nome» (falso positivo
  conhecido)";
- `summary.suppressed_by` e `summary.suppressed_name` apontam a exceção (a página da detecção mostra o aviso);
- a exceção soma `hits` e grava `last_hit_at`.

Nada muda no agente: a telemetria, a busca, a linha do tempo e a história do incidente continuam com a detecção.

## Quem pode

Analistas listam (`GET /api/detection-exceptions`, `include_removed=true` para o histórico). Administradores criam
(`POST`) e removem (`DELETE`, que só marca `removed_at`); cada mudança vai para a auditoria
(`detection_exception.create` / `.remove`). No console: Detecções › Exceções, e "Mais › Criar exceção (falso positivo
conhecido)…" na página da detecção, já preenchido com a regra, o processo e o dispositivo dela; o pai e a linha de
comando da detecção vêm sugeridos nos campos novos (desligados até o administrador marcar), e o formulário avisa quando
o padrão digitado não casa com a linha de comando da própria detecção.
