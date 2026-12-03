# Exceções de detecção

Detecções benignas conhecidas, com escopo, validade e motivo: chegam já encerradas como falso positivo, nunca são
descartadas. Código: `backend/openedr/detection_exceptions.py`, `backend/openedr/api/routes_detection_exceptions.py`
(migração PostgreSQL `0056`), console em `web/src/pages/alerts/DetectionExceptions.tsx`.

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
| Escopo | um dispositivo, um grupo estático ou a organização; para a organização, exige processo ou arquivo (nunca a regra inteira) |
| Validade | obrigatória, no máximo 365 dias |
| Motivo | obrigatório (10 a 500 caracteres), gravado na auditoria |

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
conhecido)…" na página da detecção, já preenchido com a regra, o processo e o dispositivo dela.
