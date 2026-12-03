/**
 * The RansomGuard part of a ransomware alert (agent contract ransomguard.md §4): the attack group (algorithms,
 * processes, files, remote client), the rollback result of the latest `ransomware_response`, and the two signed AV
 * actions, "Refazer rollback" (`RansomwareRollback`) and "Liberar" (`RansomwareRelease`).
 *
 * Every value here comes from the agent: it is rendered as text only (React escapes it), never as HTML or a link.
 */
import { useState } from 'react';
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import type { Action, AlertDetail, RansomwareDetail, RansomwareResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { roleHint } from '../../components/RoleGate';
import { ActionStateBadge, Card, KeyValue, Mono, Time } from '../../components/ui';
import { MAX_REASON, MIN_REASON } from '../../lib/actionReason';
import { FOUR_EYES_NOTE } from '../devices/ActionLauncher';
import { actionHref } from '../../lib/routes';
import { CardTable } from '../../components/CardTable';

export const RANSOMWARE_STATE_LABEL: Record<string, string> = {
  contained: 'Contido',
  audit: 'Só auditoria (sem contenção)',
  suppressed: 'Suprimido (programas liberados)',
  cleared: 'Encerrado pelo agente',
  responded: 'Resposta executada',
  rolled_back: 'Rollback concluído',
};

const RESULT_LABEL: Record<string, string> = { done: 'Concluído', partial: 'Parcial', failed: 'Falhou' };

const STEP_LABEL: Record<string, string> = {
  restore: 'Restaurar conteúdo',
  delete_created: 'Remover arquivo criado pelo ataque',
  move_back: 'Desfazer renomeação',
  unrecoverable: 'Sem cópia',
};

/** `done`, `conflict:<kept as>`, `skipped:<reason>`, `failed:<error>` (the agent's step outcome). */
export function stepResult(result: string): string {
  const [head, ...rest] = result.split(':');
  const detail = rest.join(':');
  switch (head) {
    case 'done':
      return 'Feito';
    case 'conflict':
      return `Conflito: a versão atual foi mantida como ${detail}`;
    case 'skipped':
      return `Pulado: ${detail}`;
    case 'failed':
      return `Falhou: ${detail}`;
    default:
      return result;
  }
}

const ALGORITHM_LABEL: Record<string, string> = {
  canary: 'Arquivo-isca alterado',
  randomized: 'Conteúdo cifrado (aleatório)',
  partial: 'Cifragem parcial',
  encoded: 'Conteúdo codificado',
  short_key: 'Cifra de chave curta',
  format_destroyed: 'Formato destruído',
  wiped: 'Conteúdo apagado',
  read_write_delete: 'Lê, cria cópia e apaga o original',
  known_extension: 'Extensão de família conhecida',
  note: 'Nota de resgate',
};

/** `rg_detection_id` as the action payload wants it: an integer > 0 that JSON numbers carry exactly. */
export function detectionIdOf(rg: RansomwareDetail | null | undefined): number | null {
  const text = rg?.detection_id ?? '';
  if (!/^[1-9][0-9]{0,15}$/.test(text)) return null;
  const n = Number(text);
  return Number.isSafeInteger(n) ? n : null;
}

function count(value: number | null | undefined): string {
  return value === null || value === undefined ? '—' : String(value);
}

function Lines({ items }: { items: string[] }) {
  if (!items.length) return null;
  return (
    <ul className="rg-lines">
      {items.map((v, i) => (
        <li key={i}>
          <span className="mono pre-wrap">{v}</span>
        </li>
      ))}
    </ul>
  );
}

function ResponseBlock({ response, total }: { response: RansomwareResponse; total: number }) {
  return (
    <section aria-label="Resultado do rollback" className="stack">
      <p>
        <strong>Resultado da resposta{total > 1 ? ` (a mais recente de ${total})` : ''}</strong>
      </p>
      <KeyValue
        items={[
          ['Resultado', RESULT_LABEL[response.result] ?? response.result],
          ['Quando', response.at ? <Time value={response.at} /> : null],
          ['Rollback executado', response.rollback ? 'Sim' : 'Não'],
          ['Arquivos restaurados', count(response.restored)],
          ['Arquivos criados removidos', count(response.removed)],
          ['Conflitos (arquivo mudou depois)', count(response.conflicts)],
          ['Sem cópia (irrecuperáveis)', count(response.unrecoverable)],
          ['Falhas ao restaurar', count(response.restore_failed)],
          ['Processos já encerrados', count(response.killed)],
          ['Falhas de encerramento', response.kill_failed.length ? <Lines items={response.kill_failed} /> : null],
          ['IPs bloqueados', response.blocked_ips.length ? <Lines items={response.blocked_ips} /> : null],
          ['Falhas de bloqueio', response.block_failed.length ? <Lines items={response.block_failed} /> : null],
          ['Sessões derrubadas', response.sessions_dropped ? String(response.sessions_dropped) : null],
          ['Avisos', response.warnings.length ? <Lines items={response.warnings} /> : null],
        ]}
      />
      {response.steps.length ? (
        <div className="table-wrap">
          <CardTable className="table table-compact">
            <caption>Passos do rollback (até 16)</caption>
            <thead>
              <tr>
                <th scope="col">Passo</th>
                <th scope="col">Caminho</th>
                <th scope="col">Resultado</th>
              </tr>
            </thead>
            <tbody>
              {response.steps.map((s, i) => (
                <tr key={i}>
                  <td>{STEP_LABEL[s.step] ?? s.step}</td>
                  <td>
                    <span className="mono pre-wrap">{s.path}</span>
                  </td>
                  <td>
                    <span className="pre-wrap">{stepResult(s.result)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </CardTable>
        </div>
      ) : null}
    </section>
  );
}

export function RansomwareCard({ alert, onActed }: { alert: AlertDetail; onActed?: () => void }) {
  const auth = useAuth();
  const rg = alert.ransomware;
  const [created, setCreated] = useState<Action | null>(null);
  if (!rg) return null;
  const detectionId = detectionIdOf(rg);
  const responses = rg.responses ?? [];
  const response = rg.response ?? responses[responses.length - 1] ?? null;
  const act = (kind: 'RansomwareRollback' | 'RansomwareRelease') => (reason: string) =>
    devicesApi.createAction(alert.device_id, {
      app_id: 'AV',
      kind,
      payload: { detectionId: detectionId as number },
      reason,
    });
  const done = (result: unknown) => {
    setCreated(result as Action);
    onActed?.();
  };
  const reason = { label: 'Motivo (registrado na auditoria)', minLength: MIN_REASON, maxLength: MAX_REASON };
  const disabledReason = detectionId === null ? 'A detecção não tem um identificador válido.' : undefined;

  return (
    <Card title="Ransomware (RansomGuard)" subtitle={RANSOMWARE_STATE_LABEL[rg.state] ?? rg.state}>
      <div className="stack">
        <KeyValue
          items={[
            ['Detecção', <Mono key="id">{rg.detection_id || '—'}</Mono>],
            ['Modo do agente', rg.mode === 'block' ? 'Bloquear' : rg.mode === 'audit' ? 'Auditar' : rg.mode],
            [
              'Algoritmos',
              rg.algorithms.length ? (
                <span className="tag-list">
                  {rg.algorithms.map((a) => (
                    <span key={a} className="tag" title={a}>
                      {ALGORITHM_LABEL[a] ?? a}
                    </span>
                  ))}
                </span>
              ) : null,
            ],
            ['O que confirmou', rg.reason],
            ['Cliente remoto', rg.remote_clients.length ? <Lines items={rg.remote_clients} /> : null],
            ['Grupo de ataque', rg.group ? <Mono>{rg.group}</Mono> : null],
          ]}
        />
        {rg.processes.length ? (
          <div className="table-wrap">
            <CardTable className="table table-compact">
              <caption>Processos do grupo de ataque</caption>
              <thead>
                <tr>
                  <th scope="col">PID</th>
                  <th scope="col">Início (ticks)</th>
                  <th scope="col">Imagem</th>
                </tr>
              </thead>
              <tbody>
                {rg.processes.map((p, i) => (
                  <tr key={i}>
                    <td className="mono">{p.pid ?? '—'}</td>
                    <td className="mono">{p.start ?? '—'}</td>
                    <td>
                      <span className="mono pre-wrap">{p.image}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        ) : null}
        <section aria-label="Arquivos afetados">
          <p>
            <strong>
              Arquivos afetados: {rg.files_total}
              {rg.files_total > rg.files.length ? ` (mostrando ${rg.files.length})` : ''}
            </strong>
          </p>
          <Lines items={rg.files} />
        </section>
        {response ? (
          <ResponseBlock response={response} total={responses.length} />
        ) : (
          <p className="muted">Nenhum resultado de rollback recebido.</p>
        )}
        {created ? (
          <div className="state state-success" role="status">
            Ação criada: <ActionStateBadge state={created.state} /> <Link to={actionHref(created.id)}>Acompanhar a ação</Link>
            {created.state === 'requested' ? <p className="small">{FOUR_EYES_NOTE}</p> : null}
          </div>
        ) : null}
        {auth.can('responder') ? (
          <div className="button-row">
            <ConfirmButton
              label="Refazer rollback"
              title="Refazer o rollback desta detecção"
              description="O agente restaura de novo os arquivos a partir das cópias guardadas e remove os que o ataque criou. O resultado chega como uma nova resposta neste alerta. Uma detecção já liberada recusa o rollback."
              confirmLabel="Refazer rollback"
              reason={reason}
              disabled={detectionId === null}
              disabledReason={disabledReason}
              onConfirm={act('RansomwareRollback')}
              onDone={done}
            />
            <ConfirmButton
              label="Liberar"
              tone="danger"
              title="Liberar esta detecção (falso positivo)"
              description={
                <>
                  O agente tira o grupo da contenção, solta as cópias guardadas e desbloqueia o IP do cliente remoto.
                  Depois disso o rollback desta detecção não é mais possível. Para que o mesmo programa não seja
                  detectado de novo, inclua o thumbprint dele em “Programas liberados” na política de proteção contra
                  ameaças do grupo (o agente ainda não informa o thumbprint no alerta).
                  <br />
                  <strong>Não pode ser desfeito:</strong> {FOUR_EYES_NOTE}
                </>
              }
              confirmLabel="Liberar"
              reason={reason}
              disabled={detectionId === null}
              disabledReason={disabledReason}
              onConfirm={act('RansomwareRelease')}
              onDone={done}
            />
            <Link className="btn btn-ghost" to="/policies">
              Políticas
            </Link>
          </div>
        ) : (
          <p className="muted small">{roleHint('responder')} para refazer o rollback ou liberar a detecção.</p>
        )}
      </div>
    </Card>
  );
}
