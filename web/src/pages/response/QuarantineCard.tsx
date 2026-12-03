import { useState } from 'react';
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import { liveResponseApi, type QuarantineItem } from '../../api/liveResponse';
import type { Action } from '../../api/types';
import { ConfirmButton } from '../../components/ConfirmButton';
import { ActionStateBadge, Card, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { actionHref } from '../../lib/routes';
import { CardTable } from '../../components/CardTable';
import { SECOND_APPROVAL_NOTE } from './quarantineParts';

const KIND_LABEL: Record<string, string> = { QuarantineRestore: 'Restauração', QuarantineDelete: 'Exclusão' };

export function QuarantineCard({ deviceId }: { deviceId: string }) {
  const inventory = useAsync((signal) => liveResponseApi.quarantine(deviceId, signal), [deviceId]);
  const [submitted, setSubmitted] = useState<Record<string, Action>>({});

  const request = (item: QuarantineItem, kind: 'QuarantineRestore' | 'QuarantineDelete') => (reason: string) =>
    devicesApi.createAction(deviceId, {
      app_id: 'AV',
      kind,
      payload: { quarantineId: item.quarantine_id },
      reason,
    });

  return (
    <Card
      title="Quarentena"
      actions={
        <button type="button" className="btn btn-small" onClick={inventory.reload}>
          Atualizar
        </button>
      }
    >
      <Loadable skeleton="table"
        state={inventory}
        isEmpty={(d) => d.items.length === 0}
        empty="Nenhum arquivo em quarentena conhecido."
        loadingText="Carregando a quarentena…"
      >
        {(data) => (
          <div className="table-wrap">
            <CardTable className="table table-compact">
              <caption className="sr-only">Arquivos em quarentena</caption>
              <thead>
                <tr>
                  <th scope="col">Ameaça</th>
                  <th scope="col">Caminho</th>
                  <th scope="col">SHA-256</th>
                  <th scope="col">Quarentena em</th>
                  <th scope="col">Ações</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => {
                  const done = submitted[item.quarantine_id];
                  const pending = item.pending_action;
                  return (
                    <tr key={item.quarantine_id}>
                      <td>
                        {item.threat_name} <span className="muted">{item.threat_type}</span>
                      </td>
                      <td className="lr-path">
                        <Mono title={item.path}>{item.path}</Mono>
                      </td>
                      <td>
                        <Mono title={item.sha256}>{item.sha256.slice(0, 12)}…</Mono>
                      </td>
                      <td>
                        <Time value={item.quarantined_at} />
                      </td>
                      <td>
                        {pending ? (
                          <span>
                            {KIND_LABEL[pending.kind] ?? pending.kind} <ActionStateBadge state={pending.state} />{' '}
                            <Link to={actionHref(pending.id)}>Ver ação</Link>
                          </span>
                        ) : done ? (
                          <span role="status">
                            {done.state === 'requested' ? 'Aguardando aprovação de outro administrador.' : 'Ação enviada.'}{' '}
                            <Link to={actionHref(done.id)}>Acompanhar a ação</Link>
                          </span>
                        ) : (
                          <span className="button-row">
                            <ConfirmButton
                              small
                              label="Restaurar"
                              title="Restaurar arquivo da quarentena"
                              description={
                                <>
                                  Devolve <Mono>{item.path}</Mono> ao local original. {SECOND_APPROVAL_NOTE}
                                </>
                              }
                              confirmLabel="Solicitar restauração"
                              reason={{ label: 'Motivo (fica na auditoria)', minLength: 4, maxLength: 500 }}
                              onConfirm={request(item, 'QuarantineRestore')}
                              onDone={(a) => setSubmitted((s) => ({ ...s, [item.quarantine_id]: a as Action }))}
                            />
                            <ConfirmButton
                              small
                              tone="danger"
                              label="Excluir"
                              title="Excluir arquivo da quarentena"
                              description={
                                <>
                                  Apaga definitivamente <Mono>{item.path}</Mono>. {SECOND_APPROVAL_NOTE}
                                </>
                              }
                              confirmLabel="Solicitar exclusão"
                              reason={{ label: 'Motivo (fica na auditoria)', minLength: 4, maxLength: 500 }}
                              onConfirm={request(item, 'QuarantineDelete')}
                              onDone={(a) => setSubmitted((s) => ({ ...s, [item.quarantine_id]: a as Action }))}
                            />
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
      {inventory.data?.truncated ? (
        <p className="state state-warning" role="status">
          Há mais arquivos no período do que o limite da listagem: só os mais recentes aparecem. Reduza o período
          para ver os demais.
        </p>
      ) : null}
      <p className="field-hint">
        Inventário derivado dos eventos do antivírus (quarentenas menos restaurações e exclusões confirmadas) dos últimos{' '}
        {inventory.data?.window_days ?? '—'} dias; a exclusão automática do cofre não gera evento.
      </p>
    </Card>
  );
}
