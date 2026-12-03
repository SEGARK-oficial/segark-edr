import { contentApi, type RingContent, type RollbackRequest } from '../../api/content';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Badge, Card, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { CardTable } from '../../components/CardTable';

const BLOCKER: Record<string, string> = {
  soaking: 'em observação',
  too_few_hosts: 'poucos hosts com o pacote',
  content_rejected: 'host recusou conteúdo',
  detection_rate: 'taxa de detecção de regra nova acima do limite',
  rollback_pending: 'trilha pausada: pedido de rollback aguardando decisão',
};

const STATUS: Record<RollbackRequest['status'], string> = {
  pending: 'Aguardando decisão',
  confirmed: 'Confirmado',
  dismissed: 'Descartado',
};

/** The rollback requests of the content job (security review A1): the slot's track stays paused until a platform
 * administrator confirms (withdraw + suppress platform-wide) or dismisses (the track resumes). */
function RollbackRequests({ items, onDone }: { items: RollbackRequest[]; onDone: () => void }) {
  const notify = useNotify();
  if (items.length === 0) return null;
  return (
    <div className="table-wrap" role="region" aria-label="Pedidos de reversão" tabIndex={0}>
      <CardTable className="table table-compact">
        <caption className="sr-only">Pedidos de rollback de conteúdo</caption>
        <thead>
          <tr>
            <th scope="col">Vaga</th>
            <th scope="col">Sequência</th>
            <th scope="col">Regras</th>
            <th scope="col">Situação</th>
            <th scope="col">Aberto</th>
            <th scope="col">
              <span className="sr-only">Ações</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {items.map((r) => (
            <tr key={r.id}>
              <td className="mono">{r.slot}</td>
              <td>{r.pack.sequence}</td>
              <td>
                {Object.entries(r.offending).map(([rule, w]) => (
                  <div key={rule}>
                    <Mono>{rule}</Mono>
                    <div className="cell-sub">
                      {w.devices} hosts (peso {w.weighted}) de {w.tenants} tenants, em {r.hosts} hosts com o pacote
                    </div>
                  </div>
                ))}
              </td>
              <td>
                <Badge tone={r.status === 'pending' ? 'warning' : r.status === 'confirmed' ? 'danger' : 'info'}>
                  {STATUS[r.status]}
                </Badge>
                {r.decision_reason ? <div className="cell-sub">{r.decision_reason}</div> : null}
              </td>
              <td>
                <Time value={r.created_at} />
              </td>
              <td className="nowrap">
                {r.status === 'pending' ? (
                  <>
                    <ConfirmButton
                      small
                      tone="danger"
                      label="Confirmar rollback"
                      title={`Retirar o pacote ${r.slot} ${r.pack.sequence} e suprimir as regras em todos os tenants?`}
                      description={
                        <p>
                          Todos os anéis voltam ao pacote anterior e as regras listadas deixam de detectar em todos os
                          tenants (supressão global, auditada). Hosts que já instalaram o pacote ficam com ele.
                        </p>
                      }
                      confirmLabel="Confirmar rollback"
                      reason={{ label: 'Motivo (opcional)', maxLength: 256 }}
                      onConfirm={(reason) => contentApi.confirmRollback(r.id, reason)}
                      onDone={() => {
                        notify('success', `Rollback de ${r.slot} ${r.pack.sequence} confirmado.`);
                        onDone();
                      }}
                    />{' '}
                    <ConfirmButton
                      small
                      label="Descartar"
                      title={`Descartar o pedido de rollback de ${r.slot} ${r.pack.sequence}?`}
                      description={<p>A trilha da vaga volta a andar; nada é suprimido.</p>}
                      confirmLabel="Descartar pedido"
                      reason={{ label: 'Motivo', minLength: 3, maxLength: 256 }}
                      onConfirm={(reason) => contentApi.dismissRollback(r.id, reason)}
                      onDone={() => {
                        notify('success', 'Pedido descartado: a trilha voltou a andar.');
                        onDone();
                      }}
                    />
                  </>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </CardTable>
    </div>
  );
}

function Actions({ rc, first, onDone }: { rc: RingContent; first: boolean; onDone: () => void }) {
  const notify = useNotify();
  const what = `${rc.slot} no anel ${rc.ring}`;
  return (
    <div className="nowrap">
      {!first && rc.gate ? (
        <ConfirmButton
          small
          label="Promover"
          title={`Promover ${what} para a sequência ${rc.gate.candidate.sequence}?`}
          description={
            rc.gate.passed ? (
              <p>O portão passou: o anel recebe o pacote do anel anterior agora.</p>
            ) : (
              <p>O portão NÃO passou ({rc.gate.blockers.map((b) => BLOCKER[b] ?? b).join(', ')}). A promoção é forçada e auditada.</p>
            )
          }
          tone={rc.gate.passed ? 'primary' : 'danger'}
          confirmLabel={rc.gate.passed ? 'Promover' : 'Forçar promoção'}
          onConfirm={() => contentApi.promote(rc.ring, rc.slot, !rc.gate?.passed)}
          onDone={() => {
            notify('success', `${what} promovido.`);
            onDone();
          }}
        />
      ) : null}
      {rc.pack ? (
        <ConfirmButton
          small
          tone="danger"
          label="Recuar"
          title={`Segurar ${what} no pacote anterior?`}
          description={
            <p>
              O anel passa a oferecer o pacote abaixo da sequência {rc.pack.sequence} e fica fixado. Hosts que já instalaram
              esta sequência ficam com ela (o agente nunca instala uma menor): para eles use a supressão de regras.
            </p>
          }
          confirmLabel="Recuar"
          onConfirm={() => contentApi.stepBack(rc.ring, rc.slot)}
          onDone={() => {
            notify('success', `${what} recuado.`);
            onDone();
          }}
        />
      ) : null}
      {rc.pinned ? (
        <ConfirmButton
          small
          label="Soltar"
          title={`Soltar ${what}?`}
          description={<p>A progressão automática volta a mover este anel.</p>}
          onConfirm={() => contentApi.unpin(rc.ring, rc.slot)}
          onDone={onDone}
        />
      ) : null}
    </div>
  );
}

/** Content rings (K3): per release ring and content slot, the pack its catalogs offer and the gate to the next ring. */
export function ContentRingsCard() {
  const state = useAsync((signal) => contentApi.rings(signal), []);
  return (
    <Card
      title="Anéis de conteúdo AV"
      actions={
        <button type="button" className="btn btn-small" onClick={state.reload}>
          Atualizar
        </button>
      }
    >
      <p className="muted small">
        Cada pacote de conteúdo entra no primeiro anel (interno), passa ao seguinte (canário) e depois aos demais (geral)
        quando o portão passa: tempo de observação, hosts com o pacote, nenhuma recusa e taxa de detecção das regras novas
        abaixo do limite. A detecção só conta em hosts que rodam o pacote, com peso limitado por tenant e no mínimo vários
        tenants. Uma regra nova que dispara em boa parte da frota pausa a trilha da vaga e abre um pedido de rollback: um
        administrador da plataforma confirma (retira o pacote e suprime a regra em todos os tenants) ou descarta.
      </p>
      <Loadable skeleton="table" state={state} isEmpty={(d) => d.items.length === 0} empty="Nenhum conteúdo AV importado.">
        {(d) => (
          <>
          <RollbackRequests items={d.rollbacks ?? []} onDone={state.reload} />
          <div className="table-wrap" role="region" aria-label="Anéis de conteúdo" tabIndex={0}>
            <CardTable className="table table-compact">
              <caption className="sr-only">Conteúdo por anel</caption>
              <thead>
                <tr>
                  <th scope="col">Anel</th>
                  <th scope="col">Vaga</th>
                  <th scope="col">Sequência</th>
                  <th scope="col">Desde</th>
                  <th scope="col">Portão</th>
                  <th scope="col">
                    <span className="sr-only">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((rc) => (
                  <tr key={`${rc.ring}:${rc.slot}`}>
                    <td>
                      <Mono>{rc.ring}</Mono> {rc.pinned ? <Badge tone="warning">Fixado</Badge> : null}
                    </td>
                    <td className="mono">{rc.slot}</td>
                    <td>{rc.pack ? rc.pack.sequence : <span className="muted">nenhum</span>}</td>
                    <td>
                      <Time value={rc.since} />
                    </td>
                    <td>
                      {rc.gate ? (
                        <>
                          <Badge tone={rc.gate.passed ? 'success' : 'pending'}>
                            {rc.gate.passed ? 'Pronto' : 'Bloqueado'} → {rc.gate.candidate.sequence}
                          </Badge>
                          {rc.gate.blockers.length ? (
                            <div className="cell-sub">{rc.gate.blockers.map((b) => BLOCKER[b] ?? b).join(', ')}</div>
                          ) : null}
                          <div className="cell-sub">
                            {rc.gate.hosts} hosts, {rc.gate.elapsed_hours} h de {rc.gate.soak_hours} h
                            {rc.gate.detect_pct !== null ? `, detecção ${rc.gate.detect_pct}%` : ''}
                          </div>
                        </>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td>
                      <Actions rc={rc} first={d.rings[0] === rc.ring} onDone={state.reload} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
          </>
        )}
      </Loadable>
    </Card>
  );
}
