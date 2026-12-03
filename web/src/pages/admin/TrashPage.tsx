import { useState } from 'react';
import { useSearchParams } from 'react-router';
import {
  deletionApi,
  KIND_LABEL,
  KIND_PLURAL,
  MAX_DELETE_REASON,
  MIN_DELETE_REASON,
  NONE_TEXT,
  RESTORED_TEXT,
  type DeletedItem,
  type DeletionKind,
} from '../../api/deletion';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Tabs, type TabDef } from '../../components/Tabs';
import { EmptyState, Loadable, OffsetPager, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { DEVICE_STATE_LABEL, SEVERITY_LABEL, label } from '../../lib/labels';
import { MaintenanceTokenCard } from '../devices/MaintenanceTokenCard';

const KINDS: DeletionKind[] = ['alert', 'case', 'device'];
const TABS: TabDef<DeletionKind>[] = KINDS.map((k) => ({ key: k, label: KIND_PLURAL[k] }));

function isKind(value: string | null): value is DeletionKind {
  return value === 'alert' || value === 'case' || value === 'device';
}

/** What else identifies the item, per kind (host and severity, priority, state). */
function details(item: DeletedItem): string | null {
  if (item.kind === 'alert') {
    const parts = [item.severity ? label(SEVERITY_LABEL, item.severity) : null, item.hostname ? `em ${item.hostname}` : null];
    return parts.filter(Boolean).join(' · ') || null;
  }
  if (item.kind === 'case') return item.status === 'closed' ? 'Encerrado' : 'Aberto';
  return item.state ? label(DEVICE_STATE_LABEL, item.state) : null;
}

/**
 * "Excluídos" (administrators): the deleted detections, cases and devices, restorable until the purge date. Every step
 * asks a reason and is audited by the server. A deleted device can still get its tamper (uninstall) token here while
 * inside the window: the agent left on the host keeps protecting it offline until it is uninstalled.
 */
export function TrashPage() {
  usePageTitle('Excluídos');
  const [params, setParams] = useSearchParams();
  const requested = params.get('kind');
  const kind: DeletionKind = isKind(requested) ? requested : 'alert';
  const [offset, setOffset] = useState(0);
  const page = useAsync((signal) => deletionApi.deleted(kind, offset, signal), [kind, offset]);
  const refresh = page.reload;
  const days = page.data?.retention_days ?? 90;
  return (
    <>
      <PageHeader
        title="Excluídos"
        subtitle={`Detecções, casos e dispositivos excluídos. Cada um pode ser restaurado por ${days} dias; depois disso é removido de vez.`}
      />
      <Tabs
        tabs={TABS}
        current={kind}
        label="Tipo de item excluído"
        onChange={(key) => {
          setOffset(0);
          setParams(key === 'alert' ? {} : { kind: key }, { replace: true });
        }}
      >
        <Loadable
          state={page}
          skeleton="table"
          loadingText="Carregando os itens excluídos…"
          isEmpty={(d) => d.items.length === 0}
          empty={
            <EmptyState title={NONE_TEXT[kind]} compact>
              O que um administrador excluir aparece aqui até a remoção definitiva.
            </EmptyState>
          }
        >
          {(data) => (
            <>
              <DeletedTable items={data.items} onRestored={refresh} />
              <OffsetPager total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} />
            </>
          )}
        </Loadable>
      </Tabs>
    </>
  );
}

function DeletedTable({ items, onRestored }: { items: DeletedItem[]; onRestored: () => void }) {
  const notify = useNotify();
  const [tokenFor, setTokenFor] = useState<DeletedItem | null>(null);
  const auth = useAuth();
  return (
    <div className="table-wrap">
      <CardTable className="table table-compact">
        <caption className="sr-only">Itens excluídos</caption>
        <thead>
          <tr>
            <th scope="col">Item</th>
            <th scope="col">Excluído em</th>
            <th scope="col">Por</th>
            <th scope="col">Motivo</th>
            <th scope="col">Remoção definitiva</th>
            <th scope="col">
              <span className="sr-only">Ações</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.id}>
              <td data-label="Item">
                <strong>{item.label || item.id}</strong>
                {details(item) ? <div className="muted small">{details(item)}</div> : null}
              </td>
              <td data-label="Excluído em">
                <Time value={item.deleted_at} />
              </td>
              <td data-label="Por">{item.deleted_by_name || (item.deleted_by ? 'Conta removida' : '—')}</td>
              <td data-label="Motivo">{item.reason || '—'}</td>
              <td data-label="Remoção definitiva">
                <Time value={item.purge_at} />
              </td>
              <td className="col-action">
                <div className="button-row">
                  <ConfirmButton
                    label="Restaurar"
                    small
                    title={`Restaurar: ${item.label || KIND_LABEL[item.kind]}?`}
                    confirmLabel="Restaurar"
                    tone="primary"
                    description={
                      <>
                        <p>
                          <strong>{item.label}</strong>
                        </p>
                        {item.kind === 'device' ? (
                          <p>
                            O dispositivo volta à lista, mas continua {label(DEVICE_STATE_LABEL, item.state ?? 'revoked').toLowerCase()}: o
                            agente só volta a reportar com uma nova inscrição.
                          </p>
                        ) : item.kind === 'case' ? (
                          <p>O caso volta com as detecções que ainda estão vinculadas a ele.</p>
                        ) : (
                          <p>A detecção volta às filas, contagens e à API de integração.</p>
                        )}
                      </>
                    }
                    reason={{ label: 'Motivo da restauração (fica na auditoria)', minLength: MIN_DELETE_REASON, maxLength: MAX_DELETE_REASON }}
                    onConfirm={(reason) => deletionApi.restore(item.kind, item.id, reason)}
                    onDone={() => {
                      notify('success', RESTORED_TEXT[item.kind]);
                      onRestored();
                    }}
                  />
                  {item.kind === 'device' && item.maintenance_token_available ? (
                    <button type="button" className="btn btn-small" onClick={() => setTokenFor(item)}>
                      Token de desinstalação
                    </button>
                  ) : null}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </CardTable>
      {tokenFor ? (
        <Modal title={`Token de manutenção: ${tokenFor.label}`} onClose={() => setTokenFor(null)}>
          <p className="muted small">
            O dispositivo foi excluído e revogado, mas o agente instalado continua protegido contra adulteração. Até a
            remoção definitiva (<Time value={tokenFor.purge_at} />) ainda dá para pedir o token que o desinstala.
          </p>
          <MaintenanceTokenCard
            deviceId={tokenFor.id}
            hostname={tokenFor.label}
            active
            currentUserId={auth.user?.id ?? null}
            windows={tokenFor.os === 'windows'}
          />
        </Modal>
      ) : null}
    </div>
  );
}
