import { useState } from 'react';
import { Link } from 'react-router';
import { deviceControlApi, type Peripheral } from '../../api/fleetControls';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { Loadable, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber } from '../../lib/format';
import { DEVICE_CONTROL_PATH } from '../../lib/routes';
import { AccessDialog } from './AccessDialog';
import { categoryName, peripheralId } from './labels';
import { ResultBadge } from './ResultBadge';

/** The USB devices and peripherals one host saw in the last 30 days (device page, "Controles do host"). */
export function HostPeripherals({ deviceId }: { deviceId: string }) {
  const auth = useAuth();
  const allowed = auth.can('analyst');
  const admin = auth.can('admin');
  const [editing, setEditing] = useState<Peripheral | null>(null);
  const seen = useAsync((signal) => deviceControlApi.devices({ days: 30, device_id: deviceId, limit: 100 }, signal), [deviceId], {
    enabled: allowed,
  });
  if (!allowed) return null;
  return (
    <div className="stack-tight">
      <h3 className="hc-subtitle">Vistos neste host nos últimos 30 dias</h3>
      <Loadable
        skeleton="table"
        state={seen}
        loadingText="Carregando os dispositivos vistos…"
        isEmpty={(d) => d.items.length === 0}
        empty="Nenhum dispositivo USB ou periférico visto neste host nos últimos 30 dias."
      >
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-compact">
              <caption className="sr-only">Dispositivos USB e periféricos vistos neste host</caption>
              <thead>
                <tr>
                  <th scope="col">Dispositivo</th>
                  <th scope="col">Último resultado</th>
                  <th scope="col">Visto por último</th>
                  <th scope="col">
                    <span className="sr-only">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((p) => (
                  <tr key={p.key}>
                    <td className="cell-main">
                      <strong>{p.name || 'Sem nome'}</strong>
                      <div className="cell-sub">
                        {categoryName(p.category)} · <span className="mono">{peripheralId(p)}</span>
                      </div>
                    </td>
                    <td>
                      <ResultBadge result={p.last_result} />
                      {p.blocked > 1 ? <div className="muted small">{formatNumber(p.blocked)} bloqueios</div> : null}
                    </td>
                    <td className="small">
                      <Time value={p.last_seen} />
                      {p.last_user ? <div className="muted">{p.last_user}</div> : null}
                    </td>
                    <td>
                      {admin ? (
                        <button
                          type="button"
                          className="btn btn-small"
                          aria-label={`Definir acesso: ${p.name || peripheralId(p)}`}
                          onClick={() => setEditing({ ...p, last_device_id: deviceId })}
                        >
                          Definir acesso
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
      <p className="small">
        <Link to={DEVICE_CONTROL_PATH}>Ver todos os dispositivos vistos na frota</Link>
      </p>
      {editing ? <AccessDialog peripheral={editing} onClose={() => setEditing(null)} onDone={seen.reload} /> : null}
    </div>
  );
}
