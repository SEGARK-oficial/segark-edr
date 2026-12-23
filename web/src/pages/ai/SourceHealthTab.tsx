import { aiApi, type AiSourceHealth } from '../../api/ai';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { Icon } from '../../components/icons';
import { Loadable, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { SOURCE_STATUS, PRIVILEGED_SOURCE, PRIVILEGED_UNREADABLE } from './aiLabels';
import { LakeDown } from './LakeDown';
import './ai.css';

/** O texto de uma fonte incompleta; a fonte `privileged` fala do responder, não de um arquivo. */
function sourceInfo(h: { source: string; status: string }) {
  if (h.source === PRIVILEGED_SOURCE && h.status === 'unreadable') return PRIVILEGED_UNREADABLE;
  return SOURCE_STATUS[h.status as keyof typeof SOURCE_STATUS];
}

export function SourceHealthTab() {
  const page = useAsync((signal) => aiApi.health({}, signal), []);
  return (
    <>
      <p className="ai-lead">
        Fonte incompleta não é remoção: enquanto uma fonte não é lida por inteiro, os ativos dela continuam no inventário. Com o
        responder ligado, a varredura agendada lê como root; a <strong>varredura completa</strong> sob demanda fica na aba “IA e
        aplicativos” de cada host.
      </p>
      <Loadable state={page} skeleton="table">
        {(d) =>
          !d.available ? (
            <LakeDown what="o inventário" />
          ) : d.items.length === 0 ? (
            <p className="state state-success" role="status">
              Nenhuma fonte incompleta: a última varredura de cada host leu todas as fontes por inteiro.
            </p>
          ) : (
            <HealthTable items={d.items} />
          )
        }
      </Loadable>
    </>
  );
}

export function HealthTable({ items, hideHost }: { items: AiSourceHealth[]; hideHost?: boolean }) {
  return (
    <div className="table-wrap">
      <CardTable className="table table-dense">
        <caption className="sr-only">Fontes da varredura incompletas agora</caption>
        <thead>
          <tr>
            {hideHost ? null : <th scope="col">Host</th>}
            <th scope="col">Fonte</th>
            <th scope="col">Situação</th>
            <th scope="col">Desde</th>
          </tr>
        </thead>
        <tbody>
          {items.map((h) => (
            <tr key={`${h.device_id}:${h.source}`}>
              {hideHost ? null : (
                <td>
                  <DeviceRef deviceId={h.device_id} hostname={h.hostname} />
                </td>
              )}
              <td className="mono ai-path" title={h.source}>
                {h.source}
                {h.parent ? <div className="cell-sub">em {h.parent}</div> : null}
              </td>
              <td>
                <span className="ai-source-flag">
                  <Icon name="warning" size={12} /> {sourceInfo(h)?.label ?? h.status}
                </span>
                <div className="cell-sub">{sourceInfo(h)?.why}</div>
              </td>
              <td>
                <Time value={h.since} />
                <div className="cell-sub">
                  último aviso <Time value={h.last_reported} />
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </CardTable>
    </div>
  );
}
