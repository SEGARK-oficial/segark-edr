import { execTrustApi } from '../../api/execTrust';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { Badge, Card, Loadable, Mono } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { APPLICABILITY_LABEL } from './execTrustLabels';
import { nativeText } from './governanceLabels';
import './ai.css';

export function ExecCoverage() {
  const state = useAsync((signal) => execTrustApi.overview(signal), []);
  return (
    <Card
      title="Quem recebe o perfil de execução"
      subtitle="O perfil, as exceções e as regras novas só vão a quem tem um agente que os aplica. Atualize o agente dos demais hosts."
      flush
    >
      <Loadable state={state} skeleton="table">
        {(o) =>
          o.hosts.length === 0 ? (
            <p className="ai-card-pad muted">Nenhum host ainda.</p>
          ) : (
            <div className="table-wrap">
              <CardTable className="table table-dense">
                <caption className="sr-only">Entrega da política por host</caption>
                <thead>
                  <tr>
                    <th scope="col">Host</th>
                    <th scope="col">Perfil de execução</th>
                    <th scope="col">Regras que o agente não aplica</th>
                  </tr>
                </thead>
                <tbody>
                  {o.hosts.map((h) => (
                    <tr key={h.device_id}>
                      <th scope="row">
                        <DeviceRef deviceId={h.device_id} hostname={h.hostname} />
                      </th>
                      <td>
                        {h.exec_trust === 'not_applicable' ? (
                          <Badge tone="warning">{APPLICABILITY_LABEL.not_applicable}</Badge>
                        ) : h.exec_trust ? (
                          APPLICABILITY_LABEL[h.exec_trust]
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="cell-stack">
                        {h.dropped_rules.length ? h.dropped_rules.map((r) => <Mono key={r}>{r} </Mono>) : h.app_control_native ? null : <span className="muted">nenhuma</span>}
                        {h.app_control_native ? <div>{nativeText(h.app_control_native)}</div> : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
          )
        }
      </Loadable>
    </Card>
  );
}
