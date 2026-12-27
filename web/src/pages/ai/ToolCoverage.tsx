import { govApi, type CoverageItem, type CoverageTotals } from '../../api/aiGovernance';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { Badge, Loadable, Mono } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber } from '../../lib/format';
import { CLIENT_LABEL, ROUTE_LABEL, ROUTE_NOTE, ROUTE_TONE } from './governanceLabels';
import { LakeDown } from './LakeDown';
import './ai.css';

export function ToolCoverage() {
  const page = useAsync((signal) => govApi.coverage({}, signal), []);
  return (
    <Loadable state={page} skeleton="table">
      {(d) =>
        !d.available ? (
          <LakeDown what="a cobertura" />
        ) : (
          <>
            <p className="state state-info" role="note">
              <strong>Sem mediação não é bloqueio.</strong> Um servidor MCP fora do gateway (inclusive a mesma conexão configurada sem
              ele) não passa pela política: nada é decidido nem registrado sobre suas chamadas.
            </p>
            {d.totals ? (
              <p className="ai-summary" role="status">
                Servidores MCP: {formatNumber(d.totals.mediated)} mediados, {formatNumber(d.totals.unmediated)} sem mediação,{' '}
                {formatNumber(d.totals.observed)} com chamadas pelo gateway nas últimas 24 h · clientes:{' '}
                {formatNumber(d.totals.hook_managed)} verificados, {formatNumber(d.totals.hook_absent)} sem verificação
                {signals(d.totals)}
              </p>
            ) : null}
            {d.items.length === 0 ? (
              <div className="empty-state compact state-empty">
                <div className="state-body">Nenhuma cobertura relatada. Só hosts Linux com a política de ferramentas ativa relatam, a cada hora.</div>
              </div>
            ) : (
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Cobertura da governança por host: servidores MCP e clientes de IA</caption>
                  <thead>
                    <tr>
                      <th scope="col">Host</th>
                      <th scope="col">Cliente</th>
                      <th scope="col">Servidor MCP ou cliente</th>
                      <th scope="col">Rota</th>
                      <th scope="col">Configuração</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((i) => (
                      <CoverageRow key={`${i.device_id}:${i.kind}:${i.client}:${i.name}:${i.config_path}:${i.uid}:${i.route}`} i={i} />
                    ))}
                  </tbody>
                </CardTable>
              </div>
            )}
          </>
        )
      }
    </Loadable>
  );
}

/** Sinais de contorno: só quando há algum. */
function signals(t: CoverageTotals): string {
  const parts = (['bypass_mode', 'hook_removed', 'drift'] as const).filter((r) => t[r]).map((r) => `${formatNumber(t[r])} ${SIGNAL_TEXT[r]}`);
  return parts.length ? ` · contorno: ${parts.join(', ')}` : '';
}
const SIGNAL_TEXT = { bypass_mode: 'rodando sem pedir permissão', hook_removed: 'com o gancho retirado', drift: 'com a configuração alterada' } as const;

function CoverageRow({ i }: { i: CoverageItem }) {
  const route = i.route || null;
  return (
    <tr>
      <td className="cell-stack">
        <DeviceRef deviceId={i.device_id} hostname={i.hostname} />
      </td>
      <td className="cell-stack">
        {CLIENT_LABEL[i.client] ?? i.client}
        {i.user ? <div className="cell-sub">{i.user}</div> : null}
      </td>
      <td className="cell-main cell-stack">
        {i.kind === 'client_hook' ? 'Cliente de IA' : <Mono>{i.name ?? '—'}</Mono>}
        {i.server_id && i.server_id !== i.name ? (
          <div className="cell-sub">
            protege <Mono>{i.server_id}</Mono>
          </div>
        ) : null}
        {i.transport ? <div className="cell-sub">{i.transport}</div> : null}
      </td>
      <td className="cell-stack">
        {route ? <Badge tone={ROUTE_TONE[route] ?? 'neutral'}>{ROUTE_LABEL[route]}</Badge> : <span className="muted">não informada</span>}
        {route && ROUTE_NOTE[route] ? <div className="cell-sub">{ROUTE_NOTE[route]}</div> : null}
        {i.observed ? <div className="cell-sub">com chamadas pelo gateway nas últimas 24 h</div> : null}
      </td>
      <td className="cell-stack">
        {i.config_path ? <span className="mono ai-path" title={i.config_path}>{i.config_path}</span> : <span className="muted">{i.scope ?? '—'}</span>}
      </td>
    </tr>
  );
}
