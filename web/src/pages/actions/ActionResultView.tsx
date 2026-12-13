import { isApiError } from '../../api/client';
import { actionsApi } from '../../api/endpoints';
import type { ActionResult, LiveQueryColumn } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { roleHint } from '../../components/RoleGate';
import { Badge, Card, ErrorBox, JsonBlock, KeyValue, Loading, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, stringify, plural } from '../../lib/format';
import { CONTAINER_PERSISTENCE_LABEL, RESULT_STATUS_LABEL, label } from '../../lib/labels';
import { NETWORK_BLOCK_MODE_LABEL, refusedLabel } from '../../lib/networkBlock';

function Cell({ value }: { value: unknown }) {
  if (value === null || value === undefined) return <span className="muted">∅</span>;
  if (typeof value === 'object') return <span className="mono">{JSON.stringify(value)}</span>;
  return <>{stringify(value)}</>;
}

function column(c: LiveQueryColumn | string): LiveQueryColumn {
  return typeof c === 'string' ? { name: c } : c;
}

/** A row is a list in column order, or an object keyed by column name. */
function cell(row: unknown, index: number, name: string): unknown {
  if (Array.isArray(row)) return row[index];
  if (row && typeof row === 'object') return (row as Record<string, unknown>)[name];
  return undefined;
}

export function LiveQueryTable({ result }: { result: NonNullable<ActionResult['live_query']> }) {
  const columns = (result.columns ?? []).map(column);
  const rows = result.rows ?? [];
  if (columns.length === 0) return <p className="muted">A consulta não retornou colunas.</p>;
  return (
    <>
      <p className="muted">
        {plural(rows.length, 'linha', 'linhas')}
        {result.row_count !== undefined && result.row_count !== null && result.row_count !== rows.length
          ? ` (o agente informou ${formatNumber(result.row_count)})`
          : ''}
      </p>
      <div className="table-wrap">
        <table className="table table-compact table-results">
          <caption className="sr-only">Resultado do LiveQuery</caption>
          <thead>
            <tr>
              {columns.map((c, i) => (
                <th key={`${c.name}-${i}`} scope="col">
                  {c.name}
                  {c.type ? <span className="col-type"> {c.type}</span> : null}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="muted">
                  Nenhuma linha.
                </td>
              </tr>
            ) : (
              rows.map((row, r) => (
                <tr key={r}>
                  {columns.map((col, c) => (
                    <td key={c} className="mono">
                      <Cell value={cell(row, c, col.name)} />
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}

/** `data` of a ContainerIsolation result (agent contract `container_isolation::ActionData`). */
interface ContainerData {
  containerId: string;
  state: 'isolated' | 'released' | 'not_isolated';
  changed?: boolean;
  runtime?: string;
  cgroup?: string;
  persistence?: string;
  since?: number;
  expiresAt?: number;
  exclusions?: number;
}

const CONTAINER_RESULT_STATE: Record<string, [string, 'critical' | 'success' | 'neutral']> = {
  isolated: ['Isolado', 'critical'],
  released: ['Liberado', 'success'],
  not_isolated: ['Não estava isolado', 'neutral'],
};

export function isContainerData(data: unknown): data is ContainerData {
  if (!data || typeof data !== 'object') return false;
  const d = data as Record<string, unknown>;
  return typeof d.containerId === 'string' && typeof d.state === 'string' && d.state in CONTAINER_RESULT_STATE;
}

export function ContainerIsolationResult({ data }: { data: ContainerData }) {
  const [text, tone] = CONTAINER_RESULT_STATE[data.state];
  return (
    <KeyValue
      items={[
        ['Contêiner', <span key="c" className="mono">{data.containerId}</span>],
        [
          'Estado',
          <span key="s">
            <Badge tone={tone}>{text}</Badge>
            {data.changed === false ? <span className="muted small"> (nada mudou: o pedido já estava em vigor)</span> : null}
          </span>,
        ],
        ['Runtime', data.runtime || null],
        ['Cgroup', data.cgroup ? <span key="g" className="mono">{data.cgroup}</span> : null],
        ['Persistência', data.persistence ? label(CONTAINER_PERSISTENCE_LABEL, data.persistence) : null],
        ['Isolado desde', typeof data.since === 'number' ? <Time key="d" value={data.since} /> : null],
        ['Expira em', typeof data.expiresAt === 'number' ? <Time key="e" value={data.expiresAt} /> : null],
        ['Exceções', typeof data.exclusions === 'number' ? formatNumber(data.exclusions) : null],
      ]}
    />
  );
}

/** `data` of a NetworkBlock result: what the agent did with each IP of the request. */
interface NetworkBlockData {
  op: 'block' | 'unblock';
  mode: 'enforce' | 'audit';
  blocked?: unknown;
  unblocked?: unknown;
  renewed?: unknown;
  refused?: unknown;
}

export function isNetworkBlockData(data: unknown): data is NetworkBlockData {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  const d = data as Record<string, unknown>;
  return (
    (d.op === 'block' || d.op === 'unblock') &&
    (d.mode === 'enforce' || d.mode === 'audit') &&
    (Array.isArray(d.blocked) || Array.isArray(d.unblocked) || Array.isArray(d.renewed) || Array.isArray(d.refused))
  );
}

function ipList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string' && v !== '') : [];
}

function Ips({ items }: { items: string[] }) {
  if (!items.length) return null;
  return (
    <ul className="host-ctl-warnings">
      {items.map((ip) => (
        <li key={ip} className="mono">
          {ip}
        </li>
      ))}
    </ul>
  );
}

/** In audit nothing is blocked: the words say "em auditoria" and never "bloqueado". */
export function NetworkBlockResult({ data }: { data: NetworkBlockData }) {
  const audit = data.mode === 'audit';
  const unblock = data.op === 'unblock';
  // contrato do agente §2.2: `unblocked` sempre presente; no unblock, os IPs que estavam em algum bloqueio temporário e
  // deixaram de estar (vazio = nenhum estava); `blocked` vem vazio. `mode` é o da política nas duas operações.
  const done = ipList(unblock ? data.unblocked : data.blocked);
  const renewed = ipList(data.renewed);
  const refused = (Array.isArray(data.refused) ? data.refused : [])
    .filter((r): r is { ip: string; reason?: unknown } => !!r && typeof r === 'object' && typeof (r as { ip?: unknown }).ip === 'string')
    .map((r) => ({ ip: r.ip, reason: typeof r.reason === 'string' && r.reason ? r.reason : 'other' }));
  return (
    <>
      {audit && !unblock ? (
        <div className="state state-info" role="note">
          A política estava em auditoria: os IPs entram na lista e só são contados; nenhum tráfego foi impedido.
        </div>
      ) : null}
      {unblock && !done.length && !refused.length ? (
        // contrato §2.2: `unblocked` vazio = nenhum IP estava em bloqueio temporário (o unblock é idempotente)
        <div className="state state-info" role="note">
          Nenhum dos IPs estava bloqueado temporariamente neste host: não havia o que desbloquear.
        </div>
      ) : null}
      <KeyValue
        items={[
          ['Operação', unblock ? 'Desbloquear IP' : audit ? 'Incluir IP na lista (auditoria)' : 'Bloquear IP'],
          ['Modo da política', label(NETWORK_BLOCK_MODE_LABEL, data.mode)],
          [
            unblock ? 'Desbloqueados' : audit ? 'Em auditoria (só contados)' : 'Bloqueados',
            done.length ? <Ips key="d" items={done} /> : null,
          ],
          [
            audit && !unblock ? 'Renovados em auditoria (só contados)' : 'Renovados',
            renewed.length ? <Ips key="r" items={renewed} /> : null,
          ],
          [
            'Recusados',
            refused.length ? (
              <ul key="f" className="host-ctl-warnings">
                {refused.map((r) => (
                  <li key={r.ip}>
                    <span className="mono">{r.ip}</span>: {refusedLabel(r.reason)}
                  </li>
                ))}
              </ul>
            ) : null,
          ],
        ]}
      />
      {!unblock && !done.length && !renewed.length && !refused.length ? <p className="muted">O agente não informou nenhum IP.</p> : null}
    </>
  );
}

export function ResultBody({ result }: { result: ActionResult }) {
  if (result.available === false) {
    return <p className="muted">O agente ainda não enviou o resultado desta ação.</p>;
  }
  return (
    <>
      <KeyValue
        items={[
          ['Status', result.status ? <Badge tone={result.status === 'success' || result.status === 'succeeded' ? 'success' : 'warning'} title={result.status}>{label(RESULT_STATUS_LABEL, result.status)}</Badge> : null],
          ['Motivo', result.reason],
          ['Mensagem', result.message],
          ['Início no agente', result.started_at ? <Time value={result.started_at} /> : null],
          ['Fim no agente', result.finished_at ? <Time value={result.finished_at} /> : null],
        ]}
      />
      {result.data_truncated ? (
        <div className="state state-warning" role="note">
          O resultado foi truncado: nem todos os dados produzidos pelo agente estão abaixo.
        </div>
      ) : null}
      {result.live_query ? (
        <LiveQueryTable result={result.live_query} />
      ) : isContainerData(result.data) ? (
        <ContainerIsolationResult data={result.data} />
      ) : isNetworkBlockData(result.data) ? (
        <NetworkBlockResult data={result.data} />
      ) : result.data !== null && result.data !== undefined ? (
        <JsonBlock value={result.data} label="Dados do resultado" />
      ) : (
        <p className="muted">O agente não enviou dados além do status.</p>
      )}
    </>
  );
}

/** GET /api/actions/{id}/result: LiveQuery as a table, any other result as formatted JSON. */
export function ActionResultView({ actionId, version }: { actionId: string; version: string }) {
  const auth = useAuth();
  const allowed = auth.can('analyst');
  const result = useAsync((signal) => actionsApi.result(actionId, signal), [actionId, version], { enabled: allowed });
  if (!allowed) {
    return (
      <Card title="Resultado">
        <p className="muted">{roleHint('analyst')} O resumo informado pelo agente aparece nos detalhes acima.</p>
      </Card>
    );
  }
  return (
    <Card
      title="Resultado"
      actions={
        <button type="button" className="btn btn-small" onClick={result.reload}>
          Atualizar
        </button>
      }
    >
      {result.error ? (
        isApiError(result.error, 404) || isApiError(result.error, 409) ? (
          <p className="muted">O agente ainda não enviou o resultado desta ação.</p>
        ) : (
          <ErrorBox error={result.error} onRetry={result.reload} />
        )
      ) : result.data ? (
        <ResultBody result={result.data} />
      ) : (
        <Loading text="Carregando o resultado…" />
      )}
    </Card>
  );
}
