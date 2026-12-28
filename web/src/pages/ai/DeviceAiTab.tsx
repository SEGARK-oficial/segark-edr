import { useEffect, useState } from 'react';
import { Link } from 'react-router';
import { aiApi, type AiAssetType } from '../../api/ai';
import { actionsApi, devicesApi } from '../../api/endpoints';
import type { ActionResult, Device } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { Icon } from '../../components/icons';
import { roleHint } from '../../components/RoleGate';
import { Badge, Button, Card, InlineError, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { aiHref } from '../../lib/routes';
import { LiveQueryTable } from '../actions/ActionResultView';
import { SourceFlag } from './AssetsTab';
import { HealthTable } from './SourceHealthTab';
import { AppControlNativeCard } from './AppControlNativeCard';
import { ASSET_TYPE_LABEL, RISK_LABEL, RISK_TONE } from './aiLabels';
import { deviceOs } from '../../lib/deviceOs';
import { clientName } from './conversationLabels';
import './ai.css';

/**
 * "IA e aplicativos" of a host: what the continuous inventory knows about it (assets and incomplete sources),
 * whether the AI instance containment is offered here and why not, and the on-demand reads on the host itself (LiveQuery
 * through the responder), with the tables the agent of each OS has. Windows has no continuous inventory yet: an empty
 * list there is "not collected", never "no AI assets".
 */
export function DeviceAiTab({ device }: { device: Device }) {
  const auth = useAuth();
  const linux = deviceOs(device) === 'linux';
  const caps = useAsync((signal) => aiApi.device(device.id, signal), [device.id]);
  const assets = useAsync((signal) => aiApi.assets({ device_id: device.id }, signal), [device.id], { enabled: auth.can('analyst') });
  const health = useAsync((signal) => aiApi.health({ device_id: device.id }, signal), [device.id], { enabled: auth.can('analyst') });
  if (!auth.can('analyst')) {
    return (
      <Card title="IA e aplicativos">
        <p className="muted">{roleHint('analyst')} O inventário de IA revela hábitos de trabalho e nomes de projetos.</p>
      </Card>
    );
  }
  return (
    <>
      <Loadable state={caps} skeleton="lines">
        {(c) =>
          c.containment.supported ? (
            <p className="state state-info" role="note">
              <strong>Contenção de instância de IA disponível neste host.</strong> Ela começa por uma detecção com instância de agente de IA (aba
              Atividade · Linha do tempo, ou a detecção) em “Conter a instância…”.
            </p>
          ) : (
            <p className="state state-warning" role="note">
              <strong>Contenção de instância de IA indisponível:</strong> {c.containment.text}
            </p>
          )
        }
      </Loadable>
      {device.app_control_native ? <AppControlNativeCard n={device.app_control_native} /> : null}
      <Card
        title="Ativos de IA neste host"
        subtitle={linux ? 'Varredura agendada do agente; como root quando o responder está ligado.' : 'Só por consulta ao vivo no agente Windows.'}
        actions={
          <Link className="btn btn-ghost btn-small" to={aiHref('mudancas', { device_id: device.id })}>
            Mudanças deste host
          </Link>
        }
        flush
      >
        <Loadable state={assets} skeleton="table">
          {(d) =>
            !d.available ? (
              <p className="ai-card-pad state state-warning">O Data Lake está indisponível agora.</p>
            ) : d.items.length === 0 ? (
              <p className="ai-card-pad muted">
                {linux && caps.data?.inventory_mode !== 'on_demand'
                  ? 'Nenhum ativo de IA reportado por este host.'
                  : 'O agente Windows ainda não envia o inventário contínuo: consulte o host em “Agora, no host”.'}
              </p>
            ) : (
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Ativos de IA neste host</caption>
                  <thead>
                    <tr>
                      <th scope="col">Ativo</th>
                      <th scope="col">Tipo e cliente</th>
                      <th scope="col">Usuário</th>
                      <th scope="col">Risco</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((a) => (
                      <tr key={a.asset_id}>
                        <td className="cell-main">
                          {a.name || a.asset_id}
                          {a.path ? <div className="cell-sub mono ai-path" title={a.path}>{a.path}</div> : null}
                          <SourceFlag asset={a} />
                        </td>
                        <td>
                          {ASSET_TYPE_LABEL[a.asset_type as AiAssetType] ?? a.asset_type}
                          {a.client ? <div className="cell-sub">{clientName(a.client)}</div> : null}
                        </td>
                        <td>{a.user || (a.uid !== null ? `uid ${a.uid}` : <span className="muted">sistema</span>)}</td>
                        <td>
                          {a.risk && RISK_TONE[a.risk] ? <Badge tone={RISK_TONE[a.risk]}>Risco {RISK_LABEL[a.risk as 'high'].toLowerCase()}</Badge> : a.risk ? RISK_LABEL[a.risk as 'low'] : <span className="muted">não classificado</span>}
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
      <Loadable state={health} skeleton="lines">
        {(d) =>
          d.available && d.items.length ? (
            <Card title="Fontes incompletas na última varredura" subtitle="Os ativos delas continuam listados: fonte incompleta não é remoção." flush>
              <HealthTable items={d.items} hideHost />
            </Card>
          ) : null
        }
      </Loadable>
      <OnHostCard device={device} queries={linux ? LINUX_QUERIES : WINDOWS_QUERIES} />
    </>
  );
}

// ----------------------------------------------------------------------------- on demand, on the host

const QUERIES = {
  executions: {
    title: 'Aplicativos executados',
    sql: 'SELECT name, category, risk, ai, path, exec_count, denied_count, last_denied_by, allowed_count, started_recent, start_source, running, last_seen FROM app_executions ORDER BY last_seen DESC',
    reason: 'Governança de IA: aplicativos executados e desfechos',
  },
  scan: {
    title: 'Varredura completa de IA (como root)',
    sql: "SELECT asset_type, client, name, path, user, scope, risk, source, source_status FROM ai_assets",
    reason: 'Governança de IA: varredura completa como root',
  },
  mcp: {
    title: 'Servidores MCP',
    sql: 'SELECT client, name, transport, command, flags, scope, config_path, user FROM ai_mcp_servers',
    reason: 'Governança de IA: servidores MCP configurados',
  },
  instructions: {
    title: 'Instruções e skills',
    sql: 'SELECT client, kind, path, risk, reasons, scope, user FROM ai_instructions',
    reason: 'Governança de IA: arquivos de instrução e skills',
  },
  models: {
    title: 'Modelos locais',
    sql: 'SELECT model, runtime, format, load_risk, path, user FROM ai_model_files',
    reason: 'Governança de IA: arquivos de modelo locais',
  },
} as const;
type QueryKey = keyof typeof QUERIES;
const LINUX_QUERIES: QueryKey[] = ['executions', 'scan'];
const WINDOWS_QUERIES: QueryKey[] = ['mcp', 'instructions', 'models'];

function OnHostCard({ device, queries }: { device: Device; queries: QueryKey[] }) {
  const auth = useAuth();
  const [run, setRun] = useState<{ key: QueryKey; actionId: string } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState<QueryKey | null>(null);
  const start = async (key: QueryKey) => {
    setBusy(key);
    setError(null);
    try {
      const a = await devicesApi.createAction(device.id, {
        app_id: 'LiveQuery',
        kind: 'LiveQuery',
        payload: { sql: QUERIES[key].sql, queryId: `ai-${key}` },
        reason: QUERIES[key].reason,
      });
      setRun({ key, actionId: a.id });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(null);
    }
  };
  return (
    <Card title="Agora, no host" subtitle="Consulta ao vivo pelo responder: o host precisa estar online.">
      <div className="button-row">
        {queries.map((k) => (
          <Button key={k} onClick={() => start(k)} disabled={!device.online || busy !== null || !auth.can('analyst')} title={device.online ? undefined : 'O host está offline'}>
            {busy === k ? 'Pedindo…' : QUERIES[k].title}
          </Button>
        ))}
      </div>
      {!device.online ? <p className="muted small">O host está offline: as consultas ao vivo voltam quando ele reconectar.</p> : null}
      <InlineError error={error} />
      {run ? <LiveRun key={run.actionId} actionId={run.actionId} kind={run.key} /> : null}
    </Card>
  );
}

function LiveRun({ actionId, kind }: { actionId: string; kind: QueryKey }) {
  const [result, setResult] = useState<ActionResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async (n: number) => {
      try {
        const r = await actionsApi.result(actionId);
        if (!alive) return;
        if (r.available === false && n < 40) {
          timer = setTimeout(() => tick(n + 1), 3000);
          return;
        }
        setResult(r);
      } catch (err) {
        if (alive) setError(err);
      }
    };
    void tick(0);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [actionId]);
  if (error) return <InlineError error={error} />;
  if (!result) {
    return (
      <p className="muted" role="status">
        Aguardando o host responder… <Link to={`/response/actions/${encodeURIComponent(actionId)}`}>ver a ação</Link>
      </p>
    );
  }
  if (result.status && result.status !== 'success') {
    return (
      <p className="state state-error" role="status">
        A consulta falhou no host: {result.message || result.reason || result.status}.{' '}
        <Link to={`/response/actions/${encodeURIComponent(actionId)}`}>Ver a ação</Link>
      </p>
    );
  }
  if (!result.live_query) return <p className="muted">Sem tabela no resultado.</p>;
  return kind === 'executions' ? <ExecutionsTable result={result.live_query} /> : <LiveQueryTable result={result.live_query} />;
}

type Live = NonNullable<ActionResult['live_query']>;

function rowsOf(result: Live): Record<string, unknown>[] {
  const names = (result.columns ?? []).map((c) => (typeof c === 'string' ? c : c.name));
  return (result.rows ?? []).map((r) => (Array.isArray(r) ? Object.fromEntries(names.map((n, i) => [n, r[i]])) : (r as Record<string, unknown>)));
}

const num = (v: unknown): number | null => (v === null || v === undefined || v === '' ? null : Number(v));

/** The four outcome states of `app_executions` (agent contract controle-aplicativos.md, fase 1c), side by side. */
export function ExecutionsTable({ result }: { result: Live }) {
  const rows = rowsOf(result);
  if (rows.length === 0) return <p className="muted">Nenhum aplicativo executado no inventário do agente.</p>;
  return (
    <>
      <p className="muted small">
        {plural(rows.length, 'aplicativo', 'aplicativos')}. Tentativas contam antes da decisão (incluem as negadas); a marca de liberação
        no kernel faz tentativas e liberações contarem por baixo. “Sem fonte” não é zero: o host não tem o armazém de eventos.
      </p>
      <div className="table-wrap">
        <CardTable className="table table-dense">
          <caption className="sr-only">Aplicativos executados e desfechos</caption>
          <thead>
            <tr>
              <th scope="col">Aplicativo</th>
              <th scope="col" className="num">Tentativas</th>
              <th scope="col" className="num">Negado</th>
              <th scope="col" className="num">Liberado</th>
              <th scope="col" className="num">Iniciado</th>
              <th scope="col">Em uso</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => {
              const denied = num(r.denied_count) ?? 0;
              const started = num(r.started_recent);
              const noSource = r.start_source === 'unavailable' || started === null;
              const running = num(r.running);
              return (
                <tr key={`${String(r.path)}-${i}`}>
                  <td className="cell-main">
                    {String(r.name || r.path || '—')}
                    {String(r.ai) === '1' || r.ai === true ? <span className="ai-proc-root">IA</span> : null}
                    <div className="cell-sub">
                      {r.category ? String(r.category) : 'sem categoria'}
                      {r.risk ? ` · risco ${String(r.risk)}` : ''}
                    </div>
                    {r.path ? <div className="cell-sub mono ai-path">{String(r.path)}</div> : null}
                  </td>
                  <td className="num">{formatNumber(num(r.exec_count) ?? 0)}</td>
                  <td className="num">
                    {denied > 0 ? (
                      <span className="ai-result ai-result-bad">
                        <Icon name="lock" size={12} /> {formatNumber(denied)}
                      </span>
                    ) : (
                      '0'
                    )}
                    {denied > 0 && r.last_denied_by ? <div className="cell-sub">{r.last_denied_by === 'denied_by_scan' ? 'pela varredura' : 'pela política'}</div> : null}
                  </td>
                  <td className="num">{formatNumber(num(r.allowed_count) ?? 0)}</td>
                  <td className="num">{noSource ? <span className="muted" title="O host não tem o armazém de eventos: não é zero">sem fonte</span> : formatNumber(started)}</td>
                  <td>{running && running > 0 ? <Badge tone="info">{plural(running, 'processo', 'processos')}</Badge> : <span className="muted">não</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </CardTable>
      </div>
      {result.row_count && result.row_count > rows.length ? (
        <p className="muted small">O agente cortou o resultado: {formatNumber(rows.length)} de {formatNumber(result.row_count)} linhas.</p>
      ) : null}
      <p className="muted small">
        Consulta: <Mono>{QUERIES.executions.sql}</Mono> · <Time value={new Date().toISOString()} />
      </p>
    </>
  );
}
