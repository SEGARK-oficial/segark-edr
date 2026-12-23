import { Link, useNavigate, useSearchParams } from 'react-router';
import { consoleApi, type DashboardData, type HealthState } from '../api/console';
import type { Severity } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { BarList, bucketRange, SegmentBar, SeverityHistogramChart, SeverityLegend } from '../components/charts';
import { HEALTH_LABEL, HEALTH_STATES } from '../components/health';
import { AlertStatusBadge, Button, Card, Loadable, PageHeader, SeverityBadge, Time, UpdatedAt } from '../components/ui';
import { Icon } from '../components/icons';
import { DeviceRef } from '../components/DeviceRef';
import { useAsync } from '../hooks/useAsync';
import { usePageTitle } from '../hooks/usePageTitle';
import { usePolling, useUpdatedAt } from '../hooks/usePolling';
import './dashboard.css';
import { aiHref } from '../lib/aiRoutes';
import { formatNumber, shortId } from '../lib/format';
import { mitreCanonical, mitreName } from '../lib/mitre';
import { DEVICE_STATE_LABEL, FEED_LABEL, SEVERITIES, SEVERITY_LABEL, label } from '../lib/labels';
import { CardTable } from '../components/CardTable';

/** The ingest card lists the busiest feeds (the server sends them by volume); the rest is one click away. */
const INGEST_ROWS = 6;

const DAYS = [
  { value: 1, label: 'Últimas 24 horas', range: '24h' },
  { value: 7, label: 'Últimos 7 dias', range: '7d' },
  { value: 30, label: 'Últimos 30 dias', range: '30d' },
] as const;

const OPEN = 'status=new,in_progress';
/** The dashboard refreshes itself while the tab is visible. */
const REFRESH_MS = 60_000;

function SeverityList({ counts }: { counts: Partial<Record<Severity, number>> }) {
  return (
    <ul className="sev-list">
      {SEVERITIES.filter((s) => s !== 'unknown' || (counts.unknown ?? 0) > 0).map((s) => (
        <li key={s}>
          <Link to={`/alerts?${OPEN}&severity=${s}`} className={`sev-row spine-${s}`}>
            <SeverityBadge severity={s} />
            <span className="sev-count">{formatNumber(counts[s] ?? 0)}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function Widgets({ d, days }: { d: DashboardData; days: (typeof DAYS)[number] }) {
  const auth = useAuth();
  const navigate = useNavigate();
  const health = d.devices.health ?? {};
  const openBySev = d.alerts.open_by_severity ?? {};
  const openTotal = d.alerts.open_total ?? Object.values(openBySev).reduce((s, n) => s + (n ?? 0), 0);
  const urgent = (openBySev.critical ?? 0) + (openBySev.high ?? 0);
  const troubled = (health.bad ?? 0) + (health.warning ?? 0);
  const unknown = health.unknown ?? 0;
  const active = d.devices.by_state?.active ?? 0;
  const ingest = d.ingest_24h ?? [];
  const range = `range=${days.range}`;
  const offline = Math.max(0, active - d.devices.online);
  const trendTotal = (d.alerts.trend?.items ?? []).reduce((n, b) => n + Object.values(b.counts).reduce((m, c) => m + (c ?? 0), 0), 0);

  // What waits for someone, in the order a shift lead works it. Zero is "em dia", not a tile.
  type Pending = { key: string; title: string; value: number; to: string; hint: string; tone?: 'danger' | 'warning' };
  // IA: só para quem abre a área, e só o que foi medido (ausente ou null não vira "em dia")
  const ai = auth.can('analyst') ? d.ai : null;
  const candidates: (Pending | null)[] = [
    d.operations
      ? { key: 'unassigned', title: 'Críticas sem responsável', value: d.alerts.critical_unassigned ?? 0, to: `/alerts?${OPEN}&severity=critical&unassigned=1`, hint: 'Atribua antes de investigar', tone: 'danger' }
      : null,
    { key: 'urgent', title: 'Críticas e altas abertas', value: urgent, to: `/alerts?${OPEN}&severity=critical,high`, hint: 'Comece a triagem por aqui', tone: 'danger' },
    ai?.approvals != null
      ? { key: 'ai-approvals', title: 'Chamadas de IA retidas', value: ai.approvals, to: aiHref('aprovacoes'), hint: 'O agente de IA espera uma decisão', tone: 'danger' }
      : null,
    ai?.containments_to_authorize != null
      ? { key: 'ai-contain', title: 'Contenções de IA a autorizar', value: ai.containments_to_authorize, to: aiHref('contencoes', { state: 'awaiting_approval' }), hint: 'Falta outro operador autorizar', tone: 'danger' }
      : null,
    { key: 'bad', title: 'Dispositivos em estado ruim', value: health.bad ?? 0, to: '/devices?health=bad&state=active', hint: 'Proteção ou telemetria comprometida', tone: 'warning' },
    ai?.agents_high_risk != null
      ? { key: 'ai-risk', title: 'Agentes de IA de alto risco', value: ai.agents_high_risk, to: aiHref(), hint: 'Veja o motivo de cada um', tone: 'warning' }
      : null,
    d.operations ? { key: 'actions', title: 'Ações de resposta pendentes', value: d.operations.pending_actions, to: '/response?queue=pending', hint: 'Aguardando o agente ou aprovação' } : null,
    d.operations && auth.can('analyst') && d.operations.open_cases != null
      ? { key: 'cases', title: 'Casos em investigação', value: d.operations.open_cases, to: '/cases', hint: 'Abertos na organização' }
      : null,
  ]; // prettier-ignore
  const shown = candidates.filter((x): x is Pending => x !== null);
  const pending = shown.filter((x) => x.value > 0);
  const clear = shown.filter((x) => x.value === 0).map((x) => x.title.toLowerCase());
  const context: { key: string; title: string; value: number; to: string; sub?: string; hint?: string; tone?: 'danger' | 'warning' }[] = [
    { key: 'open', title: 'Detecções abertas', value: openTotal, to: `/alerts?${OPEN}` },
    { key: 'devices', title: 'Dispositivos', value: d.devices.total, to: '/devices', sub: `${formatNumber(d.devices.online)} online` },
    { key: 'offline', title: 'Ativos offline', value: offline, to: '/devices?state=active&online=false' },
    {
      key: 'health', title: 'Com problema de saúde', value: troubled, to: '/devices?health=bad,warning&state=active',
      tone: health.bad ? 'danger' : troubled ? 'warning' : undefined,
      hint: health.bad ? `${formatNumber(health.bad)} em estado ruim` : troubled ? 'Em atenção' : unknown ? `${formatNumber(unknown)} sem avaliação` : 'Ativos avaliados sem problemas',
    },
    { key: 'isolated', title: 'Isolados', value: d.devices.isolated, to: '/devices?isolation=isolated', hint: 'Confirmados pelo agente', tone: d.devices.isolated ? 'warning' : undefined },
  ]; // prettier-ignore

  return (
    <div className="dashboard-workspace">
      {/* The shift first: only what waits for someone, worst first, each opening its queue. What is clear is one line,
          so a quiet shift does not look like a wall of zeros. The size of the estate is a quieter strip below. */}
      <section aria-labelledby="dash-pending" className="dash-shift">
        <h2 id="dash-pending" className="dash-section-title">
          Resumo do turno
        </h2>
        {pending.length > 0 ? (
          <ul className="shift-list">
            {pending.map((x) => (
              <li key={x.key}>
                <Link className={`shift-item${x.tone ? ` tone-${x.tone}` : ''}`} to={x.to}>
                  <span className="shift-value">{formatNumber(x.value)}</span> <span className="shift-title">{x.title}</span>{' '}
                  <span className="shift-hint">{x.hint}</span>
                </Link>
              </li>
            ))}
          </ul>
        ) : (
          <p className="shift-clear">
            <Icon name="success" size={16} /> Nada aguardando ação neste momento.
          </p>
        )}
        {clear.length > 0 && pending.length > 0 ? <p className="muted small shift-clear-list">Em dia: {clear.join(' · ')}.</p> : null}
      </section>
      <section aria-labelledby="dash-estate">
        <h2 id="dash-estate" className="dash-section-title">
          Panorama
        </h2>
        <ul className="dash-context">
          {context.map((x) => (
            <li key={x.key}>
              <Link to={x.to} className={x.tone ? `tone-${x.tone}` : undefined} title={x.hint}>
                <strong>{formatNumber(x.value)}</strong> {x.title}
                {x.sub ? <span className="muted"> · {x.sub}</span> : null}
              </Link>
            </li>
          ))}
        </ul>
      </section>

      <div className="dash-grid">
        <Card
          title="Detecções abertas recentes"
          className="dash-recent"
          actions={
            <Link className="btn btn-small btn-secondary" to={`/alerts?${OPEN}`}>
              Abrir a fila
            </Link>
          }
        >
          {(d.alerts.recent ?? []).length === 0 ? (
            <p className="muted">Nenhuma detecção aberta.</p>
          ) : (
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Detecções recentes">
              <CardTable className="table table-dense table-spine">
                <caption className="sr-only">Detecções abertas recentes</caption>
                <thead>
                  <tr>
                    <th scope="col">Severidade</th>
                    <th scope="col">Detecção</th>
                    <th scope="col">Dispositivo</th>
                    <th scope="col">Status</th>
                    <th scope="col">Última ocorrência</th>
                  </tr>
                </thead>
                <tbody>
                  {(d.alerts.recent ?? []).map((a) => (
                    <tr key={a.id} className={`spine-${a.severity}`}>
                      <td>
                        <SeverityBadge severity={a.severity} />
                      </td>
                      <td className="cell-main">
                        <Link to={`/alerts?${OPEN}&det=${encodeURIComponent(a.id)}`}>{a.title || '(sem título)'}</Link>
                      </td>
                      <td>
                        <DeviceRef deviceId={a.device_id} hostname={a.hostname} deleted={a.device_deleted} fallback={shortId(a.device_id)} />
                      </td>
                      <td>
                        <AlertStatusBadge status={a.status} />
                      </td>
                      <td>
                        <Time value={a.last_seen} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
          )}
        </Card>

        <Card
          title={`Detecções por severidade · ${days.label.toLowerCase()}`}
          subtitle={d.alerts.trend ? `${formatNumber(trendTotal)} ${trendTotal === 1 ? 'detecção' : 'detecções'} no período; clique numa coluna para abrir a fila daquele intervalo` : undefined}
          className="dash-trend"
          actions={trendTotal > 0 ? <SeverityLegend /> : undefined}
        >
          {d.alerts.trend && trendTotal === 0 ? (
            <p className="muted">Nenhuma detecção no período.</p>
          ) : d.alerts.trend ? (
            <SeverityHistogramChart
              data={d.alerts.trend}
              onSelect={(b) => {
                const r = bucketRange(b, d.alerts.trend!.bucket);
                navigate(`/alerts?status=&range=custom&from=${encodeURIComponent(r.from)}&to=${encodeURIComponent(r.to)}`);
              }}
            />
          ) : (
            <p className="muted">Sem dados de tendência.</p>
          )}
        </Card>

        <Card title="Detecções abertas por severidade">
          <SeverityList counts={openBySev} />
        </Card>

        <Card title="Saúde dos dispositivos">
          <SegmentBar
            label="Saúde dos dispositivos ativos"
            segments={HEALTH_STATES.map((s: HealthState) => ({
              key: s,
              label: HEALTH_LABEL[s],
              value: health[s] ?? 0,
              className: `health-fill-${s}`,
              to: `/devices?health=${s}&state=active`,
            }))}
          />
          <p className="muted small">
            Por estado do registro:{' '}
            {Object.entries(d.devices.by_state ?? {}).map(([state, n], i) => (
              <span key={state}>
                {i ? ' · ' : ''}
                <Link to={`/devices?state=${encodeURIComponent(state)}`}>{label(DEVICE_STATE_LABEL, state)}</Link>{' '}
                {formatNumber(n)}
              </span>
            ))}
          </p>
        </Card>

        <Card title={`Técnicas MITRE ATT&CK mais vistas · ${days.label.toLowerCase()}`}>
          <BarList
            label="Técnicas MITRE mais vistas"
            empty="Nenhuma técnica MITRE nas detecções do período."
            items={(d.alerts.top_mitre ?? []).map((m) => ({
              key: m.technique,
              label: (
                <>
                  <span className="mono">{mitreCanonical(m.technique)}</span>
                  {mitreName(m.technique) ? <> <span className="muted">· {mitreName(m.technique)}</span></> : null}
                </>
              ),
              value: m.count,
              to: `/alerts?status=&mitre=${encodeURIComponent(m.technique)}&${range}`,
            }))}
          />
        </Card>

        <Card title="Dispositivos com mais detecções abertas">
          <BarList
            label="Dispositivos com mais detecções abertas"
            empty="Nenhum dispositivo com detecção aberta."
            items={(d.alerts.top_devices ?? []).map((t) => ({
              key: t.device_id,
              label: t.hostname || shortId(t.device_id),
              value: t.count,
              title: `Mais grave: ${label(SEVERITY_LABEL, t.max_severity)}`,
              className: `fill-${t.max_severity}`,
              to: `/alerts?${OPEN}&device_id=${encodeURIComponent(t.device_id)}`,
            }))}
          />
        </Card>

        <Card title="Ingestão nas últimas 24 horas">
          {d.ingest_error ? (
            <div className="state state-warning" role="status">
              Não foi possível consultar o data lake agora; a ingestão não está disponível. Os demais números do painel
              continuam válidos.
            </div>
          ) : (
            <BarList
              label="Linhas recebidas por fonte"
              empty="Nenhuma linha recebida nas últimas 24 horas."
              limit={INGEST_ROWS}
              items={ingest.map((f) => ({
                key: f.feed,
                label: FEED_LABEL[f.feed] ?? <span className="mono">{f.feed}</span>,
                title: f.feed,
                value: f.rows,
                to: auth.can('analyst') ? `/investigation?feed=${encodeURIComponent(f.feed)}` : undefined,
              }))}
            />
          )}
        </Card>


      </div>
    </div>
  );
}

export function DashboardPage() {
  usePageTitle('Visão geral');
  const [params, setParams] = useSearchParams();
  const days = DAYS.find((x) => String(x.value) === params.get('days')) ?? DAYS[1];
  const dashboard = useAsync((signal) => consoleApi.dashboard(days.value, signal), [days.value]);
  usePolling(dashboard.reload, REFRESH_MS);
  const updatedAt = useUpdatedAt(dashboard.loading, dashboard.data);

  return (
    <>
      <PageHeader
        title="Visão geral"
        subtitle="Pendências do turno, saúde dos dispositivos e cobertura de telemetria."
        meta={<UpdatedAt at={updatedAt} live />}
        actions={
          <>
            <label className="inline-field">
              <span title="Vale para os gráficos de tendência e para as técnicas MITRE; os indicadores mostram o estado de agora.">Período das tendências</span>
              <select
                value={days.value}
                onChange={(e) => setParams(e.target.value === '7' ? {} : { days: e.target.value }, { replace: true })}
              >
                {DAYS.map((x) => (
                  <option key={x.value} value={x.value}>
                    {x.label}
                  </option>
                ))}
              </select>
            </label>
            <Button icon="refresh" onClick={dashboard.reload}>
              Atualizar
            </Button>
          </>
        }
      />
      <Loadable state={dashboard} loadingText="Carregando o painel…" skeleton="kpis">
        {(d) => <Widgets d={d} days={days} />}
      </Loadable>
    </>
  );
}
