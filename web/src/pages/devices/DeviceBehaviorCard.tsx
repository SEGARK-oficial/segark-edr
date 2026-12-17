import { useState, type ReactNode } from 'react';
import {
  behaviorApi,
  type BehaviorChain,
  type BehaviorEngine,
  type BehaviorObservation,
  type BehaviorSeverity,
} from '../../api/behavior';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { roleHint } from '../../components/RoleGate';
import { Badge, Card, Field, KeyValue, Loadable, Mono, SeverityBadge, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatBytes, formatNumber } from '../../lib/format';
import { confidenceText } from '../../lib/labels';
import { mitreCanonical, mitreName, mitreTitle, tacticName } from '../../lib/mitre';

/**
 * Motor comportamental em modo sombra (agent contract docs/contratos/comportamental.md): the device's observations
 * with the rule, severity and confidence, ATT&CK and the chain step by step, the count per rule (the base of the
 * per-rule false-positive measurement) and the engine health (`<behavior/>`). An observation is never an alert:
 * nothing was done on the host and no detection, case or incident exists for it.
 */

export const SHADOW_NOTICE = 'Modo sombra: só observação.';

const MODE_LABEL: Record<string, string> = { off: 'Desligado', shadow: 'Sombra', alert: 'Alerta (reservado)' };
const SCOPE_LABEL: Record<string, string> = {
  process: 'processo',
  parent: 'processo pai',
  tree: 'árvore de processos',
  session: 'sessão',
  user: 'usuário',
  host: 'host',
};
const KIND_LABEL: Record<string, string> = {
  process_start: 'Processo iniciado',
  process_exit: 'Processo encerrado',
  image_load: 'Biblioteca carregada',
  driver_load: 'Driver/módulo carregado',
  file_create: 'Arquivo criado',
  file_write: 'Arquivo escrito',
  file_read: 'Arquivo lido',
  file_rename: 'Arquivo renomeado',
  file_delete: 'Arquivo apagado',
  file_chmod: 'Permissão alterada',
  net_connect: 'Conexão de rede',
  net_listen: 'Porta aberta',
  net_accept: 'Conexão aceita',
  dns_query: 'Consulta DNS',
  registry_create: 'Chave criada',
  registry_set: 'Valor gravado',
  registry_delete: 'Chave apagada',
  process_access: 'Acesso a processo',
  memory_write: 'Escrita na memória de outro processo',
  remote_thread: 'Thread remota',
  fd_redirect: 'Descritor redirecionado',
  auth: 'Autenticação',
  script: 'Script',
  signal: 'Sinal de outro motor',
  process_fork: 'Processo criado por fork',
  os_event: 'Evento do sistema',
  mount: 'Montagem',
  file_setattr: 'Dono ou data de arquivo alterados',
};
const DAYS = [1, 7, 30, 90];

/** The engine's `info` is the console's `informational` (the same badge as every other severity). */
function severityOf(s: BehaviorSeverity): string {
  return s === 'info' ? 'informational' : s || 'unknown';
}

/** The technique in ATT&CK v20.1 (an agent on v18.1 sends ids v19 revoked: the tooltip says which one). */
function Technique({ id: received }: { id: string }) {
  const id = mitreCanonical(received);
  const name = mitreName(id);
  return <span title={mitreTitle(id, id === received ? [] : [received])}>{name ? `${id} · ${name}` : id}</span>;
}

const PACK_SOURCE_LABEL: Record<string, string> = { builtin: 'Embutido no agente', channel: 'Canal de conteúdo assinado' };
/** The agent's `RESPONSE_REFUSALS` (response gate, `responseRefusedBy`). */
export const REFUSAL_LABEL: Record<string, string> = {
  unattributed: 'sem atribuição',
  not_alert: 'regra fora de alerta',
  not_permitted: 'sem permissão',
  latch_off: 'trava desligada',
  breaker_open: 'disjuntor aberto',
  rate_limited: 'teto por minuto',
  identity_unknown: 'identidade desconhecida',
  gone: 'processo já encerrado',
  reused: 'PID reaproveitado',
  critical: 'processo crítico',
  hash_unknown: 'sem hash',
  hash_unavailable: 'hash ilegível',
  hash_mismatch: 'hash diferente',
  no_executor: 'sem executor',
  executor_failed: 'executor falhou',
};

/** `code=n,…` (already validated by the platform) as readable text. */
function refusedBy(text?: string): string | null {
  if (!text) return null;
  return text
    .split(',')
    .map((p) => p.split('='))
    .filter((p) => p.length === 2)
    .map(([code, count]) => `${REFUSAL_LABEL[code] ?? code}: ${formatNumber(Number(count))}`)
    .join(' · ');
}

/** The v3 latch, dry-run and breaker in one line; null when the agent does not report the gate (older agent). */
function responseState(engine: BehaviorEngine): string | null {
  if (engine.responseLatch === undefined) return null;
  return [
    engine.responseLatch === 'on' ? 'Trava ligada' : 'Trava desligada',
    engine.responseDryRun === 'false' ? 'fora do dry-run' : 'dry-run (só registra)',
    engine.responseBreaker === 'open' ? 'disjuntor ABERTO' : 'disjuntor fechado',
  ].join(' · ');
}

export function EngineHealth({ engine, versions, sent }: { engine: BehaviorEngine | null; versions?: number[]; sent?: number }) {
  if (!engine || Object.keys(engine).length === 0) {
    return <p className="muted small">O agente ainda não informou o estado do motor comportamental (motor não configurado no sensor ou agente anterior).</p>;
  }
  const n = (v?: string) => (v === undefined ? null : formatNumber(Number(v)));
  const pair = (a?: string, b?: string) => (a === undefined ? null : `${n(a)} / ${n(b ?? '0')}`);
  const announced = versions?.length
    ? `${versions.join(', ')}${sent !== undefined ? ` (recebe a v${sent}${sent < 3 ? ', sem resposta' : ''})` : ''}`
    : null;
  return (
    <KeyValue
      items={[
        ['Modo efetivo', engine.mode ? MODE_LABEL[engine.mode] ?? engine.mode : null],
        ['Modo da política', engine.policyMode ? MODE_LABEL[engine.policyMode] ?? engine.policyMode : null],
        ['Pacote de regras', engine.pack ? <Mono>{engine.pack}</Mono> : null],
        // pesos medidos das marcas (weights.json do pacote): sem tabela, a linha nem aparece
        ...(engine.packWeights ? ([['Pesos das marcas', <Mono key="w">{engine.packWeights}</Mono>]] as [string, ReactNode][]) : []),
        ['Regras carregadas / desligadas', engine.rulesLoaded !== undefined ? `${n(engine.rulesLoaded)} / ${n(engine.rulesDisabled ?? '0')}` : null],
        ['Ids desligados que o pacote não tem', n(engine.rulesDisabledUnknown)],
        ['Observações emitidas / descartadas (teto 60/min)', engine.observations !== undefined ? `${n(engine.observations)} / ${n(engine.observationsDropped ?? '0')}` : null],
        ['Detecções suprimidas pela regra', n(engine.detectionsSuppressed)],
        ['Eventos avaliados / descartados (fila cheia)', engine.eventsEvaluated !== undefined ? `${n(engine.eventsEvaluated)} / ${n(engine.eventsDroppedQueue ?? '0')}` : null],
        ['Memória em uso / orçamento', engine.bytesInUse !== undefined ? `${formatBytes(Number(engine.bytesInUse))} / ${formatBytes(Number(engine.memoryBudgetBytes ?? 0))}` : null],
        ['Falhas contidas do motor', n(engine.engineFailures)],
        ['Políticas recusadas', n(engine.policyRefused)],
        ['Política aplicada', engine.policyRev ? <Mono>{`${engine.policyRev} (seq ${engine.policySeq ?? '?'})`}</Mono> : null],
        ['Versão da política aplicada', engine.policyVersion && engine.policyVersion !== '0' ? `v${engine.policyVersion}` : null],
        ['Versões que o agente lê', announced],
        ['Regras em alerta / com modo noutra versão', pair(engine.rulesAlert, engine.rulesOverrideStale)],
        ['Alertas emitidos / descartados (teto por minuto)', pair(engine.alerts, engine.alertsDropped)],
        [
          'Origem do pacote',
          engine.packSource
            ? `${PACK_SOURCE_LABEL[engine.packSource] ?? engine.packSource}${engine.packSource === 'channel' && engine.packSequence ? ` (sequência ${n(engine.packSequence)})` : ''}`
            : null,
        ],
        [
          'Trocas do pacote / recusados / recaídas',
          engine.packSwaps !== undefined ? `${n(engine.packSwaps)} / ${n(engine.packRefused ?? '0')} / ${n(engine.packFallbacks ?? '0')}` : null,
        ],
        ['Último erro do canal de regras', engine.packError ? <Mono>{engine.packError}</Mono> : null],
        ['Resposta do motor', responseState(engine)],
        ['Regras com permissão de resposta / teto por minuto', pair(engine.responseRulesPermitted, engine.responseMaxPerMin)],
        [
          'Ações propostas / recusadas / em dry-run / executadas',
          engine.responseProposed !== undefined
            ? [engine.responseProposed, engine.responseRefused, engine.responseDryRunActions, engine.responseExecuted].map((v) => n(v ?? '0')).join(' / ')
            : null,
        ],
        ['Recusas da resposta por motivo', refusedBy(engine.responseRefusedBy)],
        ['Vezes que o disjuntor abriu', n(engine.responseBreakerTrips)],
        ['Eventos das fontes ETW filtrados / perdidos', pair(engine.sourceEventsFiltered, engine.sourceEventsDropped)],
      ]}
    />
  );
}

/** Milliseconds since the epoch of the agent's `rfc3339_ns` (UTC, 9 fractional digits); null when it is not one. */
export function stepMillis(ts: string): number | null {
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(ts);
  if (!m) return null;
  const base = Date.parse(`${m[1]}Z`);
  return Number.isNaN(base) ? null : base + Number(`0.${m[2] ?? '0'}`) * 1000;
}

/** The time between two chain steps: `250 ms`, `1,2 s`, `3 min 5 s`, `2 h 10 min`. */
export function elapsed(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toLocaleString('pt-BR', { maximumFractionDigits: 1 })} s`;
  const s = Math.round(ms / 1000);
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

/** The explainable chain step by step: what happened, when (and how long after the first step), how many events. */
export function ChainSteps({ chain, rejected }: { chain: BehaviorChain | null; rejected: string }) {
  if (!chain) {
    return (
      <p className="muted small">
        {rejected ? `Cadeia descartada pela plataforma (${rejected}); a observação foi guardada sem ela.` : 'Sem cadeia.'}
      </p>
    );
  }
  const first = chain.steps.length ? stepMillis(chain.steps[0].ts) : null;
  const last = chain.steps.length ? stepMillis(chain.steps[chain.steps.length - 1].ts) : null;
  const events = chain.steps.reduce((n, s) => n + (s.count || 0), 0);
  return (
    <>
      <p className="muted small">
        {formatNumber(chain.steps.length)} passos · {formatNumber(events)} eventos
        {first !== null && last !== null ? ` · ${elapsed(last - first)} do primeiro ao último` : ''}
      </p>
      <ol aria-label="Cadeia passo a passo">
        {chain.steps.map((s, i) => (
          <li key={s.n}>
            <strong>{KIND_LABEL[s.kind] ?? s.kind}</strong> <span className="muted small">({s.step})</span>{' '}
            <span className="muted small">{s.ts}</span>
            {i > 0 && first !== null && stepMillis(s.ts) !== null ? (
              <span className="muted small" title="Tempo desde o primeiro passo">
                {' '}
                (+{elapsed((stepMillis(s.ts) as number) - first)})
              </span>
            ) : null}
            {s.pid ? <span className="muted small"> · PID {s.pid}</span> : null}
            {s.count > 1 ? <span className="muted small"> · {formatNumber(s.count)} eventos</span> : null}
            {s.truncated ? <> <Badge tone="warning">cortado</Badge></> : null}
            {s.evidence && Object.keys(s.evidence).length ? (
              <div className="cell-sub">
                {Object.entries(s.evidence).map(([k, v]) => (
                  <div key={k}>
                    {k}: <Mono>{String(v)}</Mono>
                  </div>
                ))}
              </div>
            ) : null}
          </li>
        ))}
      </ol>
      {chain.truncated ? (
        <p className="muted small">
          A cadeia foi cortada pelo agente ({formatNumber(chain.steps_total)} passos no total; tetos de 16 passos e 8 KiB).
        </p>
      ) : null}
    </>
  );
}

function ObservationRow({ o }: { o: BehaviorObservation }) {
  return (
    <tr>
      <td>
        <Time value={o.observed_at} />
      </td>
      <td className="cell-main">
        <Mono>{o.rule_id || '—'}</Mono>
        {o.rule_version ? <span className="muted small"> v{o.rule_version}</span> : null}
        <div>{o.rule_title}</div>
        {o.path ? <div className="cell-sub mono">{o.path}</div> : null}
      </td>
      <td>
        <SeverityBadge severity={severityOf(o.severity)} />
        <div className="cell-sub">confiança {confidenceText(o.confidence)}</div>
      </td>
      <td>
        {o.mitre.length ? o.mitre.map((t) => <div key={t}><Technique id={t} /></div>) : '—'}
        {o.mitre_tactics.length ? (
          <div className="cell-sub">
            {o.mitre_tactics.map((t, i) => (
              <span key={t} title={tacticName(t) ?? undefined}>
                {i ? ', ' : ''}
                {t}
              </span>
            ))}
          </div>
        ) : null}
      </td>
      <td>
        <details>
          <summary>
            {o.chain ? `${formatNumber(o.chain.steps.length)} passos` : 'cadeia'}
            {o.scope ? ` · por ${SCOPE_LABEL[o.scope] ?? o.scope}` : ''}
          </summary>
          <ChainSteps chain={o.chain} rejected={o.chain_rejected} />
          <div className="cell-sub mono">{o.detection_id}</div>
        </details>
      </td>
    </tr>
  );
}

export function DeviceBehaviorCard({ deviceId }: { deviceId: string }) {
  const auth = useAuth();
  const allowed = auth.can('analyst');
  const [days, setDays] = useState(7);
  const [rule, setRule] = useState('');
  const page = useAsync((signal) => behaviorApi.device(deviceId, { days, rule_id: rule || undefined, limit: 50 }, signal), [deviceId, days, rule], {
    enabled: allowed,
  });
  if (!allowed) {
    return (
      <Card title="Motor comportamental (modo sombra)">
        <p className="muted">{roleHint('analyst')}</p>
      </Card>
    );
  }
  return (
    <Card
      title="Motor comportamental (modo sombra)"
      actions={
        <Field label="Período das observações">
          <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {DAYS.map((d) => (
              <option key={d} value={d}>
                {d === 1 ? 'Último dia' : `Últimos ${d} dias`}
              </option>
            ))}
          </select>
        </Field>
      }
    >
      <p className="state state-info" role="note">
        {SHADOW_NOTICE} Nada foi feito no host e nenhuma detecção, caso ou incidente foi aberto: as observações servem
        para medir o falso positivo de cada regra antes de qualquer alerta.
      </p>
      <Loadable state={page} skeleton="table">
        {(d) => (
          <>
            <EngineHealth engine={d.engine} versions={d.policy_versions} sent={d.policy_version_sent} />
            {!d.available ? (
              <p className="state state-warning" role="status">
                O Data Lake está indisponível agora; as observações aparecem quando ele voltar.
              </p>
            ) : null}
            {d.counts.length ? (
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption>Observações por regra no período</caption>
                  <thead>
                    <tr>
                      <th scope="col">Regra</th>
                      <th scope="col">Gravidade</th>
                      <th scope="col">Observações</th>
                      <th scope="col">Última</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.counts.map((c) => (
                      <tr key={c.rule_id}>
                        <td className="cell-main">
                          <button type="button" className="btn btn-link" onClick={() => setRule(rule === c.rule_id ? '' : c.rule_id)} aria-pressed={rule === c.rule_id}>
                            <Mono>{c.rule_id}</Mono>
                          </button>
                          <div className="cell-sub">{c.rule_title}</div>
                        </td>
                        <td>
                          <SeverityBadge severity={severityOf(c.severity)} />
                        </td>
                        <td>{formatNumber(c.observations)}</td>
                        <td>
                          <Time value={c.last_seen} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
              </div>
            ) : null}
            {d.items.length === 0 ? (
              <p className="muted">Nenhuma observação do motor comportamental no período.</p>
            ) : (
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Observações do motor comportamental</caption>
                  <thead>
                    <tr>
                      <th scope="col">Quando</th>
                      <th scope="col">Regra</th>
                      <th scope="col">Gravidade e confiança</th>
                      <th scope="col">ATT&amp;CK</th>
                      <th scope="col">Cadeia</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((o) => (
                      <ObservationRow key={`${o.device_id}:${o.detection_id || o.event_id}`} o={o} />
                    ))}
                  </tbody>
                </CardTable>
              </div>
            )}
          </>
        )}
      </Loadable>
    </Card>
  );
}
