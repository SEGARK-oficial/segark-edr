import type { ReactNode } from 'react';
import { Link } from 'react-router';
import {
  TARGET_LABEL,
  fleetApi,
  fleetDevicesHref,
  type FleetCounts,
  type FleetRing,
  type FleetState,
  type FleetTarget,
  type FleetUpdates,
} from '../../api/fleet';
import { CHANNEL_LABEL } from '../../api/install';
import { RING_BLOCKER_LABEL, RING_NOTE_LABEL } from '../../api/updates';
import { useAuth } from '../../auth/AuthContext';
import { Icon } from '../../components/icons';
import { Badge, Breadcrumbs, IconButton, Loadable, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatNumber, plural } from '../../lib/format';
import './fleetUpdates.css';

/**
 * Endpoints › Atualizações: is the fleet where its rings say it should be, and if not, what is holding it?
 *
 * One block per release ring, one row per platform. Each row keeps apart what the ring offers, what the endpoints
 * report and who is not reporting at all. Every count opens the device list holding exactly the hosts it counted
 * (same ring, same release target, active hosts, the same state): a number and its list never disagree. Choosing
 * builds, rings and gates stays in Plataforma: this page is for operating the fleet, not the catalog.
 */

const SEGMENTS: { key: FleetState | 'failing'; label: [string, string]; className: string }[] = [
  { key: 'current', label: ['na versão oferecida', 'na versão oferecida'], className: 'seg-current' },
  { key: 'outdated', label: ['atrás', 'atrás'], className: 'seg-outdated' },
  { key: 'failing', label: ['com falha', 'com falha'], className: 'seg-failing' },
  { key: 'ahead', label: ['à frente', 'à frente'], className: 'seg-ahead' },
  { key: 'unknown', label: ['sem versão informada', 'sem versão informada'], className: 'seg-unknown' },
];

/** The bar's segments: `failing` is taken out of `outdated` so the two never count a host twice. */
export function segments(c: FleetCounts): Record<FleetState | 'failing', number> {
  const failing = Math.min(c.failing, c.states.outdated);
  return { current: c.states.current, outdated: c.states.outdated - failing, failing, ahead: c.states.ahead, unknown: c.states.unknown };
}

/**
 * The hosts on exactly the offered version, among those that reported one (ahead of it is not "on it": it is a ring
 * that went back). Null with nothing to judge. The universe is always said next to the rate.
 */
export function convergence(c: FleetCounts): { pct: number; on: number; of: number } | null {
  const of = c.states.current + c.states.outdated + c.states.ahead;
  return of === 0 ? null : { pct: Math.round((100 * c.states.current) / of), on: c.states.current, of };
}

/** Hosts without a reported version split by why: the ring offers none for them, or the agent has not said yet. */
export function unknownSplit(data: FleetUpdates): { noOffer: number; unreported: number } {
  let noOffer = 0;
  for (const ring of data.rings) for (const t of ring.targets) if (!t.release) noOffer += t.states.unknown;
  return { noOffer, unreported: Math.max(0, data.totals.states.unknown - noOffer) };
}

function Bar({ counts, label }: { counts: FleetCounts; label: string }) {
  const seg = segments(counts);
  const pct = convergence(counts);
  return (
    <div
      className="fu-bar"
      role="img"
      aria-label={`${label}: ${SEGMENTS.filter((s) => seg[s.key] > 0)
        .map((s) => `${formatNumber(seg[s.key])} ${s.label[seg[s.key] === 1 ? 0 : 1]}`)
        .join(', ') || 'nenhum dispositivo'}${pct === null ? '' : ` (${pct.pct}% dos que informaram a versão estão na oferecida)`}`}
    >
      {counts.devices === 0 ? <span className="seg-empty" style={{ flexGrow: 1 }} /> : null}
      {SEGMENTS.map((s) => (seg[s.key] > 0 ? <span key={s.key} className={s.className} style={{ flexGrow: seg[s.key] }} /> : null))}
    </div>
  );
}

function Count({ n, text, to, tone }: { n: number; text: string; to: string; tone: string }) {
  if (n === 0) return null;
  return (
    <Link className={`fu-count ${tone}`} to={to}>
      <strong>{formatNumber(n)}</strong> {text}
    </Link>
  );
}

const NO_OFFER: Record<string, string> = {
  awaiting_base: 'o anel é novo e recebe a versão do anel anterior quando ele passar no portão',
  pinned_missing: 'a versão em que o anel estava fixado não existe mais',
};

function held(t: FleetTarget): ReactNode {
  if (!t.release) {
    const why = t.notes.find((n) => n === 'awaiting_base' || n === 'pinned_missing');
    return (
      <span className="fu-held is-blocked">
        <Icon name="warning" size={14} /> Sem versão oferecida{why ? `: ${NO_OFFER[why] ?? RING_NOTE_LABEL[why] ?? why}` : ''}
      </span>
    );
  }
  const gate = t.held;
  if (gate) {
    const blockers = gate.blockers.map((b) => RING_BLOCKER_LABEL[b] ?? b);
    const soak =
      gate.blockers.includes('soaking') && gate.soak_hours > 0
        ? ` (${formatNumber(Math.floor(gate.elapsed_hours))} h de ${formatNumber(gate.soak_hours)} h)`
        : '';
    return (
      <span className={`fu-held ${gate.passed ? 'is-ready' : 'is-waiting'}`}>
        <Icon name={gate.passed ? 'success' : 'clock'} size={14} />{' '}
        {gate.passed ? (
          <>
            <strong>{gate.candidate.version}</strong> pronta para promover: portão do anel {gate.source} aprovado
          </>
        ) : (
          <>
            <strong>{gate.candidate.version}</strong> aguarda no anel {gate.source}: {blockers.join(', ') || 'portão não aprovado'}
            {soak}
            {gate.hosts !== null ? ` · ${formatNumber(gate.healthy ?? 0)} de ${formatNumber(gate.hosts)} dispositivos saudáveis no anel ${gate.source}` : ''}
          </>
        )}
      </span>
    );
  }
  if (t.pinned) {
    return (
      <span className="fu-held is-pinned">
        <Icon name="lock" size={14} /> Anel fixado nesta versão: a progressão não o move
        {t.downgrade_until ? (
          <>
            {' '}
            · downgrade autorizado até <Time value={t.downgrade_until} />
          </>
        ) : null}
      </span>
    );
  }
  return (
    <span className="fu-held is-clear">
      <Icon name="success" size={14} /> Nada pendente para este anel
    </span>
  );
}

function TargetRow({ ring, t }: { ring: FleetRing; t: FleetTarget }) {
  const seg = segments(t);
  const where = { ring: ring.name, target: t.target };
  const name = TARGET_LABEL[t.target] ?? t.target;
  const deferred = t.deferred.window + t.deferred.scheduled + t.deferred.paused;
  return (
    <div className="fu-target" role="group" aria-label={`${name} no anel ${ring.name}`}>
      <div className="fu-offer">
        <span className="fu-platform">
          <Icon name={t.os === 'windows' ? 'devices' : 'terminal'} size={14} /> {name}
        </span>
        {t.release ? (
          <span className="fu-version">
            <strong>{t.release.version}</strong>{' '}
            {t.release.channel !== 'stable' ? <Badge tone="info">{CHANNEL_LABEL[t.release.channel] ?? t.release.channel}</Badge> : null}{' '}
            {t.pinned ? <Badge tone="info">fixada</Badge> : null}
            <span className="fu-since">
              oferecida desde <Time value={t.since} />
            </span>
          </span>
        ) : (
          <span className="fu-version">
            <Badge tone="warning">sem versão</Badge>
          </span>
        )}
      </div>
      <div className="fu-progress">
        <Bar counts={t} label={`${name} no anel ${ring.name}`} />
        <div className="fu-counts">
          {t.devices === 0 ? <span className="muted">Nenhum dispositivo desta plataforma neste anel.</span> : null}
          <Count n={seg.current} text="na versão oferecida" to={fleetDevicesHref({ ...where, update: 'current' })} tone="tone-current" />
          <Count n={seg.outdated} text="atrás" to={fleetDevicesHref({ ...where, update: 'outdated' })} tone="tone-outdated" />
          <Count n={seg.failing} text="com falha" to={fleetDevicesHref({ ...where, update: 'failing' })} tone="tone-failing" />
          <Count n={seg.ahead} text="à frente" to={fleetDevicesHref({ ...where, update: 'ahead' })} tone="tone-ahead" />
          <Count
            n={seg.unknown}
            text={t.release ? 'sem versão informada' : 'sem versão oferecida pelo anel'}
            to={fleetDevicesHref({ ...where, update: 'unknown' })}
            tone="tone-unknown"
          />
        </div>
        {t.devices > 0 ? (
          <ul className="fu-facts">
            {t.staged > 0 ? (
              <li title="A versão nova já foi baixada e aguarda a instalação (ou o reinício do serviço)">
                {plural(t.staged, 'com a versão baixada, aguardando instalar', 'com a versão baixada, aguardando instalar')}
              </li>
            ) : null}
            {deferred > 0 ? (
              <li title="O agente adiou a atualização do produto na última verificação">
                {formatNumber(deferred)} adiando:{' '}
                {[
                  t.deferred.window ? `${formatNumber(t.deferred.window)} pela janela local` : '',
                  t.deferred.scheduled ? `${formatNumber(t.deferred.scheduled)} fora da agenda` : '',
                  t.deferred.paused ? `${formatNumber(t.deferred.paused)} em pausa` : '',
                ]
                  .filter(Boolean)
                  .join(', ')}
              </li>
            ) : null}
            {t.silent > 0 ? (
              <li title="Fora da janela de presença: as contagens acima usam o último estado que esses agentes informaram">
                <Link to={fleetDevicesHref({ ...where, online: 'false' })}>{plural(t.silent, 'sem contato com o agente', 'sem contato com o agente')}</Link>{' '}
                (também nas contagens acima, pelo último estado informado)
              </li>
            ) : null}
            {t.not_following > 0 ? (
              <li title="Agente anterior ao contrato de anéis: lê o catálogo do anel padrão, não o deste anel">
                {plural(t.not_following, 'com agente antigo segue', 'com agente antigo seguem')} o catálogo padrão
              </li>
            ) : null}
            <li className="fu-modes" title="Como os dispositivos estão configurados para atualizar (política de atualização)">
              Política: {formatNumber(t.modes.auto)} automática · {formatNumber(t.modes.scheduled)} com agenda · {formatNumber(t.modes.paused)}{' '}
              pausada
              {t.modes.unreported ? ` · ${formatNumber(t.modes.unreported)} não informam` : ''}
            </li>
          </ul>
        ) : null}
      </div>
      <div className="fu-holding">{held(t)}</div>
    </div>
  );
}

function RingBlock({ ring }: { ring: FleetRing }) {
  const pct = convergence(ring);
  return (
    <section className="fu-ring" aria-label={`Anel ${ring.name}`}>
      <header className="fu-ring-head">
        <div className="fu-ring-title">
          <span className="fu-ring-order" aria-hidden="true">
            {ring.position + 1}
          </span>
          <h2>
            <span className="fu-ring-name">{ring.name}</span>
          </h2>
          {ring.is_default ? (
            <Badge tone="neutral" title="Dispositivos e grupos sem anel atribuído ficam neste">
              padrão
            </Badge>
          ) : null}
          <span className="fu-ring-devices">
            <Link to={fleetDevicesHref({ ring: ring.name })}>{plural(ring.devices, 'dispositivo', 'dispositivos')}</Link>
            {pct !== null ? ` · ${formatNumber(pct.on)} de ${formatNumber(pct.of)} que informaram a versão estão na oferecida` : ''}
          </span>
        </div>
        <p className="fu-ring-meta">
          {ring.description ? `${ring.description} · ` : ''}
          {ring.groups.length > 0 ? (
            <>
              Grupos:{' '}
              {ring.groups.map((g) => (
                <span key={g} className="fu-group">
                  {g}
                </span>
              ))}
            </>
          ) : ring.is_default ? (
            'Todos os grupos sem anel próprio'
          ) : (
            'Nenhum grupo atribuído (só dispositivos escolhidos um a um)'
          )}
        </p>
      </header>
      {ring.targets.length === 0 ? (
        <p className="muted fu-ring-empty">Este anel não oferece versão nem tem dispositivos seus.</p>
      ) : (
        ring.targets.map((t) => <TargetRow key={t.target} ring={ring} t={t} />)
      )}
    </section>
  );
}

function Summary({ data }: { data: FleetUpdates }) {
  const t = data.totals;
  const seg = segments(t);
  const pct = convergence(t);
  const split = unknownSplit(data);
  const unknownHint = [
    split.unreported ? `${formatNumber(split.unreported)} sem o agente informar` : '',
    split.noOffer ? `${formatNumber(split.noOffer)} em anel sem versão oferecida` : '',
  ]
    .filter(Boolean)
    .join(' · ');
  // One tile per state of the bar, each opening exactly the hosts it counts (the tiles add up to the active fleet).
  const tiles: { key: string; title: string; value: number; to: string; tone: string; hint: string }[] = [
    { key: 'current', title: 'Na versão oferecida', value: seg.current, to: fleetDevicesHref({ update: 'current' }), tone: 'tone-current', hint: 'a versão que o anel de cada um oferece' },
    { key: 'ahead', title: 'À frente da oferecida', value: seg.ahead, to: fleetDevicesHref({ update: 'ahead' }), tone: 'tone-ahead', hint: 'o anel voltou para uma versão anterior' },
    { key: 'outdated', title: 'Atrás da oferecida', value: seg.outdated, to: fleetDevicesHref({ update: 'outdated' }), tone: 'tone-outdated', hint: 'verificação de atualização sem falha' },
    { key: 'failing', title: 'Atualização falhando', value: seg.failing, to: fleetDevicesHref({ update: 'failing' }), tone: 'tone-failing', hint: 'sem verificar, sem catálogo há 72 h ou falhando' },
    { key: 'unknown', title: 'Sem versão informada', value: seg.unknown, to: fleetDevicesHref({ update: 'unknown' }), tone: 'tone-unknown', hint: unknownHint || 'nenhum' },
  ].filter((x) => x.value > 0 || x.key === 'current' || x.key === 'outdated'); // prettier-ignore
  return (
    <div className="fu-summary">
      <div className="fu-summary-main">
        <span className="fu-summary-value">{formatNumber(seg.current)}</span>
        <span className="fu-summary-title">
          {seg.current === 1 ? 'dispositivo na versão oferecida' : 'dispositivos na versão oferecida'}
        </span>
        <Bar counts={t} label="Frota inteira" />
        <span className="fu-summary-sub">
          {pct === null
            ? 'Nenhum dispositivo informou a versão.'
            : `${pct.pct}% dos ${formatNumber(pct.of)} que informaram a versão`}{' '}
          · {plural(t.devices, 'dispositivo ativo', 'dispositivos ativos')} em {plural(data.rings.length, 'anel', 'anéis')}
        </span>
      </div>
      <ul className="fu-tiles" aria-label="Dispositivos por estado de atualização">
        {tiles.map((x) => (
          <li key={x.key}>
            <Link className={`fu-tile ${x.tone}`} to={x.to}>
              <span className="fu-tile-value">{formatNumber(x.value)}</span> <span className="fu-tile-title">{x.title}</span>{' '}
              <span className="fu-tile-hint">{x.hint}</span>
            </Link>
          </li>
        ))}
      </ul>
      <Link className="fu-tile fu-comm tone-silent" to={fleetDevicesHref({ online: 'false' })}>
        <span className="fu-tile-value">{formatNumber(t.silent)}</span> <span className="fu-tile-title">Sem contato com o agente</span>{' '}
        <span className="fu-tile-hint">Estado de comunicação: também contados ao lado, pelo último estado que informaram.</span>
      </Link>
    </div>
  );
}

export function FleetUpdatesPage() {
  usePageTitle('Atualizações');
  const auth = useAuth();
  const state = useAsync((signal) => fleetApi.get(signal), []);
  return (
    <>
      <Breadcrumbs items={[{ label: 'Endpoints' }, { label: 'Atualizações' }]} />
      <PageHeader
        title="Atualizações"
        meta={<span>Versões instaladas e pendências por anel.</span>}
        actions={
          <>
            {auth.isPlatformAdmin ? (
              <Link className="btn" to="/platform?section=versions">
                Anéis e versões
              </Link>
            ) : null}
            <IconButton icon="refresh" label="Atualizar" onClick={state.reload} />
          </>
        }
      />
      <Loadable state={state} loadingText="Lendo o estado da frota…" skeleton="page">
        {(data) => (
          <div className="fu">
            <Summary data={data} />
            <p className="fu-legend">
              <span className="fu-dot seg-current" /> na versão oferecida <span className="fu-dot seg-outdated" /> atrás{' '}
              <span className="fu-dot seg-failing" /> atualização falhando <span className="fu-dot seg-ahead" /> à frente{' '}
              <span className="fu-dot seg-unknown" /> sem versão informada
              <span className="fu-legend-time">
                Lido <Time value={data.generated_at} /> · os anéis recebem a versão em ordem, cada um depois do portão do anterior
              </span>
            </p>
            {data.rings.map((ring) => (
              <RingBlock key={ring.name} ring={ring} />
            ))}
          </div>
        )}
      </Loadable>
    </>
  );
}
