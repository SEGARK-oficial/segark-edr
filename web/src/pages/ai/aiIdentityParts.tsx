import type { Evidence, Health, IdentityRow, PathStep, StateCode } from '../../api/aiIdentity';
import { Icon } from '../../components/icons';
import { Badge, Mono, Time } from '../../components/ui';
import {
  CONFIDENCE_LABEL,
  CONSENT_LABEL,
  GRANT_LABEL,
  HEALTH_CLASS,
  HEALTH_ICON,
  HEALTH_LABEL,
  ownerState,
  sourceStatusLabel,
  statePresentation,
} from './aiIdentityLabels';

/** Pieces shared by the identities tab, the connectors tab and the detail (fase 3B). */

/** The connector's health in words with an icon (the colour only repeats it). */
export function HealthText({ health }: { health: Pick<Health, 'status'> }) {
  return (
    <span className={`aiid-health ${HEALTH_CLASS[health.status]}`}>
      <Icon name={HEALTH_ICON[health.status]} size={14} /> {HEALTH_LABEL[health.status]}
    </span>
  );
}

/** One governance state: a badge only when it calls for action; otherwise icon and text, or text. */
export function StateMark({ code, detail }: { code: StateCode; detail: string | null }) {
  const p = statePresentation(code, detail);
  const sub = p.sub ? <span className="aiid-state-sub">{p.sub}</span> : null;
  if (p.tone) {
    return (
      <span className="aiid-state">
        <Badge tone={p.tone}>{p.text}</Badge>
        {sub}
      </span>
    );
  }
  return (
    <span className="aiid-state">
      <span className={p.icon ? 'aiid-state-text aiid-state-quiet' : 'aiid-state-text'}>
        {p.icon ? <Icon name={p.icon} size={12} /> : null} {p.text}
      </span>
      {sub}
    </span>
  );
}

export function StateList({ states }: { states: { code: StateCode; detail: string | null }[] }) {
  if (states.length === 0) return <span className="muted">Nenhum estado de atenção</span>;
  return (
    <ul className="aiid-states" aria-label="Estados">
      {states.map((s) => (
        <li key={`${s.code}:${s.detail ?? ''}`}>
          <StateMark code={s.code} detail={s.detail} />
        </li>
      ))}
    </ul>
  );
}

/** The 1–5 risk: a badge from 4 up (what calls for action), text below; the confidence apart. */
export function RiskScore({ score, confidence, long }: { score: number; confidence: 'high' | 'reduced'; long?: boolean }) {
  const text = `Risco ${score} de 5`;
  return (
    <span className="aiid-risk">
      {score >= 4 ? <Badge tone="danger">{text}</Badge> : <span>{text}</span>}
      {confidence === 'reduced' ? (
        <span className="aiid-risk-conf">
          <Icon name="info" size={12} /> confiança reduzida
          {long ? ': há cobertura insuficiente ou autoridade desconhecida' : null}
        </span>
      ) : long ? (
        <span className="aiid-risk-conf">confiança alta</span>
      ) : null}
    </span>
  );
}

/** Last use: a date, or "never seen" when the usage source was read in full, or "no source" when it was not. */
export function LastUsed({ row }: { row: Pick<IdentityRow, 'last_used_at' | 'usage_source'> }) {
  if (row.last_used_at) return <Time value={row.last_used_at} />;
  if (row.usage_source.status === 'complete') {
    return (
      <>
        Nunca visto
        {row.usage_source.observed_at ? (
          <div className="cell-sub">
            fonte lida em <Time value={row.usage_source.observed_at} />
          </div>
        ) : null}
      </>
    );
  }
  return (
    <span className="aiid-nosource">
      <Icon name="warning" size={12} /> Sem fonte de uso
      <span className="cell-sub">fonte {sourceStatusLabel(row.usage_source.status)}</span>
    </span>
  );
}

export function OwnersText({ owners }: { owners: { name: string; active: boolean | null }[] }) {
  if (owners.length === 0) return <span className="aiid-warn-text">Sem responsável</span>;
  return (
    <ul className="aiid-owners">
      {owners.map((o, i) => (
        <li key={`${o.name}:${i}`}>
          {o.name}
          {o.active === true ? null : <span className={o.active === false ? 'aiid-warn-text' : 'muted'}> ({ownerState(o.active)})</span>}
        </li>
      ))}
    </ul>
  );
}

/** Where a relation comes from, how fresh and how much it can be trusted. */
export function EvidenceText({ evidence }: { evidence: Evidence | null | undefined }) {
  if (!evidence) return null;
  return (
    <span className="aiid-evidence">
      {evidence.source ? (
        <>
          Fonte <Mono>{evidence.source}</Mono>
        </>
      ) : (
        'Fonte não informada'
      )}
      {evidence.observed_at ? (
        <>
          {' · lida em '}
          <Time value={evidence.observed_at} />
        </>
      ) : null}
      {evidence.source_status && evidence.source_status !== 'complete' ? ` · ${sourceStatusLabel(evidence.source_status)}` : null}
      {' · confiança '}
      {CONFIDENCE_LABEL[evidence.confidence] ?? evidence.confidence}
    </span>
  );
}

function stepText(s: PathStep): { kind: string; text: string; mono?: string } {
  switch (s.kind) {
    case 'agent':
      return { kind: 'Agente', text: s.name };
    case 'principal':
      return { kind: 'Identidade', text: s.name, mono: s.app_id ? `App ID ${s.app_id}` : undefined };
    case 'grant':
      return {
        kind: 'Concessão',
        text: `${GRANT_LABEL[s.grant]}${s.consent_type ? `, ${CONSENT_LABEL[s.consent_type] ?? s.consent_type}` : ''}${s.on_behalf_of ? ` (${s.on_behalf_of})` : ''}`,
      };
    case 'resource':
      return { kind: 'Recurso e permissão', text: `${s.name} / ${s.permission}` };
  }
}

/** The grant path, read left to right: agent → identity → grant → resource and permission. */
export function GrantPath({ path, label = 'Caminho de concessão' }: { path: PathStep[]; label?: string }) {
  if (path.length === 0) return null;
  return (
    <ol className="aiid-path" aria-label={label}>
      {path.map((s, i) => {
        const t = stepText(s);
        return (
          <li key={i} className={`aiid-step aiid-step-${s.kind}`}>
            {i > 0 ? (
              <span className="aiid-step-arrow" aria-hidden="true">
                →
              </span>
            ) : null}
            <span className="aiid-step-kind">{t.kind}</span> <span className="aiid-step-text">{t.text}</span>
            {t.mono ? (
              <span className="aiid-step-sub">
                <Mono>{t.mono}</Mono>
              </span>
            ) : null}
          </li>
        );
      })}
    </ol>
  );
}
