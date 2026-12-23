import { useId, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useParams } from 'react-router';
import { CoordinatedResponseLink } from './ContainInstance';
import {
  aiIdentityApi,
  type ApprovalStatus,
  type DetailState,
  type IdentityDetail,
  type PathStatus,
  type ReachContext,
  type SubjectKind,
} from '../../api/aiIdentity';
import { ConfirmButton } from '../../components/ConfirmButton';
import { DeviceRef } from '../../components/DeviceRef';
import { Icon } from '../../components/icons';
import { roleHint } from '../../components/RoleGate';
import { Button, Card, Field, InlineError, KeyValue, Loadable, Mono, PageHeader, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { plural } from '../../lib/format';
import { aiHref, identityHref } from '../../lib/routes';
import {
  ABSENCE_OF_USE,
  APPROVAL_LABEL,
  BASIS_LABEL,
  CONDITION_ICON,
  CONDITION_LABEL,
  CONSENT_LABEL,
  DATE_FACTS,
  FACT_LABEL,
  GRANT_LABEL,
  INHERITED_AUTH_LABEL,
  KIND_LABEL,
  LINK_RULE,
  MONO_FACTS,
  OWNER_KIND_LABEL,
  PATH_STATUS_ICON,
  PATH_STATUS_LABEL,
  connectorKindLabel,
  ownerState,
  sourceStatusLabel,
  statePresentation,
} from './aiIdentityLabels';
import { EvidenceText, GrantPath, HealthText, RiskScore, StateMark } from './aiIdentityParts';
import './ai.css';

/**
 * One AI agent or non-human identity read from a provider (fase 3B): its governance states with the reasons and the
 * evidence, the explainable risk, the effective authority by relation (configured, granted, potentially inherited,
 * reachable — grouped by the context where scopes add up — and exercised), the owners, the governance decision and
 * the analyst-confirmed links to the endpoint. Nothing here writes to the provider.
 */
export function IdentityDetailPage() {
  const { kind = '', id = '' } = useParams();
  const detail = useAsync((signal) => aiIdentityApi.detail(kind as SubjectKind, id, signal), [kind, id]);
  usePageTitle(detail.data ? `${detail.data.name} · Governança de IA` : 'Agente ou identidade de IA');
  return (
    <div className="ai-page aiid-detail">
      <Loadable state={detail} skeleton="page" loadingText="Carregando o agente ou a identidade…">
        {(d) => <DetailView d={d} onChange={(next) => detail.setData(() => next)} />}
      </Loadable>
    </div>
  );
}

type OnChange = (d: IdentityDetail) => void;

/** An async operation with its busy flag and error, for the small forms of the page. */
function useRun() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setError(null);
    try {
      return await fn();
    } catch (err) {
      setError(err);
      return undefined;
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, run };
}

function DetailView({ d, onChange }: { d: IdentityDetail; onChange: OnChange }) {
  const what = KIND_LABEL[d.kind].toLowerCase();
  return (
    <>
      <PageHeader
        title={d.name || d.external_id}
        subtitle={d.subtitle || undefined}
        breadcrumbs={[
          { label: 'Governança de IA', to: aiHref() },
          { label: 'Identidades e agentes', to: aiHref('identidades') },
          { label: d.name || d.external_id },
        ]}
        actions={<CoordinatedResponseLink small from={d.kind === 'agent' ? { agent: d.id } : { principal: d.id }} />}
        meta={
          <span className="aiid-meta">
            <span>
              {KIND_LABEL[d.kind]} · {d.connector.name} ({connectorKindLabel(d.connector.kind)})
            </span>
            <span>
              Conector: <HealthText health={d.connector.health} />
            </span>
          </span>
        }
      />
      {d.relations.authority === 'unknown' ? (
        <section className="state state-warning aiid-pending" aria-labelledby="aiid-pending-t">
          <h2 id="aiid-pending-t" className="aiid-pending-title">
            <Icon name="warning" size={16} /> Autoridade desconhecida
          </h2>
          <p>
            Não dá para afirmar o que este {what} alcança: {plural(d.relations.pending.length, 'condição decisiva está pendente', 'condições decisivas estão pendentes')}. O
            risco fica com confiança reduzida até elas serem lidas.
          </p>
          {d.relations.pending.length ? (
            <ul>
              {d.relations.pending.map((p, i) => (
                <li key={`${p.key}:${i}`}>
                  {p.text}
                  {p.permission ? (
                    <>
                      {' '}
                      (<Mono>{p.permission}</Mono>)
                    </>
                  ) : null}
                  {p.source ? (
                    <span className="muted">
                      {' '}
                      · fonte <Mono>{p.source}</Mono>
                    </span>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : null}
        </section>
      ) : null}
      <div className="aiid-grid">
        <div className="stack">
          <StatesCard d={d} />
          <AuthorityCard d={d} />
        </div>
        <div className="stack">
          <RiskCard d={d} />
          <ApprovalCard d={d} onChange={onChange} />
          <OwnersCard d={d} />
          <LinksCard d={d} onChange={onChange} />
          {d.kind === 'agent' ? <RunAsCard d={d} onChange={onChange} /> : null}
          <FactsCard d={d} />
        </div>
      </div>
    </>
  );
}

// ----------------------------------------------------------------------------- states and risk

function StateItem({ s }: { s: DetailState }) {
  const p = statePresentation(s.code, s.detail);
  return (
    <li className="aiid-state-item">
      <div className="aiid-state-head">
        {p.tone ? <StateMark code={s.code} detail={s.detail} /> : <strong className="aiid-state-name"><StateMark code={s.code} detail={s.detail} /></strong>}
      </div>
      {s.reasons.length ? (
        <ul className="aiid-reasons">
          {s.reasons.map((r, i) => (
            <li key={i}>{r}</li>
          ))}
        </ul>
      ) : s.sources?.length ? (
        <ul className="aiid-reasons">
          {s.sources.map((x, i) => (
            <li key={i}>
              {x.source}: {x.reason}
            </li>
          ))}
        </ul>
      ) : null}
      {s.excess?.length ? (
        <div className="aiid-excess">
          {s.excess.map((e, i) => (
            <div key={`${e.context}:${e.permission}:${i}`}>
              <span className="small">
                Fora da política aprovada: <Mono>{e.permission}</Mono>
              </span>
              <GrantPath path={e.path} label={`Caminho de concessão de ${e.permission}`} />
            </div>
          ))}
        </div>
      ) : null}
      {s.evidence ? (
        <p className="aiid-ev-line">
          <EvidenceText evidence={s.evidence} />
        </p>
      ) : null}
    </li>
  );
}

function StatesCard({ d }: { d: IdentityDetail }) {
  return (
    <Card title="Estados de governança">
      {d.states.length === 0 ? (
        <p className="muted">Nenhum estado de atenção: decisão aprovada, responsável ativo, em uso e fontes em dia.</p>
      ) : (
        <ul className="aiid-state-list">
          {d.states.map((s) => (
            <StateItem key={`${s.code}:${s.detail ?? ''}`} s={s} />
          ))}
        </ul>
      )}
    </Card>
  );
}

function RiskCard({ d }: { d: IdentityDetail }) {
  return (
    <Card title="Risco">
      <p className="aiid-risk-line">
        <RiskScore score={d.risk.score} confidence={d.risk.confidence} long />
      </p>
      {d.risk.factors.length ? (
        <ul className="aiid-factors" aria-label="Fatores do risco">
          {d.risk.factors.map((f) => (
            <li key={f.key}>
              <span className="aiid-points">+{f.points}</span> {f.text}
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted small">Nenhum fator de risco: o mínimo da escala.</p>
      )}
      <p className="muted small">Risco = 1 + a soma dos pontos, até 5. A ameaça de uma sessão não entra aqui.</p>
    </Card>
  );
}

// ----------------------------------------------------------------------------- authority

const TOKEN_LABEL = { app: 'Token de aplicativo', delegated: 'Token delegado' } as const;
const PATH_CLASS: Record<PathStatus, string> = {
  reachable: 'aiid-path-reach',
  conditional: 'aiid-path-cond',
  unknown: 'aiid-warn-text',
  not_reachable: 'muted',
};

function PathStatusText({ status }: { status: PathStatus }) {
  return (
    <span className={`aiid-pstatus ${PATH_CLASS[status]}`}>
      <Icon name={PATH_STATUS_ICON[status]} size={12} /> {PATH_STATUS_LABEL[status]}
    </span>
  );
}

function behalf(c: ReachContext): string {
  if (c.token === 'app') return 'sem usuário: vale para a identidade sozinha';
  return c.on_behalf_of ? `em nome de ${c.on_behalf_of}` : 'em nome de qualquer usuário que use o agente';
}

function ContextBlock({ c }: { c: ReachContext }) {
  const id = useId();
  return (
    <section className="aiid-context" aria-labelledby={id}>
      <div className="aiid-context-head">
        <h4 id={id}>
          {TOKEN_LABEL[c.token]} · {c.resource_name || c.resource_id}
        </h4>
        <PathStatusText status={c.status} />
      </div>
      <p className="aiid-context-sub">
        Identidade {c.principal_name || c.principal} · {behalf(c)}
      </p>
      {c.includes_all_principals?.length ? (
        <p className="aiid-context-sub">
          Soma os escopos consentidos para todos os usuários: {c.includes_all_principals.map((p, i) => <span key={p}>{i ? ', ' : ''}<Mono>{p}</Mono></span>)}
        </p>
      ) : null}
      {c.combination.length ? (
        <p className="aiid-warn-text small">
          <Icon name="warning" size={12} /> Lê e envia neste mesmo contexto: {c.combination.join(' + ')}
        </p>
      ) : null}
      <ul className="aiid-paths">
        {c.paths.map((p, i) => (
          <li key={`${p.permission}:${i}`}>
            <div className="aiid-path-head">
              <Mono>{p.permission}</Mono> <PathStatusText status={p.status} />
            </div>
            {p.conditions.length ? (
              <ul className="aiid-conditions" aria-label={`Condições de ${p.permission}`}>
                {p.conditions.map((x) => (
                  <li key={x.key} className={`aiid-cond aiid-cond-${x.status}`}>
                    <Icon name={CONDITION_ICON[x.status]} size={12} /> <span className="sr-only">{CONDITION_LABEL[x.status]}: </span>
                    {x.text}
                    {x.status !== 'satisfied' ? <span className="aiid-cond-label"> ({CONDITION_LABEL[x.status].toLowerCase()})</span> : null}
                    {x.source ? (
                      <span className="muted">
                        {' '}
                        · <Mono>{x.source}</Mono>
                      </span>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : null}
            <GrantPath path={p.path} label={`Caminho de concessão de ${p.permission}`} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function AuthorityCard({ d }: { d: IdentityDetail }) {
  const r = d.relations;
  const agent = d.kind === 'agent';
  return (
    <Card title="Autoridade efetiva" subtitle="Cinco relações, cada uma com a fonte que a sustenta.">
      <div className="aiid-relations">
        {agent || r.configured.length ? (
          <section className="aiid-relation" aria-labelledby="aiid-rel-conf">
            <h3 id="aiid-rel-conf" className="aiid-h3">
              Configurada
            </h3>
            <p className="aiid-rel-q">O que o agente declara poder fazer.</p>
            {r.configured.length ? (
              <ul className="aiid-reasons">
                {r.configured.map((c, i) => (
                  <li key={`${c.kind}:${c.name}:${i}`}>
                    <span className="muted">{c.kind}:</span> {c.name}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted small">Nenhum componente lido.</p>
            )}
            {r.configured_evidence ? (
              <p className="aiid-ev-line">
                <EvidenceText evidence={r.configured_evidence} />
              </p>
            ) : null}
          </section>
        ) : null}

        <section className="aiid-relation" aria-labelledby="aiid-rel-grant">
          <h3 id="aiid-rel-grant" className="aiid-h3">
            Concedida
          </h3>
          <p className="aiid-rel-q">O que o provedor autorizou e até quando.</p>
          {r.granted.length ? (
            <ul className="aiid-grants">
              {r.granted.map((g, i) => (
                <li key={`${g.principal}:${g.permission}:${i}`}>
                  <div>
                    <Mono>{g.permission}</Mono> em {g.resource_name || g.resource_id}
                  </div>
                  <div className="cell-sub">
                    {GRANT_LABEL[g.kind]}
                    {g.consent_type ? `, ${CONSENT_LABEL[g.consent_type] ?? g.consent_type}` : ''}
                    {g.on_behalf_of ? ` (${g.on_behalf_of})` : ''} · identidade {g.principal_name || g.principal}
                    {g.expires_at ? (
                      <>
                        {' · vence em '}
                        <Time value={g.expires_at} />
                      </>
                    ) : null}
                  </div>
                  <div className="cell-sub">
                    <EvidenceText evidence={g.evidence} />
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted small">Nenhuma concessão lida.</p>
          )}
        </section>

        {agent || r.inherited.length ? (
          <section className="aiid-relation" aria-labelledby="aiid-rel-inh">
            <h3 id="aiid-rel-inh" className="aiid-h3">
              Potencialmente herdada
            </h3>
            <p className="aiid-rel-q">Acesso adicional pelas conexões do agente, a verificar.</p>
            {r.inherited.length ? (
              <ul className="aiid-grants">
                {r.inherited.map((x, i) => (
                  <li key={`${x.connector}:${x.name}:${i}`}>
                    <div>
                      {x.connector}
                      {x.name ? <span className="muted"> · {x.name}</span> : null}
                    </div>
                    <div className={x.auth === 'maker' ? 'cell-sub aiid-warn-text' : 'cell-sub'}>
                      {INHERITED_AUTH_LABEL[x.auth]}
                      {x.owner ? ` · ${x.owner}` : ''}
                    </div>
                    {x.text ? <div className="cell-sub">{x.text}</div> : null}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted small">Nenhuma conexão lida.</p>
            )}
          </section>
        ) : null}

        <section className="aiid-relation" aria-labelledby="aiid-rel-reach">
          <h3 id="aiid-rel-reach" className="aiid-h3">
            Alcançável
          </h3>
          <p className="aiid-rel-q">
            Que ação é possível, sob que condições, agrupada pelo contexto do token. Escopos de contextos diferentes não se somam.
          </p>
          {r.reachable.length ? (
            r.reachable.map((c) => <ContextBlock key={c.key} c={c} />)
          ) : (
            <p className="muted small">Nenhum caminho de concessão.</p>
          )}
          <p className="muted small">
            Acesso condicional para identidades de carga de trabalho e restrições do recurso de destino não são avaliados: só podem reduzir o
            alcance.
          </p>
        </section>

        <section className="aiid-relation" aria-labelledby="aiid-rel-ex">
          <h3 id="aiid-rel-ex" className="aiid-h3">
            Exercida
          </h3>
          <p className="aiid-absence">
            <Icon name="info" size={14} /> {ABSENCE_OF_USE}
          </p>
          {r.exercised.length ? (
            <ul className="aiid-grants">
              {r.exercised.map((x, i) => (
                <li key={`${x.kind}:${i}`}>
                  <div>
                    {x.kind} · <Time value={x.at} />
                  </div>
                  <div className="cell-sub">
                    <EvidenceText evidence={x.evidence} />
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted small">Nenhum uso registrado nas fontes lidas.</p>
          )}
        </section>
      </div>
    </Card>
  );
}

// ----------------------------------------------------------------------------- owners and decision

function OwnersCard({ d }: { d: IdentityDetail }) {
  return (
    <Card title="Responsáveis">
      {d.owners.length ? (
        <ul className="aiid-grants">
          {d.owners.map((o) => (
            <li key={o.external_id}>
              <div>{o.name || o.external_id}</div>
              <div className="cell-sub">
                {OWNER_KIND_LABEL[o.kind] ?? o.kind} ·{' '}
                <span className={o.active === false ? 'aiid-warn-text' : undefined}>{ownerState(o.active)}</span>
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <p className="aiid-warn-text">Sem responsável no provedor.</p>
      )}
      <p className="muted small">
        Fonte {sourceStatusLabel(d.owners_source.status)}
        {d.owners_source.observed_at ? (
          <>
            {' '}
            em <Time value={d.owners_source.observed_at} />
          </>
        ) : null}
        .
      </p>
    </Card>
  );
}

const lines = (text: string) => text.split('\n').map((s) => s.trim()).filter(Boolean);

function ApprovalCard({ d, onChange }: { d: IdentityDetail; onChange: OnChange }) {
  const a = d.approval;
  const [editing, setEditing] = useState(false);
  const [status, setStatus] = useState<ApprovalStatus>(a?.status ?? 'in_review');
  const [allowed, setAllowed] = useState((a?.allowed ?? []).join('\n'));
  const [note, setNote] = useState(a?.note ?? '');
  const [saved, setSaved] = useState(false);
  const { busy, error, run } = useRun();
  const id = useId();
  const open = () => {
    setStatus(a?.status ?? 'in_review');
    setAllowed((a?.allowed ?? []).join('\n'));
    setNote(a?.note ?? '');
    setSaved(false);
    setEditing(true);
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const next = await run(() => aiIdentityApi.approve(d.kind, d.id, { status, allowed: status === 'approved' ? lines(allowed) : [], note: note.trim() }));
    if (next) {
      onChange(next);
      setEditing(false);
      setSaved(true);
    }
  };
  return (
    <Card title="Decisão de governança">
      {a ? (
        <KeyValue
          items={
            [
              ['Decisão', APPROVAL_LABEL[a.status]],
              a.status === 'approved'
                ? ['Permissões admitidas', a.allowed.length ? <span className="tag-list">{a.allowed.map((p) => <code key={p} className="tag">{p}</code>)}</span> : 'nenhuma']
                : null,
              a.note ? ['Nota', a.note] : null,
              a.decided_at ? ['Decidida', <span key="by">{a.decided_by?.name ?? 'um administrador'} em <Time value={a.decided_at} /></span>] : null,
            ].filter(Boolean) as [ReactNode, ReactNode][]
          }
        />
      ) : (
        <p>Sem decisão: descoberto e ainda não avaliado.</p>
      )}
      {saved ? (
        <p className="aiid-ok" role="status">
          <Icon name="success" size={12} /> Decisão gravada.
        </p>
      ) : null}
      {d.permissions.approve ? (
        editing ? (
          <form className="stack aiid-form" onSubmit={submit} aria-labelledby={`${id}-t`}>
            <h3 id={`${id}-t`} className="aiid-h3">
              Alterar a decisão
            </h3>
            <Segmented
              legend="Decisão"
              value={status}
              onChange={setStatus}
              options={[
                { value: 'in_review', label: APPROVAL_LABEL.in_review },
                { value: 'approved', label: APPROVAL_LABEL.approved },
                { value: 'prohibited', label: APPROVAL_LABEL.prohibited },
              ]}
            />
            {status === 'approved' ? (
              <Field
                label="Permissões admitidas"
                hint="Uma por linha: permissão, recurso/permissão ou id-do-recurso/permissão. O que for alcançável fora desta lista vira permissão excessiva."
              >
                <textarea rows={4} value={allowed} onChange={(e) => setAllowed(e.target.value)} spellCheck={false} />
              </Field>
            ) : null}
            <Field label="Nota">
              <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />
            </Field>
            <InlineError error={error} />
            <div className="button-row">
              <Button type="submit" variant="primary" loading={busy}>
                Gravar a decisão
              </Button>
              <Button onClick={() => setEditing(false)} disabled={busy}>
                Cancelar
              </Button>
            </div>
          </form>
        ) : (
          <div className="button-row">
            <Button size="sm" onClick={open}>
              {a ? 'Alterar a decisão' : 'Decidir'}
            </Button>
          </div>
        )
      ) : (
        <p className="muted small">{roleHint('admin', 'para decidir')}</p>
      )}
    </Card>
  );
}

// ----------------------------------------------------------------------------- links to the endpoint

function LinksCard({ d, onChange }: { d: IdentityDetail; onChange: OnChange }) {
  const [adding, setAdding] = useState(false);
  const [device, setDevice] = useState('');
  const [asset, setAsset] = useState('');
  const [evidence, setEvidence] = useState('');
  const [tried, setTried] = useState(false);
  const { busy, error, run } = useRun();
  const id = useId();
  const missing = { device: !device.trim(), asset: !asset.trim(), evidence: !evidence.trim() };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (missing.device || missing.asset || missing.evidence) return;
    const next = await run(() => aiIdentityApi.link(d.kind, d.id, { device_id: device.trim(), asset_id: asset.trim(), evidence: evidence.trim() }));
    if (next) {
      onChange(next);
      setAdding(false);
      setDevice('');
      setAsset('');
      setEvidence('');
      setTried(false);
    }
  };
  return (
    <Card title="Vínculos com o endpoint" subtitle={LINK_RULE}>
      {d.links.length ? (
        <ul className="aiid-grants">
          {d.links.map((l) => (
            <li key={l.id}>
              <div className="aiid-row">
                <span>
                  <DeviceRef deviceId={l.device_id} hostname={l.hostname} />
                </span>
                {d.permissions.link ? (
                  <ConfirmButton
                    small
                    quietTrigger
                    tone="danger"
                    label="Remover o vínculo"
                    triggerLabel={`Remover o vínculo com ${l.hostname ?? l.device_id}`}
                    title="Remover o vínculo com o endpoint"
                    description={
                      <p>
                        O vínculo com o ativo <Mono>{l.asset_id}</Mono> em {l.hostname ?? l.device_id} deixa de valer. O ativo e o agente continuam
                        inventariados.
                      </p>
                    }
                    confirmLabel="Remover o vínculo"
                    onConfirm={() => aiIdentityApi.unlink(d.kind, d.id, l.id)}
                    onDone={(r) => onChange(r as IdentityDetail)}
                  />
                ) : null}
              </div>
              <div className="cell-sub mono ai-path">{l.asset_id}</div>
              <div className="cell-sub">
                {BASIS_LABEL[l.basis] ?? l.basis}
                {l.created_by?.name ? ` por ${l.created_by.name}` : ''} em <Time value={l.created_at} />
              </div>
              {l.evidence ? <div className="cell-sub">Evidência: {l.evidence}</div> : null}
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted small">Nenhum vínculo com um ativo de IA dos hosts.</p>
      )}
      {d.permissions.link ? (
        adding ? (
          <form className="stack aiid-form" onSubmit={submit} noValidate aria-labelledby={`${id}-t`}>
            <h3 id={`${id}-t`} className="aiid-h3">
              Vincular a um ativo do endpoint
            </h3>
            <Field label="ID do dispositivo" required error={tried && missing.device ? 'Informe o dispositivo.' : undefined}>
              <input value={device} onChange={(e) => setDevice(e.target.value)} required spellCheck={false} />
            </Field>
            <Field
              label="ID do ativo de IA"
              required
              error={tried && missing.asset ? 'Informe o ativo.' : undefined}
              hint="O dispositivo e o identificador estão no painel do ativo, na aba Ativos de IA."
            >
              <input value={asset} onChange={(e) => setAsset(e.target.value)} required spellCheck={false} />
            </Field>
            <Field
              label="Evidência"
              required
              error={tried && missing.evidence ? 'Descreva o que comprova o vínculo.' : undefined}
              hint="O que comprova que é o mesmo objeto (por exemplo, o client_id igual ao App ID). Nome parecido não comprova."
            >
              <textarea rows={2} value={evidence} onChange={(e) => setEvidence(e.target.value)} required maxLength={1000} />
            </Field>
            <InlineError error={error} />
            <div className="button-row">
              <Button type="submit" variant="primary" loading={busy}>
                Vincular ao ativo
              </Button>
              <Button onClick={() => setAdding(false)} disabled={busy}>
                Cancelar
              </Button>
            </div>
          </form>
        ) : (
          <div className="button-row">
            <Button size="sm" icon="plus" onClick={() => setAdding(true)}>
              Vincular a um ativo
            </Button>
          </div>
        )
      ) : null}
    </Card>
  );
}

function RunAsCard({ d, onChange }: { d: IdentityDetail; onChange: OnChange }) {
  const [adding, setAdding] = useState(false);
  const [principal, setPrincipal] = useState('');
  const [evidence, setEvidence] = useState('');
  const [tried, setTried] = useState(false);
  const { busy, error, run } = useRun();
  const id = useId();
  const options = useAsync((signal) => aiIdentityApi.list({ kind: 'principal' }, signal), [], { enabled: adding });
  const taken = new Set(d.run_as.map((r) => r.principal_id));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (!principal || !evidence.trim()) return;
    const next = await run(() => aiIdentityApi.addRunAs(d.id, { principal_id: principal, evidence: evidence.trim() }));
    if (next) {
      onChange(next);
      setAdding(false);
      setPrincipal('');
      setEvidence('');
      setTried(false);
    }
  };
  return (
    <Card title="Identidades de execução confirmadas" subtitle={LINK_RULE}>
      {d.run_as.length ? (
        <ul className="aiid-grants">
          {d.run_as.map((r) => (
            <li key={r.principal_id}>
              <div className="aiid-row">
                <Link to={identityHref('principal', r.principal_id)}>{r.name || r.external_id}</Link>
                {d.permissions.link ? (
                  <ConfirmButton
                    small
                    quietTrigger
                    tone="danger"
                    label="Remover"
                    triggerLabel={`Remover a identidade de execução ${r.name}`}
                    title="Remover a identidade de execução confirmada"
                    description={<p>{r.name} deixa de contar na autoridade deste agente. A identidade continua inventariada.</p>}
                    confirmLabel="Remover a identidade"
                    onConfirm={() => aiIdentityApi.removeRunAs(d.id, r.principal_id)}
                    onDone={(x) => onChange(x as IdentityDetail)}
                  />
                ) : null}
              </div>
              {r.app_id ? (
                <div className="cell-sub">
                  App ID <Mono>{r.app_id}</Mono>
                </div>
              ) : null}
              <div className="cell-sub">
                {BASIS_LABEL[r.basis] ?? r.basis}
                {r.created_at ? (
                  <>
                    {' em '}
                    <Time value={r.created_at} />
                  </>
                ) : null}
              </div>
              {r.evidence ? <div className="cell-sub">Evidência: {r.evidence}</div> : null}
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted small">Nenhuma identidade de execução confirmada.</p>
      )}
      {d.permissions.link ? (
        adding ? (
          <form className="stack aiid-form" onSubmit={submit} noValidate aria-labelledby={`${id}-t`}>
            <h3 id={`${id}-t`} className="aiid-h3">
              Confirmar a identidade de execução
            </h3>
            <Field label="Identidade" required error={tried && !principal ? 'Escolha a identidade.' : undefined}>
              <select value={principal} onChange={(e) => setPrincipal(e.target.value)} required disabled={options.loading}>
                <option value="">{options.loading ? 'Carregando as identidades…' : 'Escolha…'}</option>
                {(options.data?.items ?? [])
                  .filter((p) => !taken.has(p.id))
                  .map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} · {p.external_id}
                    </option>
                  ))}
              </select>
            </Field>
            {options.error ? <InlineError error={options.error} /> : null}
            <Field
              label="Evidência"
              required
              error={tried && !evidence.trim() ? 'Descreva o que comprova a identidade de execução.' : undefined}
              hint="Por exemplo, o App ID mostrado na página do agente no provedor. Nome parecido não comprova."
            >
              <textarea rows={2} value={evidence} onChange={(e) => setEvidence(e.target.value)} required maxLength={1000} />
            </Field>
            <InlineError error={error} />
            <div className="button-row">
              <Button type="submit" variant="primary" loading={busy}>
                Confirmar a identidade
              </Button>
              <Button onClick={() => setAdding(false)} disabled={busy}>
                Cancelar
              </Button>
            </div>
          </form>
        ) : (
          <div className="button-row">
            <Button size="sm" icon="plus" onClick={() => setAdding(true)}>
              Confirmar uma identidade de execução
            </Button>
          </div>
        )
      ) : null}
    </Card>
  );
}

// ----------------------------------------------------------------------------- facts

function factValue(key: string, value: string | number | boolean): ReactNode {
  if (typeof value === 'boolean') return value ? 'sim' : 'não';
  if (DATE_FACTS.has(key)) return <Time value={String(value)} />;
  if (MONO_FACTS.has(key)) return <Mono>{String(value)}</Mono>;
  return String(value);
}

function FactsCard({ d }: { d: IdentityDetail }) {
  const known = Object.keys(FACT_LABEL);
  const present = Object.entries(d.facts).filter((e): e is [string, string | number | boolean] => e[1] !== null && e[1] !== '');
  const ordered = [
    ...known.flatMap((k) => present.filter(([key]) => key === k)),
    ...present.filter(([key]) => !known.includes(key)).sort(([a], [b]) => a.localeCompare(b)),
  ];
  return (
    <Card title="Identificação">
      <KeyValue
        items={[
          ['Identificador no provedor', <Mono key="x">{d.external_id}</Mono>],
          ...ordered.map(([k, v]) => [FACT_LABEL[k] ?? k.replace(/_/g, ' '), factValue(k, v)] as [ReactNode, ReactNode]),
        ]}
      />
      {d.connectors.length ? (
        <>
          <h3 className="aiid-h3">Fontes</h3>
          <ul className="aiid-grants">
            {d.connectors.map((c) => (
              <li key={c.id}>
                <div>
                  {c.name} <span className="muted">({connectorKindLabel(c.kind)})</span>
                </div>
                <div className="cell-sub">
                  <HealthText health={c.health} />
                </div>
              </li>
            ))}
          </ul>
          {d.connectors.some((c) => c.health.status !== 'ok') ? <Link to={aiHref('conectores')}>Ver a saúde dos conectores</Link> : null}
        </>
      ) : null}
    </Card>
  );
}
