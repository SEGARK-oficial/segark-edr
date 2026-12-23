import { useId, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { aiApi, type AiAssetType } from '../../api/ai';
import {
  supplyChainApi,
  type Assessment,
  type AssessmentDecision,
  type AssessmentDetail,
  type AssessmentStatus,
  type ControlCatalog,
  type ControlFramework,
  type ControlItem,
} from '../../api/aiSupplyChain';
import { isApiError } from '../../api/client';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { DateTimeInput } from '../../components/DateTimeInput';
import { DeviceRef } from '../../components/DeviceRef';
import { FilterTiles } from '../../components/FilterTiles';
import { Icon } from '../../components/icons';
import { roleHint } from '../../components/RoleGate';
import { SidePanel } from '../../components/SidePanel';
import { Badge, Button, Card, Field, InlineError, KeyValue, Loadable, Mono, OffsetPager, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { aiHref } from '../../lib/routes';
import {
  ASSESSMENT_STATUS_LABEL,
  ASSESSMENT_STATUS_PLURAL,
  ASSESSMENT_STATUS_TONE,
  ASSET_TYPE_LABEL,
  CONTROL_DISCLAIMER,
  CONTROL_STATUS_LABEL,
  CONTROL_STATUS_TONE,
  DECISION_LABEL,
  EXCEPTION_WHY_LABEL,
  TRIGGER_LABEL,
  shortPrint,
} from './aiLabels';
import { clientName } from './conversationLabels';
import {
  AnalysisFlag,
  AnalysisNote,
  AnalysisText,
  AspectText,
  IdentityBadge,
  ProvenanceSection,
  RiskText,
  Sha256,
  SignalList,
} from './supplyChainParts';

/**
 * Cadeia de suprimentos de IA (fase 5), uma aba da Governança de IA: as reavaliações abertas quando um ativo ou uma
 * ferramenta MCP muda (com as aprovações invalidadas, as exceções incompatíveis e as sessões impactadas), a exportação
 * da AI-BOM (CycloneDX 1.7) e o mapeamento de controles (evidência do produto, não certificação). A seção, os filtros
 * e a reavaliação aberta ficam na URL.
 */

type Section = 'reavaliacoes' | 'aibom' | 'controles';
const SECTIONS: { value: Section; label: string }[] = [
  { value: 'reavaliacoes', label: 'Reavaliações' },
  { value: 'aibom', label: 'AI-BOM' },
  { value: 'controles', label: 'Controles' },
];

export function SupplyChainTab() {
  const [params, setParams] = useSearchParams();
  const section = (SECTIONS.find((s) => s.value === params.get('secao'))?.value ?? 'reavaliacoes') as Section;
  const go = (next: Section) => {
    const n = new URLSearchParams({ tab: 'cadeia' });
    if (next !== 'reavaliacoes') n.set('secao', next);
    setParams(n, { replace: true });
  };
  return (
    <>
      <div className="toolbar ai-toolbar">
        <Segmented legend="Seção da cadeia de suprimentos" value={section} onChange={go} options={SECTIONS} />
      </div>
      {section === 'reavaliacoes' ? <ReassessmentsSection /> : null}
      {section === 'aibom' ? <AiBomSection /> : null}
      {section === 'controles' ? <ControlsSection /> : null}
    </>
  );
}

function LakeNote() {
  return (
    <p className="state state-warning" role="status">
      O Data Lake está indisponível agora: reavaliações novas e as sessões impactadas podem estar atrasadas até ele voltar.
    </p>
  );
}

function subjectText(a: Pick<Assessment, 'subject_type' | 'asset_type'>): string {
  if (a.subject_type === 'tool') return 'Ferramenta MCP';
  return a.asset_type ? ASSET_TYPE_LABEL[a.asset_type as AiAssetType] ?? a.asset_type : 'Ativo de IA';
}

function StatusBadge({ status }: { status: string }) {
  return <Badge tone={ASSESSMENT_STATUS_TONE[status] ?? 'neutral'}>{ASSESSMENT_STATUS_LABEL[status] ?? status}</Badge>;
}

// ----------------------------------------------------------------------------- reavaliações

const STATUSES: AssessmentStatus[] = ['open', 'accepted', 'accepted_with_exception', 'rejected', 'superseded'];
const LIMIT = 50;

function ReassessmentsSection() {
  const [params, setParams] = useSearchParams();
  const status = (STATUSES.find((s) => s === params.get('status')) ?? null) as AssessmentStatus | null;
  const deviceId = params.get('device_id') ?? '';
  const subjectKey = params.get('subject_key') ?? '';
  const openId = params.get('aval');
  const [offset, setOffset] = useState(0);
  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    if (!('aval' in changes)) setOffset(0);
    setParams(next, { replace: true });
  };
  const page = useAsync(
    (signal) =>
      supplyChainApi.assessments(
        { status: status ?? undefined, device_id: deviceId || undefined, subject_key: subjectKey || undefined, limit: LIMIT, offset },
        signal,
      ),
    [status, deviceId, subjectKey, offset],
  );
  const filtered = Boolean(status || deviceId || subjectKey);
  return (
    <>
      <FilterTiles
        label="Reavaliações por situação"
        value={status}
        onChange={(next) => set({ status: next })}
        tiles={STATUSES.map((s) => ({
          key: s,
          label: ASSESSMENT_STATUS_PLURAL[s],
          count: page.data?.counts?.[s],
          tone: s === 'open' && (page.data?.counts?.open ?? 0) > 0 ? 'warning' : undefined,
        }))}
      />
      {subjectKey || deviceId ? (
        <div className="toolbar ai-toolbar" role="group" aria-label="Filtros das reavaliações">
          <span className="ai-chip">
            {subjectKey ? (
              <>
                Ativo <Mono title={subjectKey}>{shortPrint(subjectKey.split(':').slice(-1)[0] || subjectKey)}</Mono>
              </>
            ) : (
              'Um host'
            )}
            <button type="button" className="btn-icon" aria-label="Remover o filtro do ativo" onClick={() => set({ subject_key: null, device_id: null })}>
              <Icon name="close" size={12} />
            </button>
          </span>
        </div>
      ) : null}
      <Loadable state={page} skeleton="table">
        {(d) => (
          <>
            {!d.available || d.sync === 'unavailable' ? <LakeNote /> : null}
            <p className="ai-summary" role="status">
              {plural(d.total, 'reavaliação', 'reavaliações')}
              {status ? <> · {ASSESSMENT_STATUS_PLURAL[status].toLowerCase()}</> : null}
              {subjectKey ? <> · de um ativo</> : deviceId ? <> · de um host</> : null}
            </p>
            {d.items.length === 0 ? (
              <div className="empty-state compact state-empty">
                <div className="state-body">
                  {filtered ? (
                    <>
                      Nenhuma reavaliação com estes filtros.{' '}
                      <Button size="sm" onClick={() => set({ status: null, device_id: null, subject_key: null })}>
                        Limpar os filtros
                      </Button>
                    </>
                  ) : (
                    'Nenhuma reavaliação. Ela abre quando a dependência, o conteúdo, os sinais ou as permissões de um ativo de IA mudam, ou quando muda a identidade de uma ferramenta MCP.'
                  )}
                </div>
              </div>
            ) : (
              <>
                <div className="table-wrap">
                  <CardTable className="table table-dense ai-assessments">
                    <caption className="sr-only">Reavaliações da cadeia de suprimentos, da mais recente</caption>
                    <thead>
                      <tr>
                        <th scope="col">Situação</th>
                        <th scope="col">Ativo ou ferramenta</th>
                        <th scope="col">O que mudou</th>
                        <th scope="col">Risco e identidade</th>
                        <th scope="col">Host</th>
                        <th scope="col">Aberta</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.items.map((a) => (
                        <tr key={a.id} className={openId === a.id ? 'row-selected' : undefined}>
                          <td className="cell-stack">
                            <StatusBadge status={a.status} />
                            {a.decision?.by ? <div className="cell-sub">por {a.decision.by.name ?? 'outro operador'}</div> : null}
                          </td>
                          <td className="cell-main">
                            <button type="button" className="btn-link ai-asset-open" onClick={() => set({ aval: a.id })}>
                              {a.name || a.subject_key}
                            </button>
                            <div className="cell-sub ai-path">
                              {subjectText(a)}
                              {a.subject_type === 'tool' && a.server ? (
                                <>
                                  {' '}
                                  em <span className="mono">{a.server}</span>
                                </>
                              ) : null}
                            </div>
                          </td>
                          <td className="cell-stack">
                            {TRIGGER_LABEL[a.trigger] ?? a.trigger}
                            <div className="cell-sub">
                              <AspectText aspects={a.changed} />
                            </div>
                          </td>
                          <td className="cell-stack">
                            <RiskText risk={a.risk} />
                            {a.identity ? (
                              <div className="cell-sub">
                                <IdentityBadge identity={a.identity} />
                              </div>
                            ) : null}
                            <AnalysisFlag analysis={a.analysis} />
                          </td>
                          <td>
                            <DeviceRef deviceId={a.device_id} hostname={a.hostname} />
                          </td>
                          <td>
                            <Time value={a.opened_at} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </CardTable>
                </div>
                {d.total > LIMIT ? <OffsetPager total={d.total} limit={LIMIT} offset={offset} onChange={setOffset} /> : null}
              </>
            )}
          </>
        )}
      </Loadable>
      {openId ? (
        <AssessmentPanel
          id={openId}
          onOpen={(id) => set({ aval: id })}
          onClose={() => set({ aval: null })}
          onDecided={page.reload}
        />
      ) : null}
    </>
  );
}

function AssessmentPanel({ id, onClose, onOpen, onDecided }: { id: string; onClose: () => void; onOpen: (id: string) => void; onDecided: () => void }) {
  const detail = useAsync((signal) => supplyChainApi.assessment(id, signal), [id]);
  const d = detail.data?.id === id ? detail.data : undefined;
  return (
    <SidePanel
      label={d ? `Reavaliação · ${subjectText(d)}` : 'Reavaliação'}
      title={d ? d.name || d.subject_key : 'Reavaliação'}
      onClose={onClose}
      focusKey={id}
    >
      <Loadable state={detail} skeleton="lines">
        {(a) => (
          <AssessmentBody
            a={a}
            onOpen={onOpen}
            onDecided={() => {
              detail.reload();
              onDecided();
            }}
          />
        )}
      </Loadable>
    </SidePanel>
  );
}

function PanelSection({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <section className="ai-panel-section" aria-labelledby={id}>
      <h3 id={id} className="ai-section-title">
        {title}
      </h3>
      {children}
    </section>
  );
}

const RULE_DECISION: Record<string, string> = { allow: 'permite', deny: 'nega', ask: 'pede aprovação', audit: 'só registra' };

function AssessmentBody({ a, onOpen, onDecided }: { a: AssessmentDetail; onOpen: (id: string) => void; onDecided: () => void }) {
  return (
    <>
      <AnalysisNote analysis={a.analysis} />
      <KeyValue
        items={[
          ['Situação', <StatusBadge key="s" status={a.status} />],
          ['Motivo', TRIGGER_LABEL[a.trigger] ?? a.trigger],
          ['O que mudou', <AspectText key="c" aspects={a.changed} />],
          [
            'Impressão digital',
            a.previous_fingerprint || a.fingerprint ? (
              <span key="f">
                <Mono title={a.previous_fingerprint ?? ''}>{shortPrint(a.previous_fingerprint || '?')}</Mono> →{' '}
                <Mono title={a.fingerprint ?? ''}>{shortPrint(a.fingerprint || '?')}</Mono>
              </span>
            ) : null,
          ],
          ['Risco', <RiskText key="r" risk={a.risk} />],
          ['Garantia da identidade', a.identity ? <IdentityBadge key="i" identity={a.identity} plain /> : null],
          ['Sinais', a.signals.length ? <SignalList key="sg" signals={a.signals} /> : <span key="sg0" className="muted">nenhum sinal conhecido</span>],
          ['Análise', a.analysis ? <AnalysisText key="an" analysis={a.analysis} /> : null],
          ['Host', <DeviceRef key="h" deviceId={a.device_id} hostname={a.hostname} />],
          ['Servidor', a.server ? <Mono key="sv">{a.server}</Mono> : null],
          ['Ferramenta', a.tool ? <Mono key="tl">{a.tool}</Mono> : null],
          ['Observada', <Time key="o" value={a.observed_at} />],
          ['Aberta', <Time key="op" value={a.opened_at} />],
        ]}
      />
      <ProvenanceSection p={a.provenance} />
      <PanelSection title="Aprovações invalidadas">
        {a.invalidated_approvals.length === 0 ? (
          <p className="muted small">Nenhuma aprovação da governança ativa foi invalidada por esta mudança.</p>
        ) : (
          <>
            <ul className="ai-plain-list">
              {a.invalidated_approvals.map((v) => (
                <li key={v.approval_id}>
                  <Mono>{v.tool}</Mono> em <Mono>{v.server}</Mono> · {v.verdict === 'deny' ? 'recusa' : 'aprovação'}{' '}
                  <Mono title={v.approval_id}>{shortPrint(v.approval_id)}</Mono>
                </li>
              ))}
            </ul>
            <p className="small">
              <Link to={aiHref('aprovacoes')}>Ver as aprovações na governança ativa</Link>
            </p>
          </>
        )}
      </PanelSection>
      <PanelSection title="Exceções incompatíveis">
        {a.incompatible_exceptions.length === 0 ? (
          <p className="muted small">Nenhuma exceção da política cobre este servidor ou ferramenta pela identidade antiga.</p>
        ) : (
          <ul className="ai-plain-list ai-exc-list">
            {a.incompatible_exceptions.map((e) => (
              <li key={`${e.policy_rev}:${e.rule_id}`}>
                <div>
                  Regra <Mono>{e.rule_id}</Mono> da revisão <Mono>{String(e.policy_rev)}</Mono> ({RULE_DECISION[e.decision] ?? e.decision}){' '}
                  <Badge tone="warning">{EXCEPTION_WHY_LABEL[e.why] ?? e.why}</Badge>
                </div>
                <div className="cell-sub">
                  Responsável {e.owner || 'não informado'}
                  {e.ticket ? <> · ticket <Mono>{e.ticket}</Mono></> : null} · {e.expires_at ? <>vence <Time value={e.expires_at} /></> : 'sem validade'}
                </div>
              </li>
            ))}
          </ul>
        )}
      </PanelSection>
      <PanelSection title="Sessões impactadas">
        {!a.sessions_tracked ? (
          <p className="muted small">Sessões não rastreadas para este tipo de ativo.</p>
        ) : a.impacted_sessions.length === 0 ? (
          <p className="muted small">Nenhuma sessão chamou a ferramenta com a identidade antiga.</p>
        ) : (
          <ul className="ai-plain-list ai-exc-list" aria-label="Sessões que chamaram a ferramenta com a identidade antiga">
            {a.impacted_sessions.map((s) => (
              <li key={`${s.session}:${s.instance}`}>
                <div>
                  Sessão <Mono title={s.session}>{shortPrint(s.session)}</Mono> · {plural(s.calls, 'chamada', 'chamadas')}
                </div>
                <div className="cell-sub">
                  Instância <Mono>{s.instance}</Mono>
                  {s.client ? ` · ${clientName(s.client)}` : ''} · última <Time value={s.last_at} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </PanelSection>
      {a.history.length ? (
        <PanelSection title="Histórico deste ativo">
          <ul className="ai-plain-list ai-assess-list">
            {a.history.map((h) => (
              <li key={h.id}>
                <button type="button" className="btn-link" onClick={() => onOpen(h.id)}>
                  <StatusBadge status={h.status} /> {TRIGGER_LABEL[h.trigger] ?? h.trigger}
                </button>{' '}
                <span className="muted small">
                  <Time value={h.opened_at} />
                  {h.decision?.by ? ` · decidida por ${h.decision.by.name ?? 'outro operador'}` : ''}
                </span>
              </li>
            ))}
          </ul>
        </PanelSection>
      ) : null}
      <DecisionSection key={a.id} a={a} onDecided={onDecided} />
    </>
  );
}

/** "YYYY-MM-DDTHH:mm" local → ISO; "" quando vazio ou inválido. */
function localToIso(value: string): string {
  if (!value) return '';
  const t = new Date(value).getTime();
  return Number.isFinite(t) ? new Date(t).toISOString() : '';
}

/** ISO → "YYYY-MM-DDTHH:mm" local (o formato do DateTimeInput). */
function isoToLocal(value: string | null): string {
  if (!value) return '';
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

const NOTE_MIN = 8;

function DecisionSection({ a, onDecided }: { a: Assessment; onDecided: () => void }) {
  const auth = useAuth();
  const can = auth.can('responder');
  const open = a.status === 'open';
  const [choice, setChoice] = useState<AssessmentDecision>('accept');
  const [note, setNote] = useState('');
  const [until, setUntil] = useState('');
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [conflict, setConflict] = useState(false);
  const noteError = note.trim().length < NOTE_MIN ? `Escreva pelo menos ${NOTE_MIN} caracteres: a nota fica no histórico.` : null;
  const untilIso = localToIso(until);
  const untilError =
    choice !== 'accept_with_exception'
      ? null
      : !untilIso
        ? 'Informe até quando a exceção vale.'
        : new Date(untilIso).getTime() <= Date.now()
          ? 'A validade precisa estar no futuro.'
          : null;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (noteError || untilError) return;
    setBusy(true);
    setError(null);
    try {
      await supplyChainApi.decide(a.id, {
        decision: choice,
        note: note.trim(),
        ...(choice === 'accept_with_exception' ? { valid_until: untilIso } : {}),
      });
      setNote('');
      setTried(false);
      onDecided();
    } catch (err) {
      if (isApiError(err, 409)) {
        setConflict(true);
        onDecided();
      } else setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <PanelSection title="Decisão">
      {a.decision ? (
        <div className={`state ${a.status === 'rejected' ? 'state-warning' : 'state-success'}`} role="status">
          <strong>{ASSESSMENT_STATUS_LABEL[a.status] ?? a.status}</strong> por {a.decision.by?.name ?? 'operador removido'} em{' '}
          <Time value={a.decision.at} />.
          {a.decision.valid_until ? (
            <>
              {' '}
              A exceção vale até <Time value={a.decision.valid_until} />.
            </>
          ) : null}
          {a.decision.note ? <div className="small">Nota: “{a.decision.note}”</div> : null}
        </div>
      ) : a.status === 'superseded' ? (
        <p className="muted small">Substituída por uma reavaliação mais nova do mesmo ativo: decida a mais nova.</p>
      ) : null}
      {conflict ? (
        <p className="state state-warning" role="alert">
          Outro operador decidiu esta reavaliação antes: a decisão dele está acima.
        </p>
      ) : null}
      {!can ? (
        <p className="muted small">{roleHint('responder', 'para decidir')}</p>
      ) : (
        <form className="ai-decision-form" onSubmit={submit} noValidate>
          <fieldset className="ai-decision-fieldset" disabled={!open || busy}>
            <legend className="sr-only">Decidir a reavaliação</legend>
            {!open ? <p className="muted small">Esta reavaliação não está aberta: a decisão registrada não muda mais.</p> : null}
            <Segmented
              legend="Decisão"
              value={choice}
              onChange={setChoice}
              options={(['accept', 'accept_with_exception', 'reject'] as AssessmentDecision[]).map((v) => ({ value: v, label: DECISION_LABEL[v] }))}
            />
            <Field label="Nota" required hint={`Pelo menos ${NOTE_MIN} caracteres; fica no histórico com o seu nome.`} error={tried ? noteError : null}>
              <textarea value={note} onChange={(e) => setNote(e.target.value)} rows={3} maxLength={1000} required />
            </Field>
            {choice === 'accept_with_exception' ? (
              <Field label="A exceção vale até" required hint="Depois dela, a reavaliação volta a pedir decisão." error={tried ? untilError : null}>
                <DateTimeInput value={until} onChange={setUntil} />
              </Field>
            ) : null}
            <InlineError error={error} />
            <div className="button-row">
              <Button type="submit" variant={choice === 'reject' ? 'danger' : 'primary'} size="sm">
                {busy ? 'Registrando…' : 'Registrar a decisão'}
              </Button>
            </div>
          </fieldset>
        </form>
      )}
    </PanelSection>
  );
}

// ----------------------------------------------------------------------------- AI-BOM

function slug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9.-]+/g, '-').replace(/^-+|-+$/g, '') || 'host';
}

function today(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

function AiBomSection() {
  const [params] = useSearchParams();
  const [scope, setScope] = useState<'org' | 'host'>(params.get('device_id') ? 'host' : 'org');
  const [device, setDevice] = useState(params.get('device_id') ?? '');
  const [names, setNames] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<string | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const inventory = useAsync((signal) => aiApi.assets({}, signal), []);
  const hosts = useMemo(() => {
    const seen = new Map<string, string>();
    for (const a of inventory.data?.items ?? []) if (!seen.has(a.device_id)) seen.set(a.device_id, a.hostname || a.device_id);
    if (device && !seen.has(device)) seen.set(device, device);
    return [...seen].map(([id, name]) => ({ id, name })).sort((x, y) => x.name.localeCompare(y.name));
  }, [inventory.data, device]);
  const ready = scope === 'org' || Boolean(device);
  const query = { device_id: scope === 'host' ? device : undefined, include_hostnames: names };
  const summary = useAsync((signal) => supplyChainApi.aibomSummary(query, signal), [scope, device, names], { enabled: ready });
  // O nome do host só entra no arquivo quando entra no documento; senão, o começo do id (como a plataforma).
  const scopeName = scope === 'org' ? 'organizacao' : names ? slug(hosts.find((h) => h.id === device)?.name ?? device) : device.slice(0, 8);
  const lakeDown = summary.data?.available === false;
  const exportNow = async () => {
    const filename = `ai-bom-${scopeName}-${today()}.cdx.json`;
    setBusy(true);
    setError(null);
    setDone(null);
    setUnavailable(false);
    try {
      const r = await supplyChainApi.exportAibom(query, filename);
      if (r === 'saved') setDone(filename);
      else setUnavailable(true);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="AI-BOM (CycloneDX 1.7)">
      <div className="stack">
        <p className="ai-lead">
          A AI-BOM lista os modelos, as instruções e skills e os servidores MCP do escopo em CycloneDX 1.7 (JSON), no esquema fixado e
          validado pela plataforma. Não leva valores de variável de ambiente, argumentos com segredo, conteúdo de instrução nem caminhos
          com o nome do usuário. As dependências são só as declaradas na configuração, nunca inferidas.
        </p>
        <div className="ai-bom-form">
          <Segmented
            legend="Escopo"
            value={scope}
            onChange={(v) => {
              setScope(v);
              setDone(null);
            }}
            options={[
              { value: 'org', label: 'Organização inteira' },
              { value: 'host', label: 'Um host' },
            ]}
          />
          {scope === 'host' ? (
            <Field label="Host" required hint={inventory.data && hosts.length === 0 ? 'Nenhum host com ativos de IA no inventário.' : 'Hosts com ativos de IA no inventário.'}>
              <select value={device} onChange={(e) => { setDevice(e.target.value); setDone(null); }} required>
                <option value="">Escolha o host</option>
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name}
                  </option>
                ))}
              </select>
            </Field>
          ) : null}
          <label className="ai-check">
            <input type="checkbox" checked={names} onChange={(e) => { setNames(e.target.checked); setDone(null); }} />
            <span>
              Incluir o nome do host
              <span className="ai-check-hint">Sem esta opção, o dispositivo sai só pelo id.</span>
            </span>
          </label>
        </div>
        {ready ? (
          <Loadable state={summary} skeleton="lines">
            {(s) =>
              s.available === false ? (
                <p className="state state-warning" role="status">
                  O Data Lake está indisponível agora: a AI-BOM e o resumo saem quando ele voltar.
                </p>
              ) : (
                <section className="ai-panel-section" aria-label="Resumo da AI-BOM">
                  <KeyValue
                    items={[
                      ['Componentes', formatNumber(s.components)],
                      ['Serviços', formatNumber(s.services)],
                      ['Dependências declaradas', formatNumber(s.dependencies)],
                      ['Versão do esquema', `CycloneDX ${s.spec_version}`],
                      ['Esquema', s.schema_url ? <Mono key="u">{s.schema_url}</Mono> : null],
                      ['SHA-256 do esquema', <Sha256 key="sh" value={s.schema_sha256} copy />],
                      ['Propriedades próprias', s.extensions.length ? plural(s.extensions.length, 'propriedade segark:', 'propriedades segark:') : 'nenhuma'],
                      ['Gerado em', <Time key="g" value={s.generated_at} />],
                    ]}
                  />
                </section>
              )
            }
          </Loadable>
        ) : (
          <p className="muted small">Escolha o host para ver o resumo.</p>
        )}
        <InlineError error={error} />
        <div className="button-row">
          <Button variant="primary" onClick={exportNow} disabled={!ready || busy || lakeDown}>
            <Icon name="download" size={14} /> {busy ? 'Exportando…' : 'Exportar AI-BOM'}
          </Button>
        </div>
        <p className="small" role="status">
          {done ? (
            <>
              AI-BOM exportada: <Mono>{done}</Mono>.
            </>
          ) : unavailable ? (
            'O Data Lake está indisponível agora: a AI-BOM sai quando ele voltar.'
          ) : null}
        </p>
      </div>
    </Card>
  );
}

// ----------------------------------------------------------------------------- controles

function ControlsSection() {
  const auth = useAuth();
  const admin = auth.can('admin');
  const page = useAsync((signal) => supplyChainApi.controls(signal), []);
  const [editing, setEditing] = useState<ControlItem | null>(null);
  return (
    <>
      <p className="state state-warning ai-disclaimer" role="note">
        <Icon name="warning" size={14} /> <strong>{CONTROL_DISCLAIMER}</strong>{' '}
        {page.data?.disclaimer && page.data.disclaimer !== CONTROL_DISCLAIMER ? page.data.disclaimer : null}
      </p>
      <Loadable state={page} skeleton="table">
        {(d) => (
          <>
            <Frameworks d={d} />
            {d.items.length === 0 ? (
              <p className="muted">Nenhum controle no catálogo.</p>
            ) : (
              <div className="table-wrap">
                <CardTable className="table table-dense ai-controls">
                  <caption className="sr-only">Controles e a evidência do produto que ajuda em cada um</caption>
                  <thead>
                    <tr>
                      <th scope="col">Evidência do produto</th>
                      <th scope="col">Referências</th>
                      <th scope="col">Escopo e exceções</th>
                      <th scope="col">Responsável e validade</th>
                      {admin ? <th scope="col"><span className="sr-only">Ações</span></th> : null}
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((c) => (
                      <ControlRow key={c.id} c={c} frameworks={d.frameworks} admin={admin} selected={editing?.id === c.id} onEdit={() => setEditing(c)} />
                    ))}
                  </tbody>
                </CardTable>
              </div>
            )}
          </>
        )}
      </Loadable>
      {editing ? (
        <ControlPanel
          key={editing.id}
          item={editing}
          onClose={() => setEditing(null)}
          onSaved={(saved) => {
            setEditing(saved);
            page.setData((cur) => (cur ? { ...cur, items: cur.items.map((i) => (i.id === saved.id ? saved : i)) } : cur));
          }}
        />
      ) : null}
    </>
  );
}

function Frameworks({ d }: { d: ControlCatalog }) {
  return (
    <section className="ai-panel-section">
      <h2 className="ai-section-title">Referências e versões fixadas</h2>
      <ul className="ai-plain-list ai-frameworks">
        {d.frameworks.map((f) => (
          <li key={f.id}>
            <strong>{f.name}</strong> {f.version}
            {!f.verified ? (
              <>
                {' '}
                <Badge tone="warning">não verificado na fonte primária</Badge>
              </>
            ) : null}
            {f.note ? <span className="muted small"> {f.note}</span> : null}
          </li>
        ))}
      </ul>
      <p className="muted small">
        Catálogo <Mono>{d.catalog_version}</Mono>
      </p>
    </section>
  );
}

function ControlRow({
  c,
  frameworks,
  admin,
  selected,
  onEdit,
}: {
  c: ControlItem;
  frameworks: ControlFramework[];
  admin: boolean;
  selected: boolean;
  onEdit: () => void;
}) {
  const fw = (id: string) => frameworks.find((f) => f.id === id);
  return (
    <tr className={selected ? 'row-selected' : undefined}>
      <td className="cell-main">
        <strong>{c.title}</strong>
        <div className="cell-sub">{c.evidence}</div>
      </td>
      <td>
        <ul className="ai-plain-list ai-refs">
          {c.mappings.map((m) => {
            const f = fw(m.framework);
            return (
              <li key={m.framework}>
                <span className="ai-ref-fw">{f?.name ?? m.framework}</span> {m.refs.join('; ')}
                {f && !f.verified ? <span className="muted small"> (não verificado)</span> : null}
              </li>
            );
          })}
        </ul>
      </td>
      <td className="cell-stack">
        {c.scope || <span className="muted">sem escopo</span>}
        {c.exceptions ? <div className="cell-sub">Exceções: {c.exceptions}</div> : null}
      </td>
      <td className="cell-stack">
        <Badge tone={CONTROL_STATUS_TONE[c.status] ?? 'neutral'}>{CONTROL_STATUS_LABEL[c.status] ?? c.status}</Badge>
        <div className="cell-sub">{c.owner ? c.owner : 'Sem responsável'}</div>
        {c.valid_until ? (
          <div className="cell-sub">
            até <Time value={c.valid_until} />
          </div>
        ) : null}
      </td>
      {admin ? (
        <td>
          <Button size="sm" onClick={onEdit} aria-label={`Editar o controle ${c.title}`}>
            Editar…
          </Button>
        </td>
      ) : null}
    </tr>
  );
}

function ControlPanel({ item, onClose, onSaved }: { item: ControlItem; onClose: () => void; onSaved: (c: ControlItem) => void }) {
  const [scope, setScope] = useState(item.scope ?? '');
  const [exceptions, setExceptions] = useState(item.exceptions ?? '');
  const [owner, setOwner] = useState(item.owner ?? '');
  const [until, setUntil] = useState(isoToLocal(item.valid_until));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      const r = await supplyChainApi.updateControl(item.id, {
        scope: scope.trim() || null,
        exceptions: exceptions.trim() || null,
        owner: owner.trim() || null,
        valid_until: localToIso(until) || null,
      });
      setSaved(true);
      onSaved(r);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <SidePanel label="Controle" title={item.title} onClose={onClose} focusKey={item.id}>
      <p className="small">{item.evidence}</p>
      <KeyValue
        items={[
          ['Situação', <Badge key="s" tone={CONTROL_STATUS_TONE[item.status] ?? 'neutral'}>{CONTROL_STATUS_LABEL[item.status] ?? item.status}</Badge>],
          ['Atualizado', item.updated_at ? <span key="u"><Time value={item.updated_at} />{item.updated_by?.name ? ` por ${item.updated_by.name}` : ''}</span> : null],
        ]}
      />
      <form className="stack ai-control-form" onSubmit={submit}>
        <Field label="Escopo" hint="A que parte da organização esta evidência se aplica.">
          <textarea value={scope} onChange={(e) => setScope(e.target.value)} rows={2} maxLength={1000} />
        </Field>
        <Field label="Exceções" hint="O que fica de fora e por quê.">
          <textarea value={exceptions} onChange={(e) => setExceptions(e.target.value)} rows={2} maxLength={1000} />
        </Field>
        <Field label="Responsável">
          <input value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={200} autoComplete="off" />
        </Field>
        <Field label="Validade" hint="Depois dela, o controle aparece como vencido.">
          <DateTimeInput value={until} onChange={setUntil} />
        </Field>
        <InlineError error={error} />
        <p className="small" role="status">
          {saved ? 'Controle salvo.' : null}
        </p>
        <div className="button-row">
          <Button type="submit" variant="primary" size="sm" disabled={busy}>
            {busy ? 'Salvando…' : 'Salvar o controle'}
          </Button>
        </div>
      </form>
    </SidePanel>
  );
}
