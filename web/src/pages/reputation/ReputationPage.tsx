/** "Reputação de arquivos" (W3.7): the tenant's block and allow lists by SHA-256 and the verdict the
 * platform answers to the agents' cloud lookups (docs/features/reputation.md).
 *
 * * Block: one administrator, effective at once (incident response), confirmed in the page; the
 *   platform recompiles the av_blocklist chunk of every device.
 * * Allow: four eyes — the entry waits for a second, independent administrator.
 * * Lookup: what an agent would receive for a hash, why (source), and the hash's history. */
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import {
  blindedText,
  normaliseSha256,
  reputationApi,
  scoreBand,
  SHA256_RE,
  type HashEntry,
  type HashEntryState,
  type HashList,
  type VerdictResponse,
} from '../../api/reputation';
import { policiesApi } from '../../api/policies';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { CopyButton } from '../../components/CopyButton';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Icon } from '../../components/icons';
import { Tabs } from '../../components/Tabs';
import {
  AlertStatusBadge,
  Badge,
  Card,
  CheckboxGroup,
  CursorPager,
  Field,
  InlineError,
  KeyValue,
  Loadable,
  Mono,
  PageHeader,
  SeverityBadge,
  Time,
  type Tone,
} from '../../components/ui';
import { IntelFeedCard } from './IntelFeedCard';
import { SuppressionsCard } from './SuppressionsCard';
import { useAsync, type AsyncState } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatNumber, isoToLocalInput, localInputToIso, plural } from '../../lib/format';
import {
  HASH_LIST_LABEL,
  HASH_STATE_LABEL,
  SCORE_BAND_LABEL,
  THREAT_SOURCE_LABEL,
  VERDICT_CATEGORY_LABEL,
  VERDICT_SOURCE_LABEL,
  VERDICT_STATUS_LABEL,
  label,
} from '../../lib/labels';
import './reputation.css';
import { DateTimeInput } from '../../components/DateTimeInput';
import { CardTable } from '../../components/CardTable';

type ReputationView = 'hashes' | 'lookup' | 'suppressions';
const VIEW_TABS = [
  { key: 'hashes', label: 'Listas de hashes' },
  { key: 'lookup', label: 'Consultar hash' },
  { key: 'suppressions', label: 'Supressões' },
] satisfies { key: ReputationView; label: string }[];

const LIMIT = 50;
const STATES: HashEntryState[] = ['active', 'pending_approval', 'rejected', 'removed'];
const DEFAULT_STATES: HashEntryState[] = ['active', 'pending_approval'];
const DEFAULT_BLOCK_NAME = 'Blocked by Administrator';
const SCORE_RANGE: Record<HashList, { min: number; max: number; default: number }> = {
  block: { min: 0, max: 19, default: 0 },
  allow: { min: 70, max: 100, default: 100 },
};

/** Score and its band, e.g. "0 · Malware". */
export function scoreText(score: number | string | null | undefined): string {
  const n = typeof score === 'string' ? (score.trim() === '' ? NaN : Number(score)) : (score ?? NaN);
  if (Number.isNaN(n)) return '—';
  return `${n} · ${label(SCORE_BAND_LABEL, scoreBand(n))}`;
}

/**
 * Where a "Restaurar e permitir" entry applies and that it also travels in the signed exclusions (the page's own
 * entries reach the agents through the cloud lookup only). Null for those.
 */
export function policyAllowText(e: HashEntry): string | null {
  if (!e.policy_allow) return null;
  const where =
    e.scope === 'device'
      ? `dispositivo ${e.scope_hostname || e.scope_target || ''}`.trim()
      : e.scope === 'group'
        ? `grupo ${e.scope_target ?? ''}`.trim()
        : 'toda a organização';
  return `Da quarentena · na política assinada · ${where}`;
}

function shortHash(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 16)}…` : sha;
}

function stateBadge(e: HashEntry): { tone: Tone; text: string } {
  if (e.state === 'active' && e.expired) return { tone: 'neutral', text: 'Expirado' };
  switch (e.state) {
    case 'active':
      return { tone: 'success', text: HASH_STATE_LABEL.active };
    case 'pending_approval':
      return { tone: 'pending', text: HASH_STATE_LABEL.pending_approval };
    case 'rejected':
      return { tone: 'danger', text: HASH_STATE_LABEL.rejected };
    default:
      return { tone: 'neutral', text: label(HASH_STATE_LABEL, e.state) };
  }
}

function ListBadge({ list }: { list: HashList | string }) {
  return <Badge tone={list === 'block' ? 'danger' : 'success'}>{label(HASH_LIST_LABEL, list)}</Badge>;
}

function EntryState({ entry }: { entry: HashEntry }) {
  const s = stateBadge(entry);
  return <Badge tone={s.tone}>{s.text}</Badge>;
}

interface Prefill {
  list: HashList;
  sha256: string;
  name: string;
  comment: string;
  /** Changes on every prefill so the form is re-created with the new values. */
  key: number;
}

function prefillFromParams(params: URLSearchParams): Prefill {
  const kind = params.get('new');
  return {
    list: kind === 'allow' ? 'allow' : 'block',
    sha256: kind ? normaliseSha256(params.get('sha256') ?? '') : '',
    name: (params.get('name') ?? '').slice(0, 128),
    comment: (params.get('comment') ?? '').slice(0, 256),
    key: 0,
  };
}

function statesFromParams(params: URLSearchParams): HashEntryState[] {
  if (!params.has('state')) return [...DEFAULT_STATES];
  return (params.get('state') ?? '')
    .split(',')
    .filter((s): s is HashEntryState => (STATES as string[]).includes(s));
}

export function ReputationPage() {
  usePageTitle('Reputação de arquivos');
  const auth = useAuth();
  const isAdmin = auth.can('admin');
  const [params, setParams] = useSearchParams();
  const listFilter = (params.get('list') ?? '') as HashList | '';
  const states = useMemo(() => statesFromParams(params), [params]);
  const q = params.get('q') ?? '';
  const lookupSha = params.get('new') ? '' : normaliseSha256(params.get('sha256') ?? '');
  const viewParam = params.get('view');
  const view: ReputationView = viewParam === 'lookup' || viewParam === 'suppressions'
    ? viewParam
    : !viewParam && lookupSha ? 'lookup' : 'hashes';
  const [entryOpen, setEntryOpen] = useState(() => !!params.get('new'));
  const [entryBusy, setEntryBusy] = useState(false);
  const [prefill, setPrefill] = useState<Prefill>(() => prefillFromParams(params));
  const prefillKey = `${params.get('new') ?? ''}|${params.get('sha256') ?? ''}|${params.get('name') ?? ''}|${params.get('comment') ?? ''}`;
  useEffect(() => {
    if (params.get('new')) {
      setPrefill((p) => ({ ...prefillFromParams(params), key: p.key + 1 }));
      setEntryOpen(true);
    }
    // Only a new prefill link (`?new=`) re-fills the form.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [prefillKey]);

  const stateCsv = states.join(',');
  const query = useMemo(
    () => ({ list: listFilter || undefined, state: stateCsv, q: q.trim() || undefined }),
    [listFilter, stateCsv, q],
  );
  const [cursors, setCursors] = useState<string[]>([]);
  useEffect(() => setCursors([]), [query]);
  const cursor = cursors[cursors.length - 1];
  const list = useAsync((signal) => reputationApi.list({ ...query, limit: LIMIT, cursor }, signal), [query, cursor]);
  const verdict = useAsync((signal) => reputationApi.verdict(lookupSha, signal), [lookupSha], {
    enabled: SHA256_RE.test(lookupSha),
  });
  const counts = list.data?.counts;
  // What the cloud blinded on the agents lately (ClickHouse): optional, the page works without it.
  const blinded = useAsync((signal) => reputationApi.silenced(signal), []);


  const update = (change: Record<string, string | null>) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current);
        for (const [k, v] of Object.entries(change)) {
          if (v === null) next.delete(k);
          else next.set(k, v);
        }
        return next;
      },
      { replace: true },
    );

  const reloadAll = () => {
    list.reload();
    blinded.reload();
    if (SHA256_RE.test(lookupSha)) verdict.reload();
  };

  const openLookup = (sha: string) => update({ view: 'lookup', sha256: sha, new: null, name: null, comment: null });
  const startEntry = (kind: HashList, sha256 = '', name = '', comment = '') => {
    setPrefill((p) => ({ list: kind, sha256, name, comment, key: p.key + 1 }));
    setEntryOpen(true);
  };
  const closeEntry = () => {
    if (entryBusy) return;
    setEntryOpen(false);
    if (params.get('new')) update({ new: null, sha256: null, name: null, comment: null });
  };

  return (
    <div className="reputation-page">
      <PageHeader
        title="Reputação de arquivos"
        subtitle="Consulte vereditos e gerencie bloqueios e permissões por SHA-256."
        icon="reputation"
        breadcrumbs={[{ label: 'Proteção' }, { label: 'Reputação de arquivos' }]}
        actions={isAdmin ? (
          <button type="button" className="btn btn-primary" onClick={() => startEntry(listFilter === 'allow' ? 'allow' : 'block')}>
            <Icon name="plus" /> Adicionar hash
          </button>
        ) : undefined}
      />
      <IntelFeedCard />

      <div className="rep-workspace">
        <Tabs
          label="Reputação de arquivos"
          tabs={VIEW_TABS}
          current={view}
          onChange={(next) => update({ view: next })}
        >
          {view === 'hashes' ? (
            <>
              <div className="rep-summary" role="group" aria-label="Resumo das listas">
                <button type="button" className="rep-metric" aria-pressed={listFilter === 'block' && stateCsv === 'active'}
                  onClick={() => update({ list: 'block', state: 'active' })}>
                  <span className="rep-metric-icon rep-metric-block"><Icon name="lock" size={18} /></span>
                  <span><span className="rep-metric-label">Bloqueados</span><strong>{counts ? formatNumber(counts.block) : '—'}</strong></span>
                </button>
                <button type="button" className="rep-metric" aria-pressed={listFilter === 'allow' && stateCsv === 'active'}
                  onClick={() => update({ list: 'allow', state: 'active' })}>
                  <span className="rep-metric-icon rep-metric-allow"><Icon name="shieldCheck" size={18} /></span>
                  <span><span className="rep-metric-label">Permitidos</span><strong>{counts ? formatNumber(counts.allow) : '—'}</strong></span>
                </button>
                <button type="button" className="rep-metric" aria-pressed={listFilter === '' && stateCsv === 'pending_approval'}
                  onClick={() => update({ list: null, state: 'pending_approval' })}>
                  <span className="rep-metric-icon rep-metric-pending"><Icon name="clock" size={18} /></span>
                  <span><span className="rep-metric-label">Aguardando aprovação</span><strong>{counts ? formatNumber(counts.pending) : '—'}</strong></span>
                </button>
              </div>
              <Card title="Entradas de reputação">
                <div className="rep-toolbar">
                  <SearchBox value={q} onSearch={(text) => update({ q: text.trim() || null })} />
                  <Field label="Lista">
                    <select value={listFilter} onChange={(e) => update({ list: e.target.value || null })}>
                      <option value="">Todas</option>
                      <option value="block">Bloqueados</option>
                      <option value="allow">Permitidos</option>
                    </select>
                  </Field>
                  <details className="rep-state-filter">
                    <summary className="btn"><Icon name="filter" /> Estado <span className="rep-filter-count">{states.length}</span></summary>
                    <div className="rep-state-options">
                      <CheckboxGroup
                        legend="Filtrar por estado"
                        options={STATES.map((s) => ({ value: s, label: label(HASH_STATE_LABEL, s) }))}
                        value={states}
                        onChange={(next) => update({ state: STATES.filter((s) => next.includes(s)).join(',') })}
                      />
                    </div>
                  </details>
                  <button type="button" className="btn btn-icon" title="Atualizar" aria-label="Atualizar" onClick={reloadAll}>
                    <Icon name="refresh" />
                  </button>
                  {listFilter || q || stateCsv !== DEFAULT_STATES.join(',') ? (
                    <button type="button" className="link-button rep-reset" onClick={() => update({ list: null, state: null, q: null })}>
                      Limpar filtros
                    </button>
                  ) : null}
                </div>
                <Loadable
                  state={list}
                  isEmpty={(d) => d.items.length === 0 && cursors.length === 0}
                  empty="Nenhuma entrada com estes filtros."
                  loadingText="Carregando as listas…"
                >
                  {(d) => (
                    <>
                      <EntriesTable entries={d.items} me={auth.user?.id} isAdmin={isAdmin} onChanged={reloadAll} onLookup={openLookup} />
                      <CursorPager
                        page={cursors.length}
                        hasNext={!!d.next_cursor}
                        onPrevious={() => setCursors((c) => c.slice(0, -1))}
                        onNext={() => {
                          if (d.next_cursor) setCursors((c) => [...c, d.next_cursor as string]);
                        }}
                      />
                    </>
                  )}
                </Loadable>
              </Card>
            </>
          ) : null}
          {view === 'lookup' ? (
            <LookupCard sha256={lookupSha} onLookup={openLookup} state={verdict} isAdmin={isAdmin} onStart={startEntry} />
          ) : null}
          {view === 'suppressions' ? (
            <div className="stack">
              <SuppressionsCard isAdmin={isAdmin} />
              <CloudEffects state={blinded} />
            </div>
          ) : null}
        </Tabs>
      </div>
      {isAdmin && entryOpen ? (
        <Modal title="Adicionar hash" onClose={closeEntry}>
          <Tabs
            label="Tipo de entrada"
            tabs={[
              { key: 'block', label: 'Bloquear hash' },
              { key: 'allow', label: 'Permitir hash' },
            ]}
            current={prefill.list}
            onChange={(kind) => {
              if (!entryBusy) setPrefill((p) => ({ ...p, list: kind, key: p.key + 1 }));
            }}
          >
            <EntryForm
              key={prefill.key}
              kind={prefill.list}
              initial={prefill}
              onBusy={setEntryBusy}
              onCreated={() => {
                setEntryOpen(false);
                if (params.get('new')) update({ new: null, sha256: null, name: null, comment: null });
                reloadAll();
              }}
            />
          </Tabs>
        </Modal>
      ) : null}
    </div>
  );
}

function CloudEffects({ state }: { state: AsyncState<Awaited<ReturnType<typeof reputationApi.silenced>>> }) {
  return (
    <Card title="Efeito da reputação em nuvem">
      <Loadable state={state} loadingText="Carregando…">
        {(data) => data.available ? (
          <KeyValue items={[
            ['Período', plural(data.days, 'dia', 'dias')],
            ['Detecções silenciadas', formatNumber(data.silent ?? 0)],
            ['Detecções anuladas', formatNumber(data.voided ?? 0)],
          ]} />
        ) : <p className="muted">Estatísticas indisponíveis.</p>}
      </Loadable>
    </Card>
  );
}

function SearchBox({ value, onSearch }: { value: string; onSearch: (text: string) => void }) {
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  return (
    <form
      className="rep-search"
      role="search"
      aria-label="Buscar nas listas"
      onSubmit={(e) => {
        e.preventDefault();
        onSearch(text);
      }}
    >
      <div className="rep-search-input">
        <Icon name="search" size={17} />
        <input
          type="search"
          aria-label="Texto"
          placeholder="Buscar por hash, nome ou comentário"
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            if (!e.target.value && value) onSearch('');
          }}
          maxLength={128}
        />
      </div>
      <button type="submit" className="btn">Buscar</button>
    </form>
  );
}

// ------------------------------------------------------------------ table

function EntriesTable({
  entries,
  me,
  isAdmin,
  onChanged,
  onLookup,
}: {
  entries: HashEntry[];
  me: string | undefined;
  isAdmin: boolean;
  onChanged: () => void;
  onLookup: (sha256: string) => void;
}) {
  return (
    <div className="table-wrap">
      <CardTable className="table table-dense">
        <caption className="sr-only">Entradas das listas de reputação</caption>
        <thead>
          <tr>
            <th scope="col">Arquivo / SHA-256</th>
            <th scope="col">Decisão</th>
            <th scope="col">Estado</th>
            <th scope="col">Registro</th>
            <th scope="col">Expira em</th>
            {isAdmin ? <th scope="col"><span className="sr-only">Ações</span></th> : null}
          </tr>
        </thead>
        <tbody>
          {entries.map((e) => (
            <tr key={e.id}>
              <td className="rep-file">
                <strong>{e.name || (e.list === 'block' ? DEFAULT_BLOCK_NAME : '—')}</strong>
                <button
                  type="button"
                  className="link-button mono"
                  title={e.sha256}
                  aria-label={`Consultar o hash ${shortHash(e.sha256)}`}
                  onClick={() => onLookup(e.sha256)}
                >
                  {shortHash(e.sha256)}
                </button>
              </td>
              <td>
                <ListBadge list={e.list} />
                <span className="rep-secondary">{scoreText(e.score)}</span>
                {policyAllowText(e) ? <span className="rep-secondary">{policyAllowText(e)}</span> : null}
              </td>
              <td>
                <EntryState entry={e} />
                {e.state === 'rejected' && e.reject_reason ? <span className="rep-secondary">{e.reject_reason}</span> : null}
              </td>
              <td className="rep-comment">
                <span>{e.comment || '—'}</span>
                <span className="rep-secondary">{e.created_by?.username ?? '—'} · <Time value={e.created_at} /></span>
              </td>
              <td><Time value={e.expires_at} fallback="Sem expiração" /></td>
              {isAdmin ? <td><RowActions entry={e} me={me} onChanged={onChanged} /></td> : null}
            </tr>
          ))}
        </tbody>
      </CardTable>
    </div>
  );
}

function RowActions({ entry, me, onChanged }: { entry: HashEntry; me: string | undefined; onChanged: () => void }) {
  const notify = useNotify();
  const short = shortHash(entry.sha256);
  const own = !!me && entry.created_by?.id === me;
  const live = entry.state === 'active' || entry.state === 'pending_approval';
  const done = (text: string) => (result: unknown) => {
    const changed = (result as { devices_changed?: number } | undefined)?.devices_changed;
    notify('success', changed ? `${text} ${plural(changed, 'dispositivo recebe', 'dispositivos recebem')} a nova política.` : text);
    onChanged();
  };
  return (
    <span className="button-row rep-actions">
      {entry.state === 'pending_approval' ? (
        <>
          <ConfirmButton
            small
            tone="primary"
            label="Aprovar"
            title={`Aprovar a permissão de ${short}?`}
            description={
              <>
                A partir da aprovação a plataforma responde nota {entry.score} ({label(SCORE_BAND_LABEL, scoreBand(entry.score))})
                para este hash: o motor do agente deixa de bloquear o arquivo
                {entry.score >= 90 ? ' e a detecção é anulada' : ' (detecção silenciosa)'}.
              </>
            }
            confirmLabel="Aprovar"
            disabled={own}
            disabledReason="Regra dos quatro olhos: outro administrador precisa aprovar o que você pediu."
            onConfirm={() => reputationApi.approve(entry.id)}
            onDone={done('Permissão aprovada.')}
          />
          <ConfirmButton
            small
            label="Rejeitar"
            title={`Rejeitar a permissão de ${short}?`}
            reason={{ label: 'Motivo (opcional)', maxLength: 1000 }}
            confirmLabel="Rejeitar"
            onConfirm={(reason) => reputationApi.reject(entry.id, reason || undefined)}
            onDone={done('Permissão rejeitada.')}
          />
        </>
      ) : null}
      {live ? <EditButton entry={entry} onChanged={onChanged} /> : null}
      {live ? (
        <ConfirmButton
          small
          tone="danger"
          label="Remover"
          title={`Remover ${short} da lista de ${entry.list === 'block' ? 'bloqueio' : 'permissão'}?`}
          description={
            entry.list === 'block'
              ? 'Os agentes deixam de bloquear este hash quando aplicarem a nova política, e a consulta à nuvem deixa de responder malware para ele.'
              : 'A consulta à nuvem deixa de responder "permitido" para este hash (em até a validade do cache do agente).'
          }
          confirmLabel="Remover"
          onConfirm={() => reputationApi.remove(entry.id)}
          onDone={done('Entrada removida.')}
        />
      ) : null}
    </span>
  );
}

function EditButton({ entry, onChanged }: { entry: HashEntry; onChanged: () => void }) {
  const notify = useNotify();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState(entry.name ?? '');
  const [comment, setComment] = useState(entry.comment);
  const [expires, setExpires] = useState(isoToLocalInput(entry.expires_at));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const close = () => {
    if (busy) return;
    setOpen(false);
    setError(null);
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!comment.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const body: { name?: string | null; comment?: string; expires_at?: string | null } = {};
      if (name.trim() !== (entry.name ?? '')) body.name = name.trim() || null;
      if (comment.trim() !== entry.comment) body.comment = comment.trim();
      const iso = expires ? (localInputToIso(expires) ?? null) : null;
      if (isoToLocalInput(iso) !== isoToLocalInput(entry.expires_at)) body.expires_at = iso;
      const res = await reputationApi.patch(entry.id, body);
      setBusy(false);
      setOpen(false);
      notify('success', res?.devices_changed ? `Entrada atualizada. ${plural(res.devices_changed, 'dispositivo recebe', 'dispositivos recebem')} a nova política.` : 'Entrada atualizada.');
      onChanged();
    } catch (err) {
      setBusy(false);
      setError(err);
    }
  };
  return (
    <>
      <button type="button" className="btn btn-small" onClick={() => setOpen(true)}>
        Editar
      </button>
      {open ? (
        <Modal title={`Editar ${shortHash(entry.sha256)}`} onClose={close}>
          <form onSubmit={submit} className="stack" aria-label="Editar entrada">
            <Field label="Nome">
              <input value={name} onChange={(e) => setName(e.target.value)} maxLength={128} />
            </Field>
            <Field label="Comentário (obrigatório)">
              <input value={comment} onChange={(e) => setComment(e.target.value)} maxLength={256} required />
            </Field>
            <Field
              label="Expira em (opcional)"
              hint={
                entry.list === 'allow' && entry.state === 'active'
                  ? 'Numa permissão ativa só é possível antecipar a validade; estender exige uma nova entrada aprovada.'
                  : undefined
              }
            >
              <DateTimeInput value={expires} onChange={setExpires} />
            </Field>
            <InlineError error={error} />
            <div className="modal-actions">
              <button type="button" className="btn" onClick={close} disabled={busy}>
                Voltar
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy || !comment.trim()}>
                {busy ? 'Aguarde…' : 'Salvar'}
              </button>
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

// ------------------------------------------------------------------ new entry

function EntryForm({ kind, initial, onBusy, onCreated }: {
  kind: HashList;
  initial: Prefill;
  onBusy: (busy: boolean) => void;
  onCreated: () => void;
}) {
  const notify = useNotify();
  const range = SCORE_RANGE[kind];
  const [sha256, setSha256] = useState(initial.list === kind ? initial.sha256 : '');
  const [name, setName] = useState(initial.list === kind ? initial.name : '');
  const [comment, setComment] = useState(initial.list === kind ? initial.comment : '');
  const [score, setScore] = useState(String(range.default));
  const [expires, setExpires] = useState('');
  const [step, setStep] = useState<'edit' | 'confirm'>('edit');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const isBlock = kind === 'block';
  const verb = isBlock ? 'bloqueio' : 'permissão';
  // A permission waits for another administrator only in companies that require a second approval.
  const settings = useAsync((signal) => policiesApi.settings(signal), []);
  const waits = settings.data?.require_second_approval ?? false;

  const sha = normaliseSha256(sha256);
  const scoreNum = Number(score);
  const expiresIso = expires ? localInputToIso(expires) : undefined;

  const review = (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!SHA256_RE.test(sha)) {
      setLocalError('O SHA-256 precisa ter 64 caracteres hexadecimais.');
      return;
    }
    if (!comment.trim()) {
      setLocalError('Informe o comentário (por exemplo, o número do incidente).');
      return;
    }
    if (!Number.isInteger(scoreNum) || scoreNum < range.min || scoreNum > range.max) {
      setLocalError(`A nota de ${verb} vai de ${range.min} a ${range.max}.`);
      return;
    }
    if (expires && (!expiresIso || new Date(expiresIso).getTime() <= Date.now())) {
      setLocalError('A validade precisa ser uma data futura.');
      return;
    }
    setLocalError(null);
    setStep('confirm');
  };

  const submit = async () => {
    setBusy(true);
    onBusy(true);
    setError(null);
    try {
      const res = await reputationApi.create({
        sha256: sha,
        list: kind,
        score: scoreNum,
        name: name.trim() || undefined,
        comment: comment.trim(),
        expires_at: expiresIso ?? null,
      });
      if (isBlock) {
        notify(
          'success',
          `Hash bloqueado.${res?.devices_changed ? ` ${plural(res.devices_changed, 'dispositivo recebe', 'dispositivos recebem')} a nova lista de bloqueio.` : ''}`,
        );
      } else {
        notify(
          'success',
          res?.state === 'pending_approval'
            ? 'Permissão registrada: aguardando a aprovação de outro administrador.'
            : 'Permissão em vigor: a nuvem já responde a nova nota para este hash.',
        );
      }
      onCreated();
    } catch (err) {
      setError(err);
      setStep('edit');
    } finally {
      setBusy(false);
      onBusy(false);
    }
  };

  if (step === 'confirm') {
    return (
      <section className="stack rep-confirm" aria-label={isBlock ? 'Confirmar bloqueio' : 'Confirmar permissão'}>
        <p className="state state-warning" role="status">
          {isBlock
            ? 'A nuvem classifica o hash como malware. Os agentes aplicam o bloqueio ao receber a política, respeitando as exclusões.'
            : waits
              ? 'A permissão só entra em vigor quando outro administrador, independente de você, aprovar.'
              : 'A permissão entra em vigor ao confirmar: o motor dos agentes deixa de bloquear este arquivo.'}
        </p>
        <KeyValue
          items={[
            ['SHA-256', <Mono key="s">{sha}</Mono>],
            ['Lista', label(HASH_LIST_LABEL, kind)],
            ['Nota', scoreText(scoreNum)],
            ['Nome', name.trim() || (isBlock ? DEFAULT_BLOCK_NAME : null)],
            ['Comentário', comment.trim()],
            ['Expira em', expiresIso ? <Time key="e" value={expiresIso} /> : 'Sem validade'],
          ]}
        />
        <InlineError error={error} />
        <div className="button-row">
          <button type="button" className="btn" onClick={() => setStep('edit')} disabled={busy}>
            Voltar
          </button>
          <button type="button" className={`btn ${isBlock ? 'btn-danger' : 'btn-primary'}`} onClick={submit} disabled={busy}>
            {busy ? 'Aguarde…' : isBlock ? 'Confirmar bloqueio' : waits ? 'Pedir aprovação' : 'Confirmar permissão'}
          </button>
        </div>
      </section>
    );
  }

  return (
    <form onSubmit={review} className="stack" aria-label={isBlock ? 'Bloquear hash' : 'Permitir hash'} noValidate>
      <Field label="SHA-256" hint="64 caracteres hexadecimais">
        <input
          value={sha256}
          onChange={(e) => setSha256(e.target.value)}
          maxLength={80}
          spellCheck={false}
          autoComplete="off"
          className="mono"
          required
        />
      </Field>
      <div className="grid grid-2">
        <Field label="Nome" hint={isBlock ? `Padrão: ${DEFAULT_BLOCK_NAME}` : 'Opcional (por exemplo, o produto).'}>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={128}
            placeholder={isBlock ? DEFAULT_BLOCK_NAME : undefined}
          />
        </Field>
        <Field label={`Nota (${range.min}–${range.max})`} hint={scoreText(Number.isFinite(scoreNum) ? scoreNum : null)}>
          <input type="number" min={range.min} max={range.max} step={1} value={score} onChange={(e) => setScore(e.target.value)} />
        </Field>
      </div>
      <Field label="Comentário (obrigatório)" hint="Motivo ou referência do incidente.">
        <input value={comment} onChange={(e) => setComment(e.target.value)} maxLength={256} required />
      </Field>
      <Field label="Expira em (opcional)" hint="Em branco, vigora até a remoção.">
        <DateTimeInput value={expires} onChange={setExpires} />
      </Field>
      {localError ? (
        <div className="inline-error" role="alert">
          {localError}
        </div>
      ) : null}
      <InlineError error={error} />
      <div>
        <button type="submit" className={`btn ${isBlock ? 'btn-danger' : 'btn-primary'}`}>
          {isBlock ? 'Revisar bloqueio' : 'Revisar permissão'}
        </button>
      </div>
    </form>
  );
}

// ------------------------------------------------------------------ lookup

function LookupCard({
  sha256,
  onLookup,
  state,
  isAdmin,
  onStart,
}: {
  sha256: string;
  onLookup: (sha256: string) => void;
  state: AsyncState<VerdictResponse>;
  isAdmin: boolean;
  onStart: (kind: HashList, sha256: string) => void;
}) {
  const [text, setText] = useState(sha256);
  const [localError, setLocalError] = useState<string | null>(null);
  useEffect(() => setText(sha256), [sha256]);
  const valid = SHA256_RE.test(sha256);
  return (
    <Card title="Consultar hash">
      <form
        className="inline-form"
        role="search"
        aria-label="Consultar a reputação de um hash"
        onSubmit={(e) => {
          e.preventDefault();
          const sha = normaliseSha256(text);
          if (!SHA256_RE.test(sha)) {
            setLocalError('O SHA-256 precisa ter 64 caracteres hexadecimais.');
            return;
          }
          setLocalError(null);
          onLookup(sha);
        }}
      >
        <Field label="SHA-256 a consultar">
          <input value={text} onChange={(e) => setText(e.target.value)} className="mono" spellCheck={false} autoComplete="off" maxLength={80} />
        </Field>
        <button type="submit" className="btn btn-primary">
          Consultar
        </button>
      </form>
      {localError ? (
        <div className="inline-error" role="alert">
          {localError}
        </div>
      ) : null}
      {valid ? (
        <Loadable state={state} loadingText="Consultando…">
          {(v) => <VerdictView data={v} isAdmin={isAdmin} onStart={onStart} />}
        </Loadable>
      ) : null}
    </Card>
  );
}

/** What the SEGARK feed answers for the hash: prevention only where a policy turns it on. */
function FeedNote({ feed }: { feed: NonNullable<VerdictResponse['intel_feed']> }) {
  const verdict = label(VERDICT_CATEGORY_LABEL, feed.verdict);
  return (
    <div className="stack" role="note" aria-label="Pacote global SEGARK">
      <p>
        Sem a prevenção da política, o agente recebe a nota {feed.alert_score} (sem classificação) e a plataforma abre o
        alerta. Nos dispositivos cuja política de proteção liga “Aplicar a inteligência da SEGARK na prevenção”, a nota
        é {feed.prevention_score} ({verdict})
        {feed.prevention_available ? '' : ', mas o pacote está suspenso ou vencido agora: só alerta'}.
      </p>
      {feed.prevention_policies.length ? (
        <div>
          <strong>Políticas com a prevenção ligada:</strong>{' '}
          {feed.prevention_policies.map((p, i) => (
            <span key={p.id}>
              {i ? ', ' : ''}
              <Link to={`/policies/${p.id}`}>{p.name}</Link>
            </span>
          ))}
        </div>
      ) : (
        <div className="muted small">Nenhuma política desta organização liga a prevenção com o pacote global.</div>
      )}
      <div className="muted small">
        Entrada válida até <Time value={feed.expires_at} />. Uma entrada de permissão nas listas sempre vence o pacote.
      </div>
    </div>
  );
}

function VerdictView({
  data,
  isAdmin,
  onStart,
}: {
  data: VerdictResponse;
  isAdmin: boolean;
  onStart: (kind: HashList, sha256: string) => void;
}) {
  const v = data.verdict;
  const band = data.band ?? scoreBand(v.score);
  const live = data.entry && (data.entry.state === 'active' || data.entry.state === 'pending_approval') ? data.entry : null;
  const items: [ReactNode, ReactNode][] = [
    ['SHA-256', <span key="h" className="rep-hash"><Mono>{data.sha256}</Mono> <CopyButton value={data.sha256} className="btn btn-small" /></span>],
    ['Veredito', `${label(VERDICT_STATUS_LABEL, v.status)} · ${label(VERDICT_CATEGORY_LABEL, v.category)}`],
    ['Nota', `${v.score} · ${label(SCORE_BAND_LABEL, band)}`],
    ['Nome', v.name],
    ['Fonte', label(VERDICT_SOURCE_LABEL, v.source)],
    ['Validade no cache do agente', `${formatNumber(v.ttl)} s`],
    ['Supressão por identidade', v.suppression === 'none' ? 'Não' : 'Sim (manual)'],
  ];
  const feed = data.intel_feed;
  if (v.source === 'intel_feed' && feed) {
    items.push([
      'Pacote global SEGARK',
      `${label(VERDICT_CATEGORY_LABEL, feed.verdict)}${feed.name ? ` (${feed.name})` : ''}, escore do Labs ${feed.labs_score}`,
    ]);
  }
  if (v.prevalence !== undefined && v.prevalence !== null) items.push(['Dispositivos com detecção', formatNumber(v.prevalence)]);
  if (v.first_seen) items.push(['Primeira detecção', <Time key="fs" value={v.first_seen} />]);
  if (v.last_seen) items.push(['Última detecção', <Time key="ls" value={v.last_seen} />]);
  return (
    <div className="stack rep-verdict" aria-label="Veredito da plataforma" role="region">
      {!data.enabled ? (
        <p className="state state-warning">
          Reputação na nuvem desativada. Os agentes usam o motor local.
        </p>
      ) : null}
      <KeyValue items={items} />
      {feed && v.source === 'intel_feed' ? <FeedNote feed={feed} /> : null}
      {live ? (
        <p>
          <ListBadge list={live.list} /> <EntryState entry={live} /> por {live.created_by?.username ?? '—'} em{' '}
          <Time value={live.created_at} />
          {live.comment ? <>: {live.comment}</> : null}
        </p>
      ) : null}
      {data.policy_allow.length ? (
        <div>
          <strong>Permitido por política de exclusões:</strong>{' '}
          {data.policy_allow.map((p, i) => (
            <span key={p.id}>
              {i ? ', ' : ''}
              <Link to={`/policies/${p.id}`}>{p.name}</Link>
            </span>
          ))}
          <div className="muted small">O agente nem consulta a nuvem para hashes permitidos pela política.</div>
        </div>
      ) : null}
      {isAdmin ? (
        live ? (
          <p className="muted small">Este hash já tem uma entrada nas listas. Remova-a para trocar de lista.</p>
        ) : (
          <div className="button-row">
            <button type="button" className="btn btn-danger" onClick={() => onStart('block', data.sha256)}>
              Bloquear este hash
            </button>
            <button type="button" className="btn" onClick={() => onStart('allow', data.sha256)}>
              Permitir este hash
            </button>
          </div>
        )
      ) : null}
      <h3 className="rep-subtitle">Histórico nas listas</h3>
      {data.entries.length === 0 ? (
        <p className="muted">Nenhuma entrada para este hash.</p>
      ) : (
        <ul className="rep-history">
          {data.entries.map((e) => (
            <li key={e.id}>
              <ListBadge list={e.list} /> <EntryState entry={e} /> nota {e.score} · {e.created_by?.username ?? '—'},{' '}
              <Time value={e.created_at} />
              {e.comment ? <> — {e.comment}</> : null}
            </li>
          ))}
        </ul>
      )}
      <h3 className="rep-subtitle">
        Detecções com este hash {data.alert_total ? <span className="muted small">({formatNumber(data.alert_total)})</span> : null}
      </h3>
      {data.alerts.length === 0 ? (
        <p className="muted">Nenhuma detecção com este hash.</p>
      ) : (
        <ul className="rep-history" aria-label="Detecções com este hash">
          {data.alerts.map((a) => (
            <li key={a.id}>
              <SeverityBadge severity={a.severity} /> <Link to={`/alerts/${a.id}`}>{a.title || '(sem título)'}</Link> ·{' '}
              {a.hostname || '—'} · <AlertStatusBadge status={a.status} />
              {a.threat_source ? <> · {label(THREAT_SOURCE_LABEL, a.threat_source)}</> : null} · <Time value={a.last_seen} />
            </li>
          ))}
        </ul>
      )}
      <BlindedList data={data} />
    </div>
  );
}

/** Engine detections of this file that the cloud silenced or voided on the agents (never alerts). */
function BlindedList({ data }: { data: VerdictResponse }) {
  const s = data.silenced;
  if (!s) return null;
  return (
    <>
      <h3 className="rep-subtitle">
        Detecções silenciadas ou anuladas{' '}
        {s.available ? (
          <span className="muted small">
            ({plural(s.silent ?? 0, 'silenciada', 'silenciadas')} · {plural(s.voided ?? 0, 'anulada', 'anuladas')})
          </span>
        ) : null}
      </h3>
      {!s.available ? (
        <p className="muted">Indisponível agora: o data lake não respondeu.</p>
      ) : s.items.length === 0 ? (
        <p className="muted">Nenhuma detecção deste hash foi silenciada ou anulada pela nuvem.</p>
      ) : (
        <>
          <ul className="rep-history" aria-label="Detecções silenciadas ou anuladas">
            {s.items.map((i, n) => (
              <li key={`${i.device_id}-${i.observed_at ?? ''}-${n}`}>
                <strong>{blindedText(i.result, i.reputation_score)}</strong>
                {i.threat_name ? <> · {i.threat_name}</> : null}
                {i.threat_source ? <> · {label(THREAT_SOURCE_LABEL, i.threat_source)}</> : null} · {i.hostname || '—'} ·{' '}
                <Time value={i.observed_at} />
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}
