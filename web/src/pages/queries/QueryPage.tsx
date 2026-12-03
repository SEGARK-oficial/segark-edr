import { lazy, Suspense, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useBlocker, useLocation, useNavigate, useParams } from 'react-router';
import {
  huntApi,
  huntError,
  huntRunFailure,
  sqlIssueFrom,
  type HuntCategory,
  type HuntQuery,
  type HuntSavedBody,
} from '../../api/hunt';
import { liveDiscoverApi, VARIABLE_TYPES, type QueryVariable, type RunCreate, type Target, type VariableType } from '../../api/liveDiscover';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { OsIcon } from '../../components/icons';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { TabList } from '../../components/Tabs';
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Kbd, Loading, PageHeader, Select, TextInput } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { useMediaQuery } from '../../hooks/useMediaQuery';
import { usePageTitle } from '../../hooks/usePageTitle';
import { MAX_COMMENT, routineReason } from '../../lib/actionReason';
import { formatBytes, formatNumber, plural } from '../../lib/format';
import { cidrBlocked, LiveDiscoverDevicePicker, type TargetSelection } from '../investigation/LiveDiscoverDevicePicker';
import { LiveDiscoverResults } from '../investigation/LiveDiscoverResults';
import { SchemaDrawer as LiveSchemaDrawer } from '../investigation/LiveDiscoverSchema';
import { matchModes, needsCidrFunction, scanPlaceholders } from '../investigation/liveDiscoverModel';
import '../investigation/liveDiscover.css';
import { MitrePills } from './Cells';
import { Designer } from './Designer';
import {
  QUERIES_PATH,
  SOURCE_LABEL,
  builtinQuery,
  categoryTitle,
  decodeRef,
  defaultValues,
  draftFromQuery,
  emptyDraft,
  isUnrestricted,
  queryHref,
  sameVariables,
  syncVariables,
  toRunVariables,
  type QueryDraft,
} from './model';
import { PeriodPicker, VariableTable, VariablesForm, variableError } from './Parameters';
import { periodProblem, resolvePeriod, type Period } from './period';
import { ResultsView } from './ResultsView';
import { HuntSchemaDrawer, huntHints, liveHints } from './SchemaPanel';
import type { SqlEditorHandle } from './SqlEditor';
import { recallRun, rememberRun, useDraftStore } from './useDraftStore';
import { useHuntRun } from './useHuntRun';
import { useSqlValidation } from './useSqlValidation';
import { LIMITS, useWorkspaceParams } from './useWorkspaceParams';
import './queries.css';

const loadEditor = () => import('./SqlEditor');
const SqlEditor = lazy(loadEditor);

/** Runs on more devices than this ask for a confirmation first (a live run cannot be cancelled). */
const CONFIRM_ABOVE = 10;
const BROAD_DAYS = 7;

function compactRows(n: number): string {
  if (n >= 1e9) return `${(n / 1e9).toFixed(1).replace('.', ',')} bi`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1).replace('.', ',')} M`;
  if (n >= 1e4) return `${(n / 1e3).toFixed(0)} mil`;
  return formatNumber(n);
}

const toLiveType = (t: string): VariableType =>
  (VARIABLE_TYPES as string[]).includes(t) ? (t as VariableType) : t === 'int' ? 'integer' : 'string';

/** A failure with the next step first and the server's own text folded under "Detalhes técnicos". */
function FailureText({ title, detail }: { title: string; detail?: string }) {
  return (
    <>
      {title}
      {detail ? (
        <details className="q-tech">
          <summary>Detalhes técnicos</summary>
          <pre className="mono">{detail}</pre>
        </details>
      ) : null}
    </>
  );
}

/** `query/<ref>` or `new`: finds the query (the built-in pivots, a saved one by id, or the library) and opens the workspace. */
export function QueryPage() {
  const params = useParams();
  const { pathname, search } = useLocation();
  const isNew = pathname.replace(/\/$/, '').endsWith('/new');
  const ref = isNew ? null : decodeRef(params['*']);
  const savedId = ref && ref.startsWith('saved:') ? ref.slice(6) : null;
  // A bump after a save: the saved query and the library are read again, and the workspace starts from them.
  const [version, setVersion] = useState(0);
  const [waiting, setWaiting] = useState(false);
  const staleData = useRef<unknown>(null);
  const library = useAsync((signal) => huntApi.library({ source: 'all' }, signal), [version]);
  const saved = useAsync((signal) => huntApi.getQuery(savedId as string, signal), [savedId, version], { enabled: savedId !== null });
  const builtin = ref ? builtinQuery(ref) : null;
  const found =
    builtin ?? (savedId ? (saved.data ?? null) : ref ? (library.data?.queries.find((q) => q.ref === ref) ?? null) : null);
  usePageTitle(found?.title ?? 'Consultas');

  // Right after a save the old answer is still in hand: the page waits for the new one instead of opening on it.
  if (waiting && (savedId ? saved.data : library.data) === staleData.current) {
    return <Loading text="Atualizando a consulta…" />;
  }
  if (!isNew && !found) {
    const crumbs = [{ label: 'Consultas', to: QUERIES_PATH }, { label: 'Consulta' }];
    const error = savedId ? saved.error : library.error;
    if (error) return <><PageHeader title="Consulta" breadcrumbs={crumbs} /><ErrorBox error={error} onRetry={savedId ? saved.reload : library.reload} /></>;
    if (!(savedId ? !saved.loading : library.data)) return <><PageHeader title="Consulta" breadcrumbs={crumbs} /><Loading text="Carregando a consulta…" /></>;
    return (
      <>
        <PageHeader title="Consulta não encontrada" breadcrumbs={crumbs} />
        <Card>
          <EmptyState icon="discover" title="Esta consulta não existe mais (ou o link está incompleto)" action={<Link className="btn" to={QUERIES_PATH}>Voltar às consultas</Link>}>
            <p>O identificador <span className="mono">{ref ?? '—'}</span> não está na biblioteca.</p>
          </EmptyState>
        </Card>
      </>
    );
  }
  return (
    <Workspace
      key={`${ref ?? 'new'}|${version}|${isNew ? search.includes('source=live') : ''}`}
      query={found}
      categories={library.data?.categories ?? []}
      onSaved={() => {
        staleData.current = savedId ? saved.data : library.data;
        setWaiting(true);
        setVersion((v) => v + 1);
      }}
    />
  );
}

function Workspace({ query, categories, onSaved }: { query: HuntQuery | null; categories: HuntCategory[]; onSaved: () => void }) {
  const navigate = useNavigate();
  const location = useLocation();
  const notify = useNotify();
  const auth = useAuth();
  const state = (location.state ?? {}) as { sql?: string; title?: string };
  const draftKey = query?.ref ?? 'new';
  const isNew = query === null;

  // ---------------------------------------------------------------- the draft (kept in this tab, warned about on leaving)
  const base = useMemo<QueryDraft>(() => {
    if (query) return draftFromQuery(query);
    const sp = new URLSearchParams(location.search);
    return { ...emptyDraft(sp.get('source') === 'live' ? 'live' : 'datalake'), sql: state.sql ?? '', title: state.title ?? '' };
    // The starting point is read once, with the query.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);
  const baselineJson = useMemo(() => JSON.stringify({ ...base, variables: syncVariables(base.sql, base.variables) }), [base]);
  const store = useDraftStore(draftKey, baselineJson, base);
  const [draft, setDraft] = useState<QueryDraft>(store.start);
  const patchDraft = (p: Partial<QueryDraft>) => setDraft((d) => ({ ...d, ...p }));
  const live = draft.source === 'live';
  const original = query?.sql ?? null;
  const edited = original !== null && draft.sql !== original;

  const memory = useRef(new Map<string, QueryDraft['variables'][number]>());
  const [found, setFound] = useState<string[] | null>(null);
  const variables = useMemo(() => syncVariables(draft.sql, draft.variables, memory.current, found), [draft.sql, draft.variables, found]);
  useEffect(() => {
    if (!sameVariables(variables, draft.variables)) setDraft((d) => ({ ...d, variables }));
  }, [variables, draft.variables]);

  const dirty = JSON.stringify({ ...draft, variables }) !== baselineJson;
  useEffect(() => {
    if (!dirty) return;
    const timer = window.setTimeout(() => store.save({ ...draft, variables }), 500);
    return () => window.clearTimeout(timer);
  }, [dirty, draft, variables, store]);

  // A save or a delete leaves the page on purpose: it must not ask.
  const leaving = useRef(false);
  const blocker = useBlocker(({ currentLocation, nextLocation }) => dirty && !leaving.current && currentLocation.pathname !== nextLocation.pathname);
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [dirty]);

  // ---------------------------------------------------------------- URL state
  const defaults = useMemo(() => defaultValues(variables), [variables]);
  const huntSchema = useAsync((signal) => huntApi.schema(signal), [], { enabled: !live });
  const maxRows = huntSchema.data?.limits.max_rows ?? 10000;
  const w = useWorkspaceParams(defaults, draft.defaultRange, maxRows);
  const { params, setParam, values, period, zone, runId, limit } = w;
  const design = isNew || w.design;
  const tab = w.tab ?? (design ? 'sql' : 'results');
  const drawerOpen = w.panel === 'schema' || params.has('row');
  const narrow = useMediaQuery('(max-width: 1499px)');

  // ---------------------------------------------------------------- editor and schema
  const [schemaOs, setSchemaOs] = useState<'linux' | 'windows'>(draft.os.includes('windows') && !draft.os.includes('linux') ? 'windows' : 'linux');
  const liveSchema = useAsync((signal) => liveDiscoverApi.schema(signal, schemaOs), [schemaOs], { enabled: live });
  const varNames = variables.map((v) => v.name);
  const hints = useMemo(
    () => (live ? liveHints(liveSchema.data, varNames) : huntHints(huntSchema.data, varNames)),
    // varNames is derived from `variables`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [live, liveSchema.data, huntSchema.data, variables],
  );
  const editor = useRef<SqlEditorHandle>(null);
  const [editorWanted, setEditorWanted] = useState(design || tab === 'sql');
  useEffect(() => {
    if (design || tab === 'sql') setEditorWanted(true);
  }, [design, tab]);
  const pendingInsert = useRef<string | null>(null);
  const insert = (text: string) => {
    if (editor.current) editor.current.insert(text);
    else pendingInsert.current = text;
    setEditorWanted(true);
    if (!design && tab !== 'sql') setParam((p) => p.set('tab', 'sql'), false);
  };
  useEffect(() => {
    // The editor mounts after its chunk loads: an insert asked before that waits for it.
    if (editorWanted && pendingInsert.current && editor.current) {
      editor.current.insert(pendingInsert.current);
      pendingInsert.current = null;
    }
  });

  // ---------------------------------------------------------------- validation
  const valuesRef = useRef(values);
  valuesRef.current = values;
  const varsRef = useRef(variables);
  varsRef.current = variables;
  const { validation, setValidation, issues } = useSqlValidation(draft.sql, !live, () => toRunVariables(varsRef.current, valuesRef.current));
  useEffect(() => {
    if (validation.state === 'ok') setFound(validation.found && validation.found.length > 0 ? validation.found : null);
  }, [validation]);

  // ---------------------------------------------------------------- the run
  const hunt = useHuntRun(live ? null : runId);
  const [busy, setBusy] = useState(false);
  const [runError, setRunError] = useState<unknown>(null);
  const [selection, setSelection] = useState<TargetSelection>({ target: null, onlineOnly: true, preview: null });
  const [reason, setReason] = useState('');
  const [attempted, setAttempted] = useState(false);
  const [broad, setBroad] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const runButton = useRef<HTMLButtonElement>(null);

  const needsCidr =
    live && (variables.some((v) => v.type === 'ip_or_cidr' && needsCidrFunction(values[v.name] ?? '')) || /\bip_in_cidr\s*\(/i.test(draft.sql));
  const valueProblems = variables.filter((v) => variableError(v, values[v.name] ?? '', live, w.matches[v.name]) !== null);
  const blockers: string[] = [];
  if (!draft.sql.trim()) blockers.push('Escreva o SQL da consulta.');
  if (valueProblems.length) blockers.push(`Preencha: ${valueProblems.map((v) => v.label || v.name).join(', ')}.`);
  if (!live) {
    const p = periodProblem(period);
    if (p) blockers.push(p);
    if (validation.state === 'error') blockers.push(`Corrija o SQL${validation.issue?.line ? ` (linha ${validation.issue.line})` : ''}.`);
  } else {
    const quoted = scanPlaceholders(draft.sql).quoted;
    if (quoted.length) blockers.push(`Variável dentro de aspas (${quoted.join(', ')}): use 'a' || $$nome$$ || 'b'.`);
    const preview = selection.preview;
    if (!selection.target) blockers.push('Escolha os dispositivos.');
    else if (!preview) blockers.push('Aguarde a contagem de dispositivos.');
    else if (preview.eligible === 0) blockers.push('Nenhum dispositivo elegível.');
    else if (preview.too_many) blockers.push(`O alvo passa do limite de ${formatNumber(preview.max)} dispositivos por execução.`);
    else if (needsCidr && cidrBlocked(preview)) {
      blockers.push(`${plural(preview.cidr_unsupported ?? 0, 'dispositivo do alvo não suporta', 'dispositivos do alvo não suportam')} a faixa (ip_in_cidr): use /8, /16 ou /24 ou restrinja o alvo.`);
    }
  }
  const blocked = blockers.length > 0;
  const firstEligible =
    selection.preview?.devices.find((d) => (d.online || !selection.onlineOnly) && (!needsCidr || d.cidr !== false)) ?? null;

  const ranWith = runId ? recallRun(runId) : null;

  const runLive = async (target: Target) => {
    setBusy(true);
    setRunError(null);
    try {
      const ref = query && !edited ? query.ref : null;
      const chosen = Object.fromEntries(
        variables
          .filter((v) => matchModes(v as unknown as QueryVariable).length > 1 && (values[v.name] ?? '').trim() !== '')
          .map((v) => [v.name, w.matches[v.name] ?? (v.match as string | undefined) ?? matchModes(v as unknown as QueryVariable)[0]]),
      );
      const body: RunCreate = {
        query_ref: ref,
        name: draft.title || 'Consulta ad hoc',
        sql: draft.sql,
        variables: Object.fromEntries(variables.map((v) => [v.name, (values[v.name] ?? '').trim()]).filter(([, x]) => x !== '')),
        target,
        online_only: selection.onlineOnly,
        // A read-only query is routine: the comment is optional (lib/actionReason.ts).
        reason: routineReason('LiveDiscover', reason, draft.title || undefined),
      };
      if (Object.keys(chosen).length) body.match = chosen as RunCreate['match'];
      if (!ref) {
        body.variable_defs = variables.map<QueryVariable>((v) => ({
          name: v.name,
          label: v.label || v.name,
          type: toLiveType(v.type),
          default: v.default,
          required: v.required,
          description: v.description,
        }));
      }
      const created = await liveDiscoverApi.createRun(body);
      notify('success', `Consulta enviada a ${plural(created.run.device_count, 'dispositivo', 'dispositivos')}.`);
      setParam((x) => {
        x.set('run', created.run.id);
        x.set('tab', 'results');
      }, false);
    } catch (err) {
      setRunError(err);
    } finally {
      setBusy(false);
    }
  };

  const execute = async (override?: Period, forceBroad = false) => {
    if (blocked) {
      setAttempted(true);
      return;
    }
    if (live) {
      const preview = selection.preview;
      if ((preview?.eligible ?? 0) > CONFIRM_ABOVE) setConfirm(true);
      else if (selection.target) await runLive(selection.target);
      return;
    }
    const p = override ?? period;
    const win = resolvePeriod(p);
    const days = (Date.parse(win.to) - Date.parse(win.from)) / 86_400_000;
    if (!forceBroad && days >= BROAD_DAYS && isUnrestricted(variables, values)) {
      setBroad(true);
      return;
    }
    setBroad(false);
    setBusy(true);
    setRunError(null);
    try {
      const created = await huntApi.createRun({
        sql: draft.sql,
        variables: toRunVariables(variables, values),
        from: win.from,
        to: win.to,
        limit,
        name: draft.title || undefined,
        query_ref: query && !edited && !query.ref.startsWith('builtin:') ? query.ref : null,
      });
      rememberRun(created.id, { sql: draft.sql, limit });
      setParam((x) => {
        x.delete('from');
        x.delete('to');
        x.set('range', p.preset);
        if (p.preset === 'custom') {
          if (p.from) x.set('from', p.from);
          if (p.to) x.set('to', p.to);
        }
        x.set('run', created.id);
        if (!design) x.set('tab', 'results');
        for (const k of ['row', 'rq', 'pf', 'cols', 'cp', 'zf', 'autorun']) x.delete(k);
      }, false);
    } catch (err) {
      setRunError(err);
      const issue = sqlIssueFrom(err);
      if (issue) {
        setValidation({ state: 'error', issue });
        if (!design) setParam((x) => x.set('tab', 'sql'), false);
      }
    } finally {
      setBusy(false);
    }
  };
  const executeRef = useRef(execute);
  executeRef.current = execute;

  // A pivot lands here asking to run at once (the ready fleet-prevalence queries only).
  const autorun = useRef(params.get('autorun') === '1' && Boolean(query?.ref.startsWith('builtin:')));
  useEffect(() => {
    if (!autorun.current || live || blocked) return;
    autorun.current = false;
    void executeRef.current();
    // Once, when the page is ready.
  }, [blocked, live]);

  const running = !live && runId !== null && (!hunt.run || hunt.run.status === 'running') && !hunt.error;
  const cancel = async () => {
    if (!runId) return;
    try {
      await huntApi.cancel(runId);
    } catch (err) {
      setRunError(err);
    }
    hunt.refresh();
    runButton.current?.focus();
  };

  // ---------------------------------------------------------------- save
  const [saving, setSaving] = useState(false);
  const [titleError, setTitleError] = useState<string | undefined>();
  const save = async () => {
    if (!draft.title.trim()) {
      setTitleError('Dê um nome à consulta.');
      document.getElementById('q-title')?.focus();
      return;
    }
    setTitleError(undefined);
    setSaving(true);
    const body: HuntSavedBody = {
      title: draft.title.trim(),
      description: draft.description,
      category: draft.category,
      source: draft.source,
      os: draft.os,
      sql: draft.sql,
      variables,
      default_range: draft.defaultRange,
      visibility: draft.visibility,
      mitre: draft.mitre,
    };
    try {
      const own = query !== null && query.ref.startsWith('saved:') && query.editable;
      const result = own ? await huntApi.updateQuery(query.ref.slice(6), body) : await huntApi.createQuery(body);
      store.clear();
      leaving.current = true;
      notify('success', `Consulta “${result.title}” salva.`);
      // The library and the saved query are read again before the page opens on it.
      onSaved();
      navigate(queryHref(result.ref), { replace: true });
    } catch (err) {
      notify('error', huntError(err).title);
    } finally {
      setSaving(false);
    }
  };
  const remove = async () => {
    if (!query) return;
    await huntApi.deleteQuery(query.ref.slice(6));
    store.clear();
    leaving.current = true;
    notify('success', `Consulta “${query.title}” removida.`);
    navigate(QUERIES_PATH);
  };

  // ---------------------------------------------------------------- render
  const category = categoryTitle(categories, draft.category);
  const error = runError ? huntError(runError) : null;
  const run = hunt.run;
  const progress = run?.progress;
  const failure = run?.status === 'error' ? huntRunFailure(run.error) : null;
  const sqlRan = run?.sql ?? ranWith?.sql ?? null;
  const diverged = (sqlRan !== null && sqlRan !== draft.sql) || run?.ref_matches === false;
  const runLimit = ranWith?.limit ?? limit;
  const statusText = live
    ? ''
    : running
      ? 'Executando a consulta.'
      : hunt.loadingRows
        ? `Carregando ${formatNumber(hunt.loadingRows.loaded)} de ${formatNumber(hunt.loadingRows.total)} linhas.`
        : run?.status === 'done'
          ? `Consulta concluída: ${plural(run.row_count, 'linha', 'linhas')}.`
          : run?.status === 'cancelled'
            ? 'Consulta cancelada.'
            : '';
  const where = live
    ? `Ao vivo (endpoints online): agora, nos dispositivos online${draft.os.length ? ` · ${draft.os.map((o) => (o === 'windows' ? 'Windows' : 'Linux')).join(' e ')}` : ''}`
    : 'Data lake (histórico): todos os dispositivos, até 31 dias';

  const sqlPanel = (
    <div className="stack-tight">
      {editorWanted ? (
        <Suspense fallback={<Loading text="Carregando o editor…" />}>
          <SqlEditor
            ref={editor}
            value={draft.sql}
            onChange={(sql) => patchDraft({ sql })}
            hints={hints}
            issues={issues}
            label="SQL da consulta"
            invalid={validation.state === 'error'}
            describedBy="q-sql-issue"
            onRun={() => void execute()}
          />
        </Suspense>
      ) : null}
      <div className="q-sql-foot small">
        {live ? (
          <span className="muted">O SQL roda no agente de cada dispositivo; as variáveis <code className="mono">$$nome$$</code> não ficam entre aspas.</span>
        ) : (
          <span id="q-sql-issue" className={validation.state === 'error' ? 'q-problem' : validation.state === 'ok' ? 'q-ok' : 'muted'}>
            {validation.state === 'ok'
              ? `SQL válido${validation.views?.length ? ` · views: ${validation.views.join(', ')}` : ''}`
              : validation.state === 'error'
                ? `${validation.issue?.line ? `Linha ${validation.issue.line}${validation.issue.column ? `, coluna ${validation.issue.column}` : ''}: ` : ''}${validation.issue?.message ?? ''}`
                : validation.state === 'checking'
                  ? 'Validando…'
                  : ''}
          </span>
        )}
        {edited ? <Badge tone="warning">editado</Badge> : null}
        <Button size="sm" variant="ghost" onClick={() => setParam((p) => { p.set('panel', 'schema'); p.delete('row'); }, false)}>
          Esquema
        </Button>
        {edited && query ? (
          <Button size="sm" variant="ghost" onClick={() => patchDraft({ sql: query.sql })}>
            Descartar alterações
          </Button>
        ) : null}
        <span className="muted">
          <Kbd>Ctrl</Kbd> + <Kbd>Enter</Kbd> executa
        </span>
      </div>
    </div>
  );

  const variablesForm = (
    <VariablesForm
      variables={variables}
      values={values}
      onValue={w.setValue}
      live={live}
      matches={w.matches}
      onMatch={w.setMatch}
      showErrors={attempted}
    />
  );

  const execBar = (
    <div className="stack">
      {design ? null : variablesForm}
      {live ? (
        <>
          <LiveDiscoverDevicePicker onChange={setSelection} needsCidr={needsCidr} osFilter={draft.os} />
          <Field label="Comentário (opcional, registrado na auditoria)" className="ld-comment">
            <TextInput value={reason} onChange={(e) => setReason(e.target.value)} maxLength={MAX_COMMENT} />
          </Field>
        </>
      ) : (
        <>
          <PeriodPicker period={period} zone={zone} onPeriod={w.setPeriod} onZone={w.setZone} />
          <label className="q-inline q-limit">
            <span className="field-label">Limite de linhas</span>
            <Select value={limit} onChange={(e) => w.setLimit(Number(e.target.value))}>
              {LIMITS.filter((n) => n <= maxRows).map((n) => (
                <option key={n} value={n}>{formatNumber(n)}</option>
              ))}
            </Select>
          </label>
        </>
      )}
      {broad ? (
        <div className="q-note" role="note">
          <span>
            Período de {BROAD_DAYS} dias ou mais sem nenhum filtro nas variáveis: pode ler muitos eventos e estourar o tempo limite.
          </span>
          <Button size="sm" onClick={() => void execute(undefined, true)}>Executar mesmo assim</Button>
          <Button
            size="sm"
            onClick={() => {
              w.setPeriod({ preset: '24h' });
              void execute({ preset: '24h' }, true);
            }}
          >
            Restringir a 24 h
          </Button>
        </div>
      ) : null}
      <div className="q-run-row">
        <Button
          ref={runButton}
          variant="primary"
          icon="play"
          loading={busy}
          aria-disabled={blocked || running || undefined}
          aria-describedby={blocked ? 'q-blockers' : undefined}
          onClick={() => {
            if (running) return;
            void execute();
          }}
        >
          {busy
            ? 'Enviando…'
            : live && selection.preview && selection.preview.eligible && !selection.preview.too_many
              ? `Executar em ${plural(selection.preview.eligible, 'dispositivo', 'dispositivos')}`
              : 'Executar'}
        </Button>
        {live ? (
          <Button
            aria-disabled={blocked || !firstEligible || undefined}
            title={firstEligible ? `Executa só em ${firstEligible.hostname}` : 'Nenhum dispositivo elegível'}
            onClick={() => {
              if (blocked || !firstEligible) {
                setAttempted(true);
                return;
              }
              void runLive({ device_ids: [firstEligible.id] });
            }}
          >
            Testar em 1 dispositivo
          </Button>
        ) : null}
        {running ? <Button onClick={() => void cancel()}>Cancelar</Button> : null}
        <span className="muted small">
          <Kbd>Ctrl</Kbd> + <Kbd>Enter</Kbd>
        </span>
      </div>
      {blocked ? (
        <ul className="q-blockers small" id="q-blockers" aria-label="Pendências para executar">
          {blockers.map((b) => <li key={b}>{b}</li>)}
        </ul>
      ) : null}
      {confirm && selection.preview ? (
        <Modal title={`Executar em ${formatNumber(selection.preview.eligible)} dispositivos?`} onClose={() => setConfirm(false)}>
          <div className="stack">
            <p>
              A consulta é enviada aos {formatNumber(selection.preview.eligible)} dispositivos elegíveis do alvo e <strong>não pode ser cancelada</strong> depois de
              enviada. Para conferir o resultado antes, use “Testar em 1 dispositivo”.
            </p>
            <div className="modal-actions">
              <Button onClick={() => setConfirm(false)}>Voltar</Button>
              <Button
                variant="primary"
                onClick={() => {
                  setConfirm(false);
                  if (selection.target) void runLive(selection.target);
                }}
              >
                Executar em {formatNumber(selection.preview.eligible)} dispositivos
              </Button>
            </div>
          </div>
        </Modal>
      ) : null}
    </div>
  );

  const resultsPanel: ReactNode = live ? (
    runId ? <LiveDiscoverResults key={runId} runId={runId} /> : <p className="muted">Escolha os dispositivos e execute: os resultados aparecem aqui.</p>
  ) : !runId ? (
    <p className="muted">Preencha as variáveis, escolha o período e execute: o histograma e a tabela aparecem aqui.</p>
  ) : hunt.error ? (
    <ErrorBox error={hunt.error} onRetry={hunt.refresh} />
  ) : running ? (
    <div className="q-running">
      <p>
        <strong>Executando…</strong>{' '}
        <span className="num">
          {progress
            ? `${compactRows(progress.read_rows)} eventos lidos · ${formatBytes(progress.read_bytes)} · ${(progress.elapsed_ms / 1000).toFixed(1).replace('.', ',')} s`
            : 'iniciando'}
        </span>
      </p>
    </div>
  ) : failure ? null : run?.status === 'cancelled' ? (
    <p className="muted">Consulta cancelada. Ajuste e execute de novo.</p>
  ) : run?.expired ? (
    <p className="muted">O resultado desta execução expirou (fica guardado por 24 h). Execute a consulta de novo.</p>
  ) : run ? (
    <>
      <p className="small muted">
        {run.views && run.views.length > 0 ? `Views lidas: ${run.views.join(', ')}. ` : ''}
        Só você e os administradores veem esta execução; o resultado fica guardado por 24 h.
      </p>
      {hunt.loadingRows ? (
        <p className="muted num">Carregando {formatNumber(hunt.loadingRows.loaded)} de {formatNumber(hunt.loadingRows.total)} linhas…</p>
      ) : null}
      {diverged ? (
        <div className="q-note" role="note">
          <span>
            Este resultado veio de um SQL diferente do que está no editor
            {run.ref_matches === false ? ` (a execução aparece como “${draft.title || query?.title || 'consulta'} (modificada)”)` : ''}. Refazer a consulta
            (histograma, ±5 min) usa o SQL do editor.
          </span>
          <details>
            <summary>Ver o SQL desta execução</summary>
            <pre className="mono q-ran-sql">{sqlRan}</pre>
          </details>
        </div>
      ) : null}
      {hunt.loadingRows ? null : (
        <ResultsView
          run={run}
          rows={hunt.rows}
          zone={zone}
          limit={runLimit}
          onZone={w.setZone}
          onPeriod={(p) => void execute(p, true)}
          onExport={() => void huntApi.exportCsv(run.id).catch((e: unknown) => notify('error', huntError(e).title))}
        />
      )}
    </>
  ) : null;

  const alertText = error ?? (failure ? failure : null);
  const tabs = [
    { key: 'results' as const, label: 'Resultados' },
    { key: 'sql' as const, label: 'SQL' },
  ];
  const tabsId = useId();
  const mainRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // A drawer over the page (narrow screens) is the only thing to reach while it is open.
    const el = mainRef.current as (HTMLDivElement & { inert?: boolean }) | null;
    if (el) el.inert = drawerOpen && narrow;
  }, [drawerOpen, narrow]);

  return (
    <>
      <PageHeader
        title={draft.title || (query ? query.title : 'Nova consulta')}
        breadcrumbs={[{ label: 'Consultas', to: QUERIES_PATH }, ...(query ? [{ label: category, to: `${QUERIES_PATH}?cat=${encodeURIComponent(draft.category)}` }] : []), { label: query?.title ?? 'Nova consulta' }]}
        backTo={QUERIES_PATH}
        meta={
          <>
            <Badge tone={live ? 'info' : 'neutral'}>{SOURCE_LABEL[draft.source]}</Badge>
            {draft.os.map((o) => <OsIcon key={o} os={o as 'linux' | 'windows'} />)}
            <MitrePills ids={draft.mitre} names />
            {store.restored ? (
              <>
                <Badge tone="warning">rascunho restaurado</Badge>
                <button type="button" className="btn-link" onClick={() => { store.clear(); setDraft({ ...base, variables: syncVariables(base.sql, base.variables) }); }}>
                  Descartar rascunho
                </button>
              </>
            ) : dirty ? (
              <Badge tone="warning">Alterações não salvas</Badge>
            ) : null}
          </>
        }
        subtitle={draft.description || undefined}
        actions={
          <>
            {query ? (
              <Button
                onMouseEnter={() => void loadEditor()}
                onFocus={() => void loadEditor()}
                onClick={() => setParam((p) => (design ? p.delete('mode') : p.set('mode', 'design')), false)}
              >
                {design ? 'Sair da edição' : query.editable ? 'Editar' : 'Duplicar e editar'}
              </Button>
            ) : null}
            {design ? (
              <Button loading={saving} onClick={() => void save()}>
                {query?.editable ? 'Salvar' : query ? 'Salvar como minha consulta' : 'Salvar consulta'}
              </Button>
            ) : null}
            {query?.editable && query.ref.startsWith('saved:') ? (
              <ConfirmButton label="Excluir" tone="danger" quietTrigger title="Excluir consulta salva" description={`A consulta “${query.title}” será removida.`} confirmLabel="Excluir" onConfirm={remove} />
            ) : null}
          </>
        }
      />
      {/* Always in the page, so a change of text is announced (a region added with its text is often not). */}
      <div role="status" className="sr-only">{statusText}</div>
      <div role="alert" className="q-alert">
        {alertText ? (
          <div className="inline-error">
            <FailureText title={alertText.title} detail={alertText.detail} />
          </div>
        ) : null}
      </div>
      <div ref={mainRef} className={`q-page${drawerOpen ? ' has-drawer' : ''}`}>
        {design ? (
          <>
            <details className="q-meta" open={isNew || undefined}>
              <summary>Metadados da consulta</summary>
              <Designer draft={draft} onChange={patchDraft} categories={categories} canTenant={auth.can('admin')} titleError={titleError} />
            </details>
            <Card title="SQL" subtitle="Use $$Nome$$ para criar uma variável; as linhas da tabela abaixo acompanham o texto.">{sqlPanel}</Card>
            <Card title="Variáveis">
              <VariableTable variables={variables} live={live} onChange={(next) => patchDraft({ variables: next })} values={values} onValue={w.setValue} />
            </Card>
            <Card title={where}>{execBar}</Card>
            {resultsPanel}
          </>
        ) : (
          <>
            <Card title={where}>{execBar}</Card>
            <TabList tabs={tabs} current={tab} onChange={(t) => setParam((p) => p.set('tab', t), false)} label="Resultados e SQL" idBase={tabsId} panelId={(k) => `${tabsId}-panel-${k}`} />
            <div role="tabpanel" id={`${tabsId}-panel-results`} aria-labelledby={`${tabsId}-tab-results`} hidden={tab !== 'results'} className="tab-panel">
              {resultsPanel}
            </div>
            <div role="tabpanel" id={`${tabsId}-panel-sql`} aria-labelledby={`${tabsId}-tab-sql`} hidden={tab !== 'sql'} className="tab-panel">
              {sqlPanel}
            </div>
          </>
        )}
      </div>

      {w.panel === 'schema' ? (
        live ? (
          <LiveSchemaDrawer state={liveSchema} os={schemaOs} onOs={setSchemaOs} onInsert={insert} onClose={() => setParam((p) => p.delete('panel'), false)} />
        ) : (
          <HuntSchemaDrawer state={huntSchema} onInsert={insert} onClose={() => setParam((p) => p.delete('panel'), false)} />
        )
      ) : null}

      {blocker.state === 'blocked' ? (
        <Modal title="Sair sem salvar?" onClose={() => blocker.reset?.()}>
          <div className="stack">
            <p>Esta consulta tem alterações não salvas. O rascunho fica guardado nesta aba e volta quando você reabrir a consulta.</p>
            <div className="modal-actions">
              <Button onClick={() => blocker.reset?.()}>Ficar</Button>
              <Button variant="primary" onClick={() => blocker.proceed?.()}>Sair</Button>
            </div>
          </div>
        </Modal>
      ) : null}
    </>
  );
}
