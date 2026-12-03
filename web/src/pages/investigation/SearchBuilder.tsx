import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from 'react';
import { useLocation, useSearchParams } from 'react-router';
import { consoleApi } from '../../api/console';
import { savedSearchesApi, type SavedSearch } from '../../api/datalake';
import { searchApi } from '../../api/endpoints';
import type { SearchFilter, SearchRequest, SearchResponse, SearchSchema } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { rangeSpanMs, resolveRange, TimeRangeFields } from '../../components/TimeRange';
import { PickList } from '../../components/PickList';
import { Card, CursorPager, Field, InlineError, Loadable, SearchInput } from '../../components/ui';
import { Icon } from '../../components/icons';
import { NavigationGuard } from '../../components/NavigationGuard';
import { useAsync } from '../../hooks/useAsync';
import { useDebounced } from '../../hooks/useDebounced';
import { EventTable } from './EventTable';
import { plural, shortId } from '../../lib/format';
import {
  checkParam,
  compileWildcard,
  draftFromParams,
  draftToDefinition,
  draftToParams,
  FIELD_RE,
  FILTER_OPS,
  LIMITS,
  originParams,
  parseColumns,
  sameDefinition,
  type FilterDraft,
  type SearchDraft,
} from './datalakeDefinition';
import { SaveSearchDialog } from './SaveSearchDialog';
import { SearchOrigin } from './SearchOrigin';

export { FILTER_OPS, draftToParams } from './datalakeDefinition';
export type { FilterDraft, SearchDraft } from './datalakeDefinition';

const MAX_SPAN_MS = 31 * 86_400_000;

/** Validates the builder and produces the POST /api/search/events body. */
export function buildSearchRequest(
  draft: SearchDraft,
  schema: SearchSchema | undefined,
  now: number = Date.now(),
): { body: SearchRequest } | { error: string } {
  const body: SearchRequest = {};
  if (draft.feed) body.feed = draft.feed;
  if (draft.deviceId.trim()) body.device_id = draft.deviceId.trim();
  const span = rangeSpanMs(draft.range, now);
  if (draft.range.preset === 'custom') {
    if (!draft.range.from) return { error: 'Informe o início do período.' };
    if (span !== null && span <= 0) return { error: 'O fim do período precisa ser depois do início.' };
  }
  if (span !== null && span > MAX_SPAN_MS) return { error: 'O período máximo de busca é de 31 dias.' };
  const { from, to } = resolveRange(draft.range, now);
  if (from) body.from = from;
  if (to) body.to = to;

  const feedSchema = draft.feed && schema ? schema.feeds[draft.feed] : undefined;
  const filters: SearchFilter[] = [];
  for (const f of draft.filters) {
    const field = f.field.trim();
    if (!field && !f.value.trim()) continue;
    if (!FIELD_RE.test(field)) return { error: `Campo inválido: "${field}" (letras, dígitos, _ . -, até 64).` };
    if (feedSchema?.typed && !feedSchema.fields.some((x) => x.name === field)) {
      return { error: `O campo "${field}" não existe na fonte ${draft.feed}.` };
    }
    if (f.op === 'exists') {
      filters.push({ field, op: 'exists' });
    } else if (f.op === 'in') {
      const values = f.value
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean);
      if (values.length === 0) return { error: `Informe ao menos um valor para "${field}" (separados por vírgula).` };
      filters.push({ field, op: 'in', value: values });
    } else if (f.op === 'wildcard') {
      const filter = compileWildcard(f.value);
      if (!filter) return { error: `Use texto* ou *texto* no filtro "${field}".` };
      const type = feedSchema?.fields.find((item) => item.name === field)?.type;
      if (type && type !== 'String') return { error: `O filtro "${field}" precisa ser um campo de texto para usar curingas.` };
      filters.push({ field, ...filter });
    } else {
      if (!f.value.trim()) return { error: `Informe o valor do filtro "${field}".` };
      if (f.op === 'cidr') {
        const net = checkParam('cidr', f.value);
        if ('error' in net) return { error: `Filtro "${field}": ${net.error}` };
      }
      filters.push({ field, op: f.op, value: f.value.trim() });
    }
  }
  if (filters.length) body.filters = filters;
  const unknownColumn = feedSchema?.typed ? draft.columns.find((c) => !feedSchema.fields.some((x) => x.name === c)) : undefined;
  if (unknownColumn) return { error: `A coluna "${unknownColumn}" não existe na fonte ${draft.feed}.` };
  if (draft.text.trim()) body.text = draft.text.trim();
  body.limit = draft.limit;
  return { body };
}

/** The device of the search: typing a name lists the matches and a click fills the ID. */
function HistoricalDevicePicker({ deviceId, onChange }: { deviceId: string; onChange: (id: string) => void }) {
  const [search, setSearch] = useState('');
  const query = useDebounced(search.trim(), 300);
  const [picked, setPicked] = useState<{ id: string; hostname: string } | null>(null);
  const list = useAsync((signal) => consoleApi.devices({ q: query, limit: 20 }, signal), [query], { enabled: !!query });
  // Tied to what is typed now too: the list closes at once when a device is picked (the search is cleared).
  const items = query && search.trim() ? (list.data?.items ?? []) : [];
  const selected = picked?.id === deviceId ? picked.hostname : shortId(deviceId);
  return (
    <div className="stack-tight">
      <Field label="Dispositivo">
        <SearchInput
          label="Buscar dispositivo pelo nome"
          placeholder="Nome do dispositivo"
          value={search}
          maxLength={64}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') e.preventDefault(); }}
        />
      </Field>
      {query && list.loading && !items.length ? <span role="status" className="muted small">Buscando dispositivos…</span> : null}
      {query && !list.loading && !list.error && !items.length ? <span className="muted small">Nenhum dispositivo encontrado.</span> : null}
      {query ? <InlineError error={list.error} /> : null}
      <PickList
        label="Dispositivos encontrados"
        items={items}
        keyOf={(device) => device.id}
        isCurrent={(device) => device.id === deviceId}
        currentHint="escolhido"
        onPick={(device) => {
          onChange(device.id);
          setPicked(device);
          setSearch('');
        }}
      >
        {(device) => device.hostname}
      </PickList>
      {deviceId.trim() ? (
        <span className="chip datalake-device-selection" title={deviceId}>
          <span>Selecionado: {selected}</span>
          <button type="button" className="chip-remove" aria-label="Remover o filtro de dispositivo" onClick={() => onChange('')}>
            <Icon name="close" size={12} />
          </button>
        </span>
      ) : null}
    </div>
  );
}

export function SearchBuilder() {
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const auth = useAuth();
  const schema = useAsync((signal) => searchApi.schema(signal), []);
  const savedId = params.get('saved');
  const saved = useAsync((signal) => savedSearchesApi.get(savedId as string, signal), [savedId], { enabled: !!savedId });
  const [draft, setDraft] = useState<SearchDraft>(() => draftFromParams(params));
  const [columnsText, setColumnsText] = useState(draft.columns.join(', '));
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState<{ body: SearchRequest; n: number; savedId?: string } | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [lastSaved, setLastSaved] = useState<SearchDraft | null>(null);
  const [filtersOpen, setFiltersOpen] = useState(!params.has('run'));
  const [savedNow, setSavedNow] = useState<SavedSearch | null>(null);
  const nextId = useRef(draft.filters.length + 1);
  const listId = useId();
  const columnsListId = useId();

  const feeds = useMemo(() => Object.keys(schema.data?.feeds ?? {}).sort(), [schema.data]);
  const fieldNames = useMemo(() => {
    const all = schema.data?.feeds ?? {};
    if (draft.feed && all[draft.feed]) return all[draft.feed].fields.map((f) => f.name);
    return Array.from(new Set(Object.values(all).flatMap((f) => f.fields.map((x) => x.name)))).sort();
  }, [schema.data, draft.feed]);
  const typed = !!(draft.feed && schema.data?.feeds[draft.feed]?.typed);
  const openSaved = savedNow ?? saved.data ?? null;
  const dirty = params.has('draft') &&
    draftToParams(draft).toString() !== draftToParams(lastSaved ?? draftFromParams(params)).toString();
  const fields = schema.data?.feeds[draft.feed]?.fields ?? [];
  const addFilter = (field = '') => {
    const id = nextId.current++;
    setDraft((d) => ({ ...d, filters: [...d.filters, { id, field, op: 'eq', value: '' }] }));
    setFiltersOpen(true);
  };

  const run = (d: SearchDraft) => {
    const built = buildSearchRequest(d, schema.data);
    if ('error' in built) {
      setError(built.error);
      return;
    }
    setError(null);
    setCursors([]);
    // The open saved search, unchanged: it runs as itself (the platform records the run and resolves its window).
    const asSaved =
      openSaved && openSaved.definition.kind === 'events' && sameDefinition(draftToDefinition(d), openSaved.definition)
        ? openSaved.id
        : undefined;
    setSubmitted((s) => ({ body: built.body, n: (s?.n ?? 0) + 1, savedId: asSaved }));
  };

  // Pivots from other pages (?device_id=…&feed=…&text=…) and opened saved or catalog searches (run=1) run at once.
  const autoRan = useRef(false);
  useEffect(() => {
    if (autoRan.current || schema.loading || saved.loading) return;
    autoRan.current = true;
    if (!params.has('draft') && (params.get('run') || params.get('device_id') || params.get('feed') || params.get('text'))) run(draft);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [schema.loading, saved.loading]);

  // "Buscar": the search goes to the URL. The page remounts this tool for a new query string and the
  // effect above runs it; the same search again (nothing changed in the URL) runs here.
  const search = (d: SearchDraft) => {
    const built = buildSearchRequest(d, schema.data);
    if ('error' in built) {
      setError(built.error);
      return;
    }
    const next = draftToParams(d, originParams(params));
    if (params.has('draft') || next.toString() === params.toString()) run(d);
    else setParams(next, { state });
  };

  const cursor = cursors[cursors.length - 1];
  const results = useAsync(
    async (signal): Promise<SearchResponse> => {
      if (submitted?.savedId) {
        const r = await savedSearchesApi.run(submitted.savedId, cursor ? { cursor } : {}, signal);
        if (r.kind === 'events') return { items: r.items, next_cursor: r.next_cursor, took_ms: r.took_ms };
        return { items: [], next_cursor: null, took_ms: 0 };
      }
      return searchApi.events(cursor ? { ...(submitted?.body ?? {}), cursor } : (submitted?.body ?? {}), signal);
    },
    [submitted?.n, cursor],
    { enabled: submitted !== null },
  );

  const submit = (e: FormEvent) => {
    e.preventDefault();
    search(draft);
  };

  const startSave = () => {
    const built = buildSearchRequest(draft, schema.data);
    if ('error' in built) {
      setError(built.error);
      return;
    }
    setError(null);
    setSaving(true);
  };

  const setFilter = (id: number, patch: Partial<FilterDraft>) =>
    setDraft((d) => ({ ...d, filters: d.filters.map((f) => (f.id === id ? { ...f, ...patch } : f)) }));

  return (
    <>
      <NavigationGuard when={dirty} includeTab title="Descartar alterações?" leaveLabel="Descartar">
        As alterações desta consulta ainda não foram salvas.
      </NavigationGuard>
      <SearchOrigin saved={openSaved} />
      <Card title="Busca de eventos" className="datalake-builder">
        {schema.error ? (
          <div className="state state-warning" role="alert">
            Não foi possível carregar o esquema de campos; você ainda pode buscar digitando os nomes dos campos.
          </div>
        ) : null}
        <form onSubmit={submit} className="stack" aria-label="Construtor de busca de eventos">
          <div className="datalake-query-grid">
            <Field label="Fonte (feed)">
              <select value={draft.feed} onChange={(e) => setDraft({ ...draft, feed: e.target.value })}>
                <option value="">Todas as fontes</option>
                {feeds.map((f) => (
                  <option key={f} value={f}>
                    {f}
                    {schema.data?.feeds[f]?.typed ? '' : ' (sem tabela tipada)'}
                  </option>
                ))}
              </select>
            </Field>
            <HistoricalDevicePicker deviceId={draft.deviceId} onChange={(deviceId) => setDraft({ ...draft, deviceId })} />
            <TimeRangeFields
              value={draft.range}
              onChange={(range) => setDraft({ ...draft, range })}
              presets={['1h', '6h', '24h', '7d', '30d', 'custom']}
            />
            <Field label="Texto livre">
              <input type="search" value={draft.text} onChange={(e) => setDraft({ ...draft, text: e.target.value })} maxLength={256} />
            </Field>
          </div>

          <details className="datalake-disclosure">
            <summary>Opções da busca</summary>
            <div className="datalake-query-options">
              <Field label="ID do dispositivo (opcional)">
                <input value={draft.deviceId} onChange={(e) => setDraft({ ...draft, deviceId: e.target.value })} maxLength={64} />
              </Field>
              <Field label="Resultados por página">
                <select value={draft.limit} onChange={(e) => setDraft({ ...draft, limit: Number(e.target.value) })}>
                  {LIMITS.map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Colunas em destaque (opcional)" hint="Separe os campos por vírgula.">
                <input
                  value={columnsText}
                  list={columnsListId}
                  maxLength={400}
                  placeholder="ex.: exe, remote_address"
                  onChange={(e) => {
                    setColumnsText(e.target.value);
                    setDraft({ ...draft, columns: parseColumns(e.target.value) });
                  }}
                />
              </Field>
              <datalist id={columnsListId}>
                {fieldNames.map((n) => (
                  <option key={n} value={n} />
                ))}
              </datalist>
            </div>
          </details>

          {fields.length > 0 ? (
            <details className="datalake-disclosure">
              <summary>Campos da fonte ({fields.length})</summary>
              <ul className="datalake-schema">
                {fields.map((field) => (
                  <li key={field.name}>
                    <code>{field.name}</code><span className="muted">{field.type}</span>
                    <button className="btn btn-small" type="button" disabled={draft.filters.length >= 20} onClick={() => addFilter(field.name)}>
                      Filtrar<span className="sr-only"> por {field.name}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
          <details className="datalake-disclosure" open={filtersOpen} onToggle={(e) => setFiltersOpen(e.currentTarget.open)}>
            <summary>Filtros por campo ({draft.filters.length})</summary>
            <fieldset className="filter-rows" aria-label="Filtros por campo">
              {draft.filters.map((f, index) => (
                <div key={f.id} className="filter-row">
                  <Field label={`Campo do filtro ${index + 1}`}>
                    {typed ? (
                      <select value={f.field} onChange={(e) => setFilter(f.id, { field: e.target.value })}>
                        <option value="">Selecione…</option>
                        {fieldNames.map((n) => (
                          <option key={n} value={n}>
                            {n}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        value={f.field}
                        list={listId}
                        onChange={(e) => setFilter(f.id, { field: e.target.value })}
                        maxLength={64}
                        placeholder="nome do campo"
                      />
                    )}
                  </Field>
                  <Field label={`Operador do filtro ${index + 1}`}>
                    <select value={f.op} onChange={(e) => setFilter(f.id, { op: e.target.value as FilterDraft['op'] })}>
                      {FILTER_OPS.map((op) => (
                        <option key={op.value} value={op.value}>
                          {op.label}
                        </option>
                      ))}
                    </select>
                  </Field>
                  {f.op !== 'exists' ? (
                    <Field label={`Valor do filtro ${index + 1}`} hint={
                      f.op === 'in' ? 'Separe os valores por vírgula.' :
                        f.op === 'wildcard' ? 'texto* busca por prefixo. *texto* busca por trecho.' : undefined
                    }>
                      <input value={f.value} onChange={(e) => setFilter(f.id, { value: e.target.value })} maxLength={1024} />
                    </Field>
                  ) : null}
                  <button
                    type="button"
                    className="btn btn-small"
                    aria-label={`Remover filtro ${index + 1}`}
                    onClick={() => setDraft((d) => ({ ...d, filters: d.filters.filter((x) => x.id !== f.id) }))}
                  >
                    Remover
                  </button>
                </div>
              ))}
              <datalist id={listId}>
                {fieldNames.map((n) => (
                  <option key={n} value={n} />
                ))}
              </datalist>
              <button
                type="button"
                className="btn btn-small"
                disabled={draft.filters.length >= 20}
                title={draft.filters.length >= 20 ? 'No máximo 20 filtros por busca.' : undefined}
                onClick={() => addFilter()}
              >
                Adicionar filtro
              </button>
            </fieldset>
          </details>
          {error ? (
            <div className="inline-error" role="alert">
              {error}
            </div>
          ) : null}
          <div className="button-row">
            <button type="submit" className="btn btn-primary">
              Buscar
            </button>
            {auth.can('analyst') ? (
              <button type="button" className="btn" onClick={startSave}>
                Salvar busca
              </button>
            ) : null}
            {dirty ? <span className="muted small" role="status">Alterações não salvas</span> : null}
          </div>
        </form>
      </Card>
      {saving ? (
        <SaveSearchDialog
          definition={draftToDefinition(draft)}
          existing={openSaved}
          onClose={() => setSaving(false)}
          onSaved={(s) => {
            setSaving(false);
            setSavedNow(s);
            setLastSaved(draft);
            // Saving a draft must never execute it.
            const next = draftToParams(draft, originParams(params));
            if (params.has('draft')) {
              next.delete('run');
              next.set('draft', '1');
            }
            next.set('saved', s.id);
            setParams(next, { replace: true, state });
          }}
        />
      ) : null}
      {submitted ? (
        <Card title="Resultados">
          <Loadable
            state={results}
            loadingText="Buscando…"
            isEmpty={(d) => d.items.length === 0 && cursors.length === 0}
            empty="Nenhum evento encontrado. Amplie o período ou remova filtros."
          >
            {(d) => (
              <>
                <EventTable items={d.items} caption="Eventos encontrados" columns={draft.columns} inspector />
                <CursorPager
                  page={cursors.length}
                  hasNext={!!d.next_cursor}
                  info={`${plural(d.items.length, 'evento', 'eventos')} · ${d.took_ms} ms`}
                  onPrevious={() => setCursors((c) => c.slice(0, -1))}
                  onNext={() => d.next_cursor && setCursors((c) => [...c, d.next_cursor as string])}
                />
              </>
            )}
          </Loadable>
        </Card>
      ) : null}
    </>
  );
}
