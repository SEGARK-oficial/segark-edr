import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useLocation, useSearchParams } from 'react-router';
import { datalakeApi, type CatalogEntry, type DatalakeLibrary, type RangePresetValue } from '../../api/datalake';
import { Modal } from '../../components/Modal';
import { PRESET_LABEL } from '../../components/TimeRange';
import { Badge, Card, Field, Loadable, SearchInput, Segmented } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { plural } from '../../lib/format';
import { checkValues, definitionToParams, liveDiscoverHref, readVars, resolveCatalog } from './datalakeDefinition';
import { QueryDefinition } from './QueryDefinition';
import { LiveCheckLink } from './SearchOrigin';
import './datalake.css';

const WINDOWS: RangePresetValue[] = ['24h', '7d', '30d'];

function normalize(text: string): string {
  return text.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
}

function matches(entry: CatalogEntry, q: string): boolean {
  if (!q) return true;
  const hay = normalize([entry.title, entry.description, ...(entry.mitre ?? []), ...entry.params.map((p) => p.label)].join(' '));
  return normalize(q)
    .split(/\s+/)
    .filter(Boolean)
    .every((word) => hay.includes(word));
}

/** Parameters of one catalog search, then "Buscar no data lake" (the builder or the indicator lookup, filled). */
function CatalogParams({
  entry,
  library,
  initial,
  onClose,
  onRun,
}: {
  entry: CatalogEntry;
  library: DatalakeLibrary;
  initial: Record<string, string>;
  onClose: () => void;
  onRun: (values: Record<string, string>, preset: RangePresetValue, execute: boolean) => void;
}) {
  const [values, setValues] = useState<Record<string, string>>(() =>
    Object.fromEntries(entry.params.map((p) => [p.name, initial[p.name] ?? ''])),
  );
  const defaultWindow = (entry.definition.range?.preset ?? library.default_range) as RangePresetValue;
  const [preset, setPreset] = useState<RangePresetValue>(WINDOWS.includes(defaultWindow) ? defaultWindow : '7d');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const checked = checkValues(entry, values);
  const live = 'values' in checked ? liveDiscoverHref(entry, checked.values) : null;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if ('errors' in checked) {
      setErrors(checked.errors);
      return;
    }
    onRun(checked.values, preset, true);
  };

  return (
    <Modal title={entry.title} onClose={onClose}>
      <form className="stack" onSubmit={submit} aria-label={`Parâmetros: ${entry.title}`} noValidate>
        <p className="muted">{entry.description}</p>
        <div className="badge-row">
          {entry.mitre?.map((t) => (
            <Badge key={t}>{t}</Badge>
          ))}
        </div>
        <details className="datalake-disclosure">
          <summary>Definição da consulta</summary>
          <QueryDefinition definition={entry.definition} />
        </details>
        <div className="datalake-params">
          {entry.params.map((p) => (
            <Field key={p.name} label={p.label} required={p.required} error={errors[p.name]} hint={p.required ? undefined : 'Em branco, a busca não restringe este parâmetro.'}>
              <input
                className="mono"
                value={values[p.name]}
                placeholder={p.example ? `ex.: ${p.example}` : undefined}
                maxLength={1024}
                autoComplete="off"
                onChange={(e) => {
                  setValues((v) => ({ ...v, [p.name]: e.target.value }));
                  setErrors((x) => ({ ...x, [p.name]: '' }));
                }}
              />
            </Field>
          ))}
          <Field label="Período">
            <select value={preset} onChange={(e) => setPreset(e.target.value as RangePresetValue)}>
              {WINDOWS.map((w) => (
                <option key={w} value={w}>
                  {PRESET_LABEL[w]}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <div className="button-row">
          <button type="submit" className="btn btn-primary">
            Buscar no data lake
          </button>
          <button type="button" className="btn" onClick={() => {
            if ('errors' in checked) setErrors(checked.errors);
            else onRun(checked.values, preset, false);
          }}>
            Usar como modelo
          </button>
          {live ? <LiveCheckLink href={live} className="btn" /> : null}
          <button type="button" className="btn btn-ghost" onClick={onClose}>
            Cancelar
          </button>
        </div>
        {entry.live_discover && !live ? (
          <p className="muted small">Preencha os parâmetros para conferir também agora nos endpoints (Live Discover).</p>
        ) : null}
      </form>
    </Modal>
  );
}

/**
 * Ready-made searches of the data lake, by category. State in the URL: `category`, `q`, and the open search
 * (`catalog=<id>` with `v.<param>=<valor>`); `run=1` with valid values runs it at once (links from other screens).
 */
export function DatalakeCatalog() {
  const [params, setParams] = useSearchParams();
  const { pathname, state } = useLocation();
  const library = useAsync((signal) => datalakeApi.library(signal), []);
  const category = params.get('category') ?? '';
  const q = params.get('q') ?? '';
  const openId = params.get('catalog');
  const lib = library.data;
  const open = openId && lib ? lib.searches.find((s) => s.id === openId) : undefined;

  const setParam = (changes: Record<string, string | null>, replace = true) => {
    const next = new URLSearchParams(params);
    next.set('tab', 'catalog');
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace, state });
  };

  const close = () => {
    const next = new URLSearchParams(params);
    next.delete('catalog');
    next.delete('run');
    for (const k of Array.from(next.keys())) if (k.startsWith('v.')) next.delete(k);
    next.set('tab', 'catalog');
    setParams(next, { state });
  };

  const run = (entry: CatalogEntry, values: Record<string, string>, preset?: RangePresetValue, replace = false, execute = true) => {
    const origin = new URLSearchParams({ catalog: entry.id });
    for (const [k, v] of Object.entries(values)) origin.set(`v.${k}`, v);
    const definition = resolveCatalog(entry, values, preset);
    // A link from a device's screen (a detection's "Quem gravou este arquivo") scopes the search to that device.
    const device = params.get('device_id');
    if (device && definition.kind === 'events') definition.device_id = device;
    const back = new URLSearchParams({ tab: 'catalog' });
    if (category) back.set('category', category);
    if (q) back.set('q', q);
    setParams(definitionToParams(definition, origin, execute), {
      replace, state: { ...state, returnTo: state?.returnTo ?? `${pathname}?${back}` },
    });
  };

  // A link with `run=1` and every value valid goes straight to the results.
  const autoRan = useRef(false);
  useEffect(() => {
    if (autoRan.current || !open || params.get('run') !== '1') return;
    autoRan.current = true;
    const checked = checkValues(open, readVars(params));
    if ('values' in checked) run(open, checked.values, undefined, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const visible = useMemo(
    () => (lib?.searches ?? []).filter((s) => (!category || s.category === category) && matches(s, q)),
    [lib, category, q],
  );

  return (
    <Card title="Consultas do catálogo">
      <Loadable state={library} loadingText="Carregando o catálogo…">
        {(data) => (
          <div className="stack">
            <div className="filters filters-plain">
              <SearchInput
                label="Buscar no catálogo"
                placeholder="IP, hash, persistência, T1071…"
                value={q}
                maxLength={120}
                onChange={(e) => setParam({ q: e.target.value })}
              />
              <Segmented
                legend="Categoria"
                value={category}
                onChange={(c) => setParam({ category: c || null })}
                options={[{ value: '', label: 'Todas' }, ...data.categories.map((c) => ({ value: c.id, label: c.label }))]}
              />
            </div>
            <p className="muted small" role="status">
              {plural(visible.length, 'consulta', 'consultas')}
            </p>
            {visible.length === 0 ? <p className="muted">Nenhuma busca do catálogo com esses termos.</p> : null}
            {data.categories
              .filter((c) => visible.some((s) => s.category === c.id))
              .map((c) => (
                <section key={c.id} className="datalake-catalog-section" aria-label={c.label}>
                  <h3>{c.label}</h3>
                  <ul className="datalake-list">
                    {visible
                      .filter((s) => s.category === c.id)
                      .map((s) => (
                        <li key={s.id}>
                          <article className="datalake-entry" aria-label={s.title}>
                            <div className="datalake-entry-name">
                              <h4>{s.title}</h4>
                              <p>{s.description}</p>
                            </div>
                            <div className="datalake-entry-meta">
                              {s.live_discover ? (
                                <Badge tone="neutral" title="Há uma consulta equivalente que roda agora nos endpoints online.">
                                  Também ao vivo
                                </Badge>
                              ) : null}
                            </div>
                            <div className="button-row">
                              <button
                                type="button"
                                className="btn btn-small"
                                aria-label={`Abrir ${s.title}`}
                                onClick={() => setParam({ catalog: s.id }, false)}
                              >
                                Abrir
                              </button>
                            </div>
                          </article>
                        </li>
                      ))}
                  </ul>
                </section>
              ))}
            {open ? (
              <CatalogParams
                key={open.id}
                entry={open}
                library={data}
                initial={readVars(params)}
                onClose={close}
                onRun={(values, preset, execute) => run(open, values, preset, false, execute)}
              />
            ) : null}
          </div>
        )}
      </Loadable>
    </Card>
  );
}
