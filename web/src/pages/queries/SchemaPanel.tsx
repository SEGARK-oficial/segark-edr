import { useMemo, useState } from 'react';
import type { HuntSchema } from '../../api/hunt';
import type { LiveQuerySchema } from '../../api/liveDiscover';
import type { AsyncState } from '../../hooks/useAsync';
import { SidePanel } from '../../components/SidePanel';
import { ErrorBox, Loading, SearchInput } from '../../components/ui';
import type { SqlHints } from './SqlEditor';

/** Editor hints from the data lake schema (views and columns, the server's function list). */
export function huntHints(schema: HuntSchema | undefined, variables: string[]): SqlHints {
  return {
    dialect: 'clickhouse',
    schema: Object.fromEntries(
      (schema?.views ?? []).map((v) => [
        v.name,
        [
          ...v.columns.map((c) => ({ name: c.name, detail: c.type })),
          // The generic view keeps its feed's fields in a Map: offer how to read one.
          ...(v.name === 'events' ? [{ name: "columns['chave']", detail: 'valor de uma chave do Map' }] : []),
        ],
      ]),
    ),
    functions: schema?.functions_hint ?? [],
    variables,
  };
}

/** Editor hints from the Live Discover tables (the agent's SQLite). */
export function liveHints(schema: LiveQuerySchema | undefined, variables: string[]): SqlHints {
  return {
    dialect: 'sqlite',
    schema: Object.fromEntries((schema?.tables ?? []).map((t) => [t.name, t.columns.map((c) => ({ name: c.name, detail: c.type }))])),
    functions: schema?.functions ?? [],
    variables,
  };
}

/** The data lake schema in a drawer: search, the views and their columns; a name inserts into the editor. */
export function HuntSchemaDrawer({
  state,
  onInsert,
  onClose,
}: {
  state: AsyncState<HuntSchema>;
  onInsert: (text: string) => void;
  onClose: () => void;
}) {
  const [search, setSearch] = useState('');
  const needle = search.trim().toLowerCase();
  const views = useMemo(
    () =>
      (state.data?.views ?? [])
        .map((v) => {
          const whole = v.name.toLowerCase().includes(needle) || (v.description ?? '').toLowerCase().includes(needle);
          return { ...v, columns: whole ? v.columns : v.columns.filter((c) => c.name.toLowerCase().includes(needle) || (c.description ?? '').toLowerCase().includes(needle)) };
        })
        .filter((v) => !needle || v.columns.length > 0 || v.name.toLowerCase().includes(needle)),
    [state.data, needle],
  );
  return (
    <SidePanel label="Esquema" title="Views e colunas do data lake" onClose={onClose} focusKey="schema">
      <div className="stack-tight">
        <SearchInput label="Buscar no esquema" placeholder="Buscar view ou coluna" value={search} onChange={(e) => setSearch(e.target.value)} />
        {state.error ? (
          <ErrorBox error={state.error} onRetry={state.reload} />
        ) : !state.data ? (
          <Loading text="Carregando o esquema…" />
        ) : views.length === 0 ? (
          <p className="muted">Nada no esquema para “{search}”.</p>
        ) : (
          views.map((v) => (
            <details key={v.name} className="q-schema-view" open={Boolean(needle) || undefined}>
              <summary>
                <span className="mono">{v.name}</span> <span className="muted small">{v.columns.length} colunas</span>
              </summary>
              {v.description ? <p className="small muted">{v.description}</p> : null}
              <button type="button" className="btn btn-small" onClick={() => onInsert(v.name)}>Inserir {v.name}</button>
              <ul className="q-schema-cols">
                {v.columns.map((c) => (
                  <li key={c.name}>
                    <button type="button" className="link-button mono" onClick={() => onInsert(c.name)} title={`Inserir ${c.name}`}>{c.name}</button>
                    <span className="muted small"> {c.type}</span>
                    {c.description ? <span className="small"> — {c.description}</span> : null}
                    {c.example ? <span className="small muted"> ex.: <span className="mono">{c.example}</span></span> : null}
                  </li>
                ))}
              </ul>
            </details>
          ))
        )}
      </div>
    </SidePanel>
  );
}
