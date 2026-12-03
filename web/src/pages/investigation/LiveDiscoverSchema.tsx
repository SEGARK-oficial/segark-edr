import { useMemo, useState } from 'react';
import type { LiveQuerySchema, QueryOs, SchemaTable } from '../../api/liveDiscover';
import { SidePanel } from '../../components/SidePanel';
import { Badge, ErrorBox, Loading, SearchInput, Segmented } from '../../components/ui';
import type { AsyncState } from '../../hooks/useAsync';
import { formatNumber } from '../../lib/format';
import { NEEDS_LABEL, PRIVILEGE_LABEL } from './liveDiscoverModel';

function TableEntry({
  table,
  open,
  onToggle,
  onInsert,
}: {
  table: SchemaTable;
  open: boolean;
  onToggle: () => void;
  onInsert: (text: string) => void;
}) {
  const columnsId = `ld-cols-${table.name}`;
  return (
    <li className="ld-table">
      <div className="ld-table-head">
        <button
          type="button"
          className="btn-icon btn-small"
          aria-expanded={open}
          aria-controls={columnsId}
          aria-label={open ? `Recolher colunas de ${table.name}` : `Mostrar colunas de ${table.name}`}
          onClick={onToggle}
        >
          <span aria-hidden="true">{open ? '▾' : '▸'}</span>
        </button>
        <button
          type="button"
          className="link-button mono"
          title={`Inserir "${table.name}" no editor`}
          onClick={() => onInsert(table.name)}
        >
          {table.name}
        </button>
        <span className="badge-row">
          {table.required_any.length > 0 ? (
            <Badge tone="warning" title="A tabela só responde com uma restrição de igualdade nestas colunas">
              exige {table.required_any.map((c) => `${c}=`).join(' ou ')}
            </Badge>
          ) : null}
          {table.needs.map((n) => (
            <Badge key={n} tone="warning">
              {NEEDS_LABEL[n] ?? `requer ${n}`}
            </Badge>
          ))}
          {table.privilege && table.privilege !== 'none' && PRIVILEGE_LABEL[table.privilege] ? (
            <Badge tone="neutral">{PRIVILEGE_LABEL[table.privilege]}</Badge>
          ) : null}
        </span>
      </div>
      {table.description ? <p className="ld-table-desc small muted">{table.description}</p> : null}
      {open ? (
        <div id={columnsId} className="ld-table-body">
          {table.notes ? <p className="small muted">{table.notes}</p> : null}
          <ul className="ld-columns">
            {table.columns.map((c) => (
              <li key={c.name}>
                <button
                  type="button"
                  className="link-button mono"
                  title={`Inserir "${c.name}" no editor`}
                  onClick={() => onInsert(c.name)}
                >
                  {c.name}
                </button>{' '}
                <span className="col-type">{c.type}</span>
              </li>
            ))}
            {table.hidden_columns.map((c) => (
              <li key={`h-${c.name}`}>
                <button
                  type="button"
                  className="link-button mono"
                  title="Coluna de argumento (use com =)"
                  onClick={() => onInsert(c.name)}
                >
                  {c.name}
                </button>{' '}
                <span className="col-type">{c.type} · argumento</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </li>
  );
}

/** Table/column browser of the agent's LiveQuery engine; clicking a name inserts it in the editor. */
export function LiveDiscoverSchema({
  schema,
  onInsert,
  initialSearch = '',
}: {
  schema: LiveQuerySchema;
  onInsert: (text: string) => void;
  initialSearch?: string;
}) {
  const [search, setSearch] = useState(initialSearch);
  const [open, setOpen] = useState<Set<string>>(() => new Set(initialSearch ? [initialSearch] : []));
  const needle = search.trim().toLowerCase();

  const groups = useMemo(() => {
    const matching = schema.tables.filter(
      (t) =>
        !needle ||
        t.name.toLowerCase().includes(needle) ||
        t.description.toLowerCase().includes(needle) ||
        t.columns.some((c) => c.name.toLowerCase().includes(needle)),
    );
    const known = schema.groups
      .map((g) => ({ ...g, tables: matching.filter((t) => t.group === g.id) }))
      .filter((g) => g.tables.length > 0);
    const rest = matching.filter((t) => !schema.groups.some((g) => g.id === t.group));
    return rest.length ? [...known, { id: '_other', label: 'Outras', tables: rest }] : known;
  }, [schema, needle]);

  const toggle = (name: string) =>
    setOpen((s) => {
      const next = new Set(s);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });

  return (
    <div className="ld-schema stack-tight">
      <SearchInput
        label="Buscar tabela ou coluna"
        placeholder="Buscar tabela ou coluna…"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
      />
      <p className="small muted">
        {formatNumber(schema.tables.length)} tabelas · agente <span className="mono">{schema.agent_commit}</span>. Clique
        num nome para inseri-lo no SQL.
      </p>
      {groups.length === 0 ? <p className="muted small">Nenhuma tabela encontrada.</p> : null}
      {groups.map((g) => (
        <section key={g.id} className="ld-schema-group" aria-label={g.label}>
          <h3 className="h3">{g.label}</h3>
          <ul className="ld-tables">
            {g.tables.map((t) => (
              <TableEntry
                key={t.name}
                table={t}
                open={open.has(t.name) || (needle !== '' && t.columns.some((c) => c.name.toLowerCase().includes(needle)))}
                onToggle={() => toggle(t.name)}
                onInsert={onInsert}
              />
            ))}
          </ul>
        </section>
      ))}
      {schema.functions.length > 0 ? (
        <p className="small muted">
          Funções permitidas: <span className="mono">{schema.functions.join(', ')}</span>
        </p>
      ) : null}
    </div>
  );
}

/** The schema reference as a drawer beside the editor (not always on screen). */
export function SchemaDrawer({
  state,
  os,
  onOs,
  onInsert,
  onClose,
  initialSearch,
}: {
  state: AsyncState<LiveQuerySchema>;
  os: QueryOs;
  onOs: (os: QueryOs) => void;
  onInsert: (text: string) => void;
  onClose: () => void;
  initialSearch?: string;
}) {
  return (
    <SidePanel label="Referência" title="Tabelas e colunas" onClose={onClose} focusKey="schema">
      <div className="stack-tight">
        <Segmented<QueryOs>
          legend="Sistema das tabelas"
          value={os}
          onChange={onOs}
          options={[
            { value: 'linux', label: 'Linux' },
            { value: 'windows', label: 'Windows' },
          ]}
        />
        {state.error ? (
          <ErrorBox error={state.error} onRetry={state.reload} />
        ) : state.data && !state.loading ? (
          <LiveDiscoverSchema key={`${os}|${initialSearch ?? ''}`} schema={state.data} onInsert={onInsert} initialSearch={initialSearch} />
        ) : (
          <Loading text="Carregando as tabelas…" />
        )}
      </div>
    </SidePanel>
  );
}
