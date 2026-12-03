/** Scheduled queries of the `data_collection` type: the agent's pack (enable/interval) plus own queries. */
import { useMemo, useState } from 'react';
import type { CustomQuery, PackQuery, ScheduledQueries, ScheduledQueryCatalog } from '../../api/policies';
import { Badge, Field, Loadable, Mono } from '../../components/ui';
import type { AsyncState } from '../../hooks/useAsync';
import { label } from '../../lib/labels';
import { checkCustomQuery, scheduledCount } from './content';
import { COST_LABEL, COST_TONE, PRIVILEGE_LABEL } from './policyLabels';

const EMPTY: ScheduledQueries = { mode: 'agent_default', overrides: {}, custom: [] };

function normalise(value: ScheduledQueries | undefined): ScheduledQueries {
  return {
    mode: value?.mode === 'custom' ? 'custom' : 'agent_default',
    overrides: value?.overrides ?? {},
    custom: value?.custom ?? [],
  };
}

export function ScheduledQueriesEditor({
  value: raw,
  onChange,
  disabled,
  catalog,
}: {
  value: ScheduledQueries | undefined;
  onChange: (next: ScheduledQueries) => void;
  disabled: boolean;
  catalog: AsyncState<ScheduledQueryCatalog> | undefined;
}) {
  const value = normalise(raw ?? EMPTY);
  return (
    <div className="stack">
      <fieldset className="pol-mode">
        <legend className="sr-only">Origem das consultas agendadas</legend>
        <label className="pol-mode-option">
          <input
            type="radio"
            name="scheduled-mode"
            checked={value.mode === 'agent_default'}
            disabled={disabled}
            onChange={() => onChange({ ...value, mode: 'agent_default' })}
          />
          <span>
            <strong>Pacote padrão do agente</strong>
            <span className="muted small">
              O agente roda o pacote embutido dele; a política não envia consultas (nenhum chunk telemetry_pack).
            </span>
          </span>
        </label>
        <label className="pol-mode-option">
          <input
            type="radio"
            name="scheduled-mode"
            checked={value.mode === 'custom'}
            disabled={disabled}
            onChange={() => onChange({ ...value, mode: 'custom' })}
          />
          <span>
            <strong>Personalizado</strong>
            <span className="muted small">
              A política envia o pacote do agente com as suas escolhas (habilitar, intervalo) e consultas próprias.
            </span>
          </span>
        </label>
      </fieldset>
      {catalog ? (
        <Loadable state={catalog} loadingText="Carregando o pacote de consultas do agente…">
          {(cat) => <CustomMode value={value} onChange={onChange} disabled={disabled} catalog={cat} />}
        </Loadable>
      ) : null}
    </div>
  );
}

function CustomMode({
  value,
  onChange,
  disabled,
  catalog,
}: {
  value: ScheduledQueries;
  onChange: (next: ScheduledQueries) => void;
  disabled: boolean;
  catalog: ScheduledQueryCatalog;
}) {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState('');
  const custom = value.mode === 'custom';
  const count = scheduledCount(value, catalog);
  const over = count > catalog.max_queries;
  const categoryLabel = useMemo(
    () => Object.fromEntries(catalog.categories.map((c) => [c.value, c.label])) as Record<string, string>,
    [catalog.categories],
  );
  const term = search.trim().toLowerCase();
  const visible = catalog.queries.filter(
    (q) =>
      (!category || q.category === category) &&
      (!term ||
        q.name.toLowerCase().includes(term) ||
        (q.description ?? '').toLowerCase().includes(term) ||
        q.mitre.some((m) => m.toLowerCase().includes(term))),
  );

  const setOverride = (q: PackQuery, patch: { enabled?: boolean; interval?: number }) => {
    const current = { ...(value.overrides[q.name] ?? {}), ...patch };
    const stored: { enabled?: boolean; interval?: number } = {};
    if (current.enabled === false) stored.enabled = false;
    if (current.interval !== undefined && current.interval !== q.interval) stored.interval = current.interval;
    const overrides = { ...value.overrides };
    if (Object.keys(stored).length) overrides[q.name] = stored;
    else delete overrides[q.name];
    onChange({ ...value, overrides });
  };

  const setAll = (enabled: boolean) => {
    const overrides = { ...value.overrides };
    for (const q of visible) {
      const interval = overrides[q.name]?.interval;
      const stored: { enabled?: boolean; interval?: number } = {};
      if (!enabled) stored.enabled = false;
      if (interval !== undefined) stored.interval = interval;
      if (Object.keys(stored).length) overrides[q.name] = stored;
      else delete overrides[q.name];
    }
    onChange({ ...value, overrides });
  };

  if (!custom) {
    const ignored = Object.keys(value.overrides).length + value.custom.length;
    return (
      <p className="muted small">
        O pacote padrão tem {catalog.queries.length} consultas.
        {ignored > 0 ? ` ${ignored === 1 ? 'A personalização guardada só vale' : `As ${ignored} personalizações guardadas só valem`} no modo Personalizado.` : ''}
      </p>
    );
  }

  return (
    <div className="stack">
      <p className={over ? 'inline-error' : 'pol-counter'} role="status" aria-live="polite">
        {count} de {catalog.max_queries} consultas agendadas
        {over ? ' — acima do limite do agente: desabilite consultas para salvar.' : ''}
      </p>
      <div className="filters filters-plain">
        <Field label="Buscar consulta">
          <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="nome, descrição ou MITRE" />
        </Field>
        <Field label="Categoria">
          <select value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">Todas</option>
            {catalog.categories.map((c) => (
              <option key={c.value} value={c.value}>
                {c.label}
              </option>
            ))}
          </select>
        </Field>
        {!disabled ? (
          <div className="filters-actions button-row">
            <button type="button" className="btn btn-small" onClick={() => setAll(true)}>
              Habilitar as visíveis
            </button>
            <button type="button" className="btn btn-small" onClick={() => setAll(false)}>
              Desabilitar as visíveis
            </button>
          </div>
        ) : null}
      </div>
      <div className="table-wrap pol-queries">
        <table className="table table-compact">
          <caption className="sr-only">Consultas do pacote do agente</caption>
          <thead>
            <tr>
              <th scope="col">Habilitada</th>
              <th scope="col">Consulta</th>
              <th scope="col">Categoria</th>
              <th scope="col">Intervalo (s)</th>
              <th scope="col">Custo e privilégio</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((q) => {
              const ov = value.overrides[q.name] ?? {};
              const enabled = ov.enabled ?? true;
              return (
                <tr key={q.name} className={enabled ? undefined : 'pol-row-off'}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Habilitar ${q.name}`}
                      checked={enabled}
                      disabled={disabled}
                      onChange={(e) => setOverride(q, { enabled: e.target.checked })}
                    />
                  </td>
                  <td>
                    <Mono>{q.name}</Mono>
                    {q.description ? <div className="muted small">{q.description}</div> : null}
                    {q.mitre.length ? <div className="small">MITRE: {q.mitre.join(', ')}</div> : null}
                    <details className="pol-sql">
                      <summary>SQL</summary>
                      <pre className="json">{q.sql}</pre>
                    </details>
                  </td>
                  <td>{label(categoryLabel, q.category)}</td>
                  <td>
                    <IntervalInput
                      label={`Intervalo de ${q.name} (s)`}
                      value={ov.interval ?? q.interval}
                      min={catalog.min_interval}
                      max={catalog.max_interval}
                      disabled={disabled || !enabled}
                      onChange={(n) => setOverride(q, { interval: n })}
                    />
                    {ov.interval !== undefined ? <div className="muted small">padrão {q.interval}</div> : null}
                  </td>
                  <td>
                    <span className="badge-row">
                      {q.cost ? <Badge tone={COST_TONE[q.cost] ?? 'neutral'}>{label(COST_LABEL, q.cost)}</Badge> : null}
                      {q.privilege ? (
                        <Badge tone={q.privilege === 'root_required' ? 'warning' : 'neutral'}>
                          {label(PRIVILEGE_LABEL, q.privilege)}
                        </Badge>
                      ) : null}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {visible.length === 0 ? <p className="muted">Nenhuma consulta com esse filtro.</p> : null}
      </div>
      <CustomQueries value={value} onChange={onChange} disabled={disabled} catalog={catalog} categoryLabel={categoryLabel} />
    </div>
  );
}

/** Number input that only reports valid values (the text may be incomplete while typing). */
function IntervalInput({
  label: aria,
  value,
  min,
  max,
  disabled,
  onChange,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  disabled: boolean;
  onChange: (n: number) => void;
}) {
  const [text, setText] = useState(String(value));
  const [seen, setSeen] = useState(value);
  if (seen !== value) {
    setSeen(value);
    if (Number(text) !== value) setText(String(value));
  }
  const n = Number(text);
  const valid = text !== '' && Number.isInteger(n) && n >= min && n <= max;
  return (
    <input
      type="number"
      className="pol-number"
      aria-label={aria}
      min={min}
      max={max}
      value={text}
      disabled={disabled}
      aria-invalid={valid ? undefined : true}
      title={valid ? undefined : `Entre ${min} e ${max} segundos`}
      onChange={(e) => {
        setText(e.target.value);
        const next = Number(e.target.value);
        if (e.target.value !== '' && Number.isInteger(next) && next >= min && next <= max) onChange(next);
      }}
    />
  );
}

const BLANK: CustomQuery = { name: '', sql: '', interval: 3600, snapshot: true, description: '', category: 'custom' };

function CustomQueries({
  value,
  onChange,
  disabled,
  catalog,
  categoryLabel,
}: {
  value: ScheduledQueries;
  onChange: (next: ScheduledQueries) => void;
  disabled: boolean;
  catalog: ScheduledQueryCatalog;
  categoryLabel: Record<string, string>;
}) {
  const [editing, setEditing] = useState<number | 'new' | null>(null);
  const [draft, setDraft] = useState<CustomQuery>(BLANK);
  const [error, setError] = useState<string | null>(null);
  const others = editing === 'new' || editing === null ? value.custom : value.custom.filter((_, i) => i !== editing);

  const start = (index: number | 'new') => {
    setEditing(index);
    setDraft(index === 'new' ? { ...BLANK, interval: Math.max(BLANK.interval, catalog.min_interval) } : { ...value.custom[index] });
    setError(null);
  };
  const save = () => {
    const query = { ...draft, name: draft.name.trim(), description: draft.description.trim() };
    const problem = checkCustomQuery(query, catalog, others);
    if (problem) {
      setError(problem);
      return;
    }
    const custom = editing === 'new' ? [...value.custom, query] : value.custom.map((q, i) => (i === editing ? query : q));
    onChange({ ...value, custom });
    setEditing(null);
  };
  const categories = [{ value: 'custom', label: 'Própria' }, ...catalog.categories.filter((c) => c.value !== 'custom')];

  return (
    <div className="stack">
      <h4 className="h3">Consultas próprias</h4>
      {value.custom.length === 0 ? (
        <p className="muted small">Nenhuma consulta própria.</p>
      ) : (
        <table className="table table-compact">
          <caption className="sr-only">Consultas próprias</caption>
          <thead>
            <tr>
              <th scope="col">Nome</th>
              <th scope="col">Categoria</th>
              <th scope="col">Intervalo (s)</th>
              <th scope="col">Resultado</th>
              <th scope="col">
                <span className="sr-only">Ações</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {value.custom.map((q, i) => (
              <tr key={q.name}>
                <td>
                  <Mono>{q.name}</Mono>
                  {q.description ? <div className="muted small">{q.description}</div> : null}
                </td>
                <td>{q.category === 'custom' ? 'Própria' : label(categoryLabel, q.category)}</td>
                <td>{q.interval}</td>
                <td>{q.snapshot ? 'Foto completa' : 'Diferencial'}</td>
                <td>
                  {!disabled ? (
                    <span className="button-row">
                      <button type="button" className="btn btn-small" aria-label={`Editar ${q.name}`} onClick={() => start(i)}>
                        Editar
                      </button>
                      <button
                        type="button"
                        className="btn btn-small"
                        aria-label={`Remover ${q.name}`}
                        onClick={() => onChange({ ...value, custom: value.custom.filter((_, j) => j !== i) })}
                      >
                        Remover
                      </button>
                    </span>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!disabled && editing === null ? (
        <div>
          <button type="button" className="btn btn-small" onClick={() => start('new')}>
            Adicionar consulta própria
          </button>
        </div>
      ) : null}
      {editing !== null ? (
        <div className="pol-custom-form stack" role="group" aria-label="Consulta própria">
          <div className="grid grid-2">
            <Field label="Nome da consulta" hint="Vira o nome do feed no Data Lake.">
              <input value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} maxLength={64} />
            </Field>
            <Field label="Categoria da consulta">
              <select value={draft.category} onChange={(e) => setDraft({ ...draft, category: e.target.value })}>
                {categories.map((c) => (
                  <option key={c.value} value={c.value}>
                    {c.label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Intervalo (segundos)">
              <input
                type="number"
                min={catalog.min_interval}
                max={catalog.max_interval}
                value={draft.interval}
                onChange={(e) => setDraft({ ...draft, interval: Number(e.target.value) })}
              />
            </Field>
            <Field label="Descrição da consulta">
              <input value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} maxLength={500} />
            </Field>
          </div>
          <label className="check">
            <input type="checkbox" checked={draft.snapshot} onChange={(e) => setDraft({ ...draft, snapshot: e.target.checked })} />
            Enviar o resultado completo a cada execução (desligado: só linhas adicionadas/removidas)
          </label>
          <Field label="SQL (somente leitura)" hint={`SELECT sobre as tabelas do agente; até ${catalog.max_sql_bytes} bytes.`}>
            <textarea
              className="mono"
              rows={5}
              value={draft.sql}
              onChange={(e) => setDraft({ ...draft, sql: e.target.value })}
              spellCheck={false}
            />
          </Field>
          {error ? (
            <div className="inline-error" role="alert">
              {error}
            </div>
          ) : null}
          <div className="button-row">
            <button type="button" className="btn btn-primary btn-small" onClick={save}>
              {editing === 'new' ? 'Incluir consulta' : 'Atualizar consulta'}
            </button>
            <button type="button" className="btn btn-small" onClick={() => setEditing(null)}>
              Cancelar
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
