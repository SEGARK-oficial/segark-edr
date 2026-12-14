/** Form controls generated from the field metadata of `GET /api/policy-types`. */
import { useId, useState, type ReactNode } from 'react';
import type {
  FieldMeta,
  FimRule,
  Platform,
  PolicyContent,
  PolicyTypeMeta,
  Requirement,
  ScheduledQueries,
  ScheduledQueryCatalog,
} from '../../api/policies';
import { useHelpTip } from '../../components/HelpTip';
import { PlatformBadges } from '../../components/policy/PolicyBadges';
import { Badge } from '../../components/ui';
import type { AsyncState } from '../../hooks/useAsync';
import {
  allFields,
  checkCidr,
  checkEntry,
  checkFimPath,
  deepEqual,
  effectiveAt,
  fieldDeviates,
  formatValue,
  getAt,
  restoreField,
  setAt,
  withoutPaths,
} from './content';
import { DIRECTION_LABEL, REQUIREMENT_FALLBACK } from './policyLabels';
import { DeviceCategoryDefaults, DeviceExceptions, FirewallRulesList, LocalizedMessages } from './controlFields';
import { NetworkBlockEntries } from './NetworkBlockEntries';
import { ScheduledQueriesEditor } from './ScheduledQueriesEditor';

export interface FieldRowProps {
  field: FieldMeta;
  meta: PolicyTypeMeta;
  content: PolicyContent;
  onChange: (next: PolicyContent) => void;
  readOnly: boolean;
  requires: Partial<Record<Requirement, string>>;
  catalog?: AsyncState<ScheduledQueryCatalog>;
  /** The tenant requires a second administrator for risky publications. */
  secondApproval?: boolean;
  /** The unsaved change of this field weakens protection (PolicyForm). */
  weakened?: boolean;
  /** The system tab the editor shows: a setting shared with the other system says so (editing it changes both). */
  platform?: Platform;
  /** The section already shows this field's `no_effect` note (PolicyForm groups the repeated ones). */
  noteShown?: boolean;
}

const PLATFORM_NAME: Record<Platform, string> = { windows: 'Windows', linux: 'Linux' };

const COMPOSITE = new Set<FieldMeta['type']>([
  'weekdays',
  'path_list',
  'windows_path_list',
  'sha256_list',
  'string_list',
  'ip_list',
  'isolation_rules',
  'fim_rules',
  'telemetry_tables',
  'scheduled_queries',
  'device_exceptions',
  'device_category_defaults',
  'firewall_rules_list',
  'network_block_entries',
  'localized_messages',
]);

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function asStrings(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String) : [];
}

export function FieldRow({
  field,
  meta,
  content,
  onChange,
  readOnly,
  requires,
  catalog,
  secondApproval = false,
  weakened = false,
  platform,
  noteShown = false,
}: FieldRowProps) {
  const id = useId();
  const labelId = `${id}-label`;
  const tip = useHelpTip(field.label);
  // The control points to the help panel: closed, it is hidden but still read by assistive technology.
  const hintId = tip.id;
  const value = effectiveAt(meta, content, field.path);
  const deviates = fieldDeviates(field, content);
  const blockedBy =
    field.depends_on && !deepEqual(effectiveAt(meta, content, field.depends_on.path), field.depends_on.value)
      ? field.depends_on
      : null;
  const disabled = readOnly || !!field.locked || !!blockedBy;
  const set = (next: unknown) => onChange(setAt(content, field.path, next));
  const composite = COMPOSITE.has(field.type);
  const dependency = blockedBy ? allFields(meta).find((f) => deepEqual(f.path, blockedBy.path)) : undefined;
  const dependencyLabel = blockedBy ? dependency?.label ?? blockedBy.path.join('.') : '';
  // An enum dependency reads as its option ("Agendada"), a switch as "ligado".
  const dependencyValue = blockedBy
    ? dependency?.options?.find((o) => o.value === blockedBy.value)?.label ?? formatValue(blockedBy.value).toLowerCase()
    : '';
  const shown = (v: unknown) => field.options?.find((o) => o.value === v)?.label ?? formatValue(v);

  let control: ReactNode;
  switch (field.type) {
    case 'bool':
      control = (
        <span className="pol-switch">
          <input
            id={id}
            type="checkbox"
            role="switch"
            checked={value === true}
            disabled={disabled}
            aria-describedby={field.help ? hintId : undefined}
            onChange={(e) => set(e.target.checked)}
          />
          <span aria-hidden="true">{value === true ? 'Ligado' : 'Desligado'}</span>
        </span>
      );
      break;
    case 'enum':
      control = (
        <select
          id={id}
          value={value === undefined || value === null ? '' : String(value)}
          disabled={disabled}
          aria-describedby={field.help ? hintId : undefined}
          onChange={(e) => set(e.target.value)}
        >
          {(field.options ?? []).map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      );
      break;
    case 'int':
      control = <IntControl id={id} hintId={hintId} field={field} value={value} set={set} disabled={disabled} />;
      break;
    case 'time':
      control = (
        <input
          id={id}
          type="time"
          value={typeof value === 'string' ? value : ''}
          disabled={disabled}
          aria-describedby={field.help ? hintId : undefined}
          onChange={(e) => set(e.target.value)}
        />
      );
      break;
    case 'weekdays': {
      const days = asStrings(value);
      control = (
        <div className="pol-chips" role="group" aria-labelledby={labelId}>
          {(field.options ?? []).map((o) => (
            <label key={o.value} className={`pol-chip ${days.includes(o.value) ? 'pol-chip-on' : ''}`}>
              <input
                type="checkbox"
                checked={days.includes(o.value)}
                disabled={disabled}
                onChange={(e) => {
                  const next = e.target.checked ? [...days, o.value] : days.filter((d) => d !== o.value);
                  const order = (field.options ?? []).map((x) => x.value);
                  set(order.filter((d) => next.includes(d)));
                }}
              />
              {o.label}
            </label>
          ))}
        </div>
      );
      break;
    }
    case 'path_list':
    case 'windows_path_list':
    case 'sha256_list':
    case 'string_list':
    case 'ip_list':
      control = <ListControl field={field} value={asStrings(value)} set={set} disabled={disabled} />;
      break;
    case 'isolation_rules':
      control = <IsolationRules field={field} value={value} set={set} disabled={disabled} />;
      break;
    case 'fim_rules':
      control = <FimRules field={field} value={value} set={set} disabled={disabled} />;
      break;
    case 'telemetry_tables':
      control = <TelemetryTables field={field} content={content} value={value} set={set} disabled={disabled} />;
      break;
    case 'scheduled_queries':
      control = (
        <ScheduledQueriesEditor
          value={value as ScheduledQueries}
          onChange={set}
          disabled={disabled}
          catalog={catalog}
        />
      );
      break;
    case 'device_exceptions':
      control = <DeviceExceptions field={field} value={value} set={set} disabled={disabled} />;
      break;
    case 'device_category_defaults':
      control = <DeviceCategoryDefaults field={field} value={value} set={set} disabled={disabled} />;
      break;
    case 'firewall_rules_list':
      control = <FirewallRulesList field={field} value={value} set={set} disabled={disabled} />;
      break;
    case 'network_block_entries':
      control = <NetworkBlockEntries field={field} value={value} set={set} disabled={disabled} />;
      break;
    case 'localized_messages':
      control = <LocalizedMessages field={field} value={value} set={set} disabled={disabled} />;
      break;
    default:
      control = <span className="muted">{formatValue(value)}</span>;
  }

  // Most settings apply to both systems (the editor says so once, by the system tabs): only the exclusive ones are
  // marked, so the mark means something.
  const only = !!platform && field.platforms?.length === 1 ? field.platforms[0] : null;
  const needs = field.requires.map((r) => requires[r] ?? REQUIREMENT_FALLBACK[r] ?? r);
  const hasHelp = !!field.help || needs.length > 0 || field.risky || (field.advisory && !deviates);

  return (
    <div
      className={`pol-field ${deviates ? 'pol-field-deviates' : ''} ${composite ? 'pol-field-wide' : ''}`}
      role="group"
      aria-labelledby={labelId}
    >
      <div className="pol-field-head">
        <span className="pol-field-name">
          {composite ? (
            <span id={labelId} className="pol-field-label">
              {field.label}
            </span>
          ) : (
            <label id={labelId} className="pol-field-label" htmlFor={id}>
              {field.label}
            </label>
          )}
          {hasHelp ? tip.button : null}
        </span>
        {/* Only what asks for attention stays on the label; the rest is in the help. */}
        <span className="badge-row pol-badges">
          {platform ? null : <PlatformBadges platforms={field.platforms} />}
          {only ? <span className="pol-shared">só {PLATFORM_NAME[only]}</span> : null}
          {field.risky && secondApproval ? (
            <Badge tone="warning" title={field.risky_note ?? 'Publicar esta mudança espera outro administrador.'}>
              Requer aprovação
            </Badge>
          ) : null}
          {field.locked ? (
            <Badge tone="neutral" title="O pacote do agente fixa este valor">
              Fixado pelo agente
            </Badge>
          ) : null}
          {deviates ? (
            <Badge tone="warning" title={`Recomendado: ${shown(field.recommended)}`}>
              Fora do recomendado
            </Badge>
          ) : null}
        </span>
      </div>
      <div className="pol-field-control">{control}</div>
      {hasHelp
        ? tip.panel(
            <>
              {field.help ? <p>{field.help}</p> : null}
              {needs.length ? <p>Precisa de: {needs.join(', ')}.</p> : null}
              {field.risky ? (
                <p>{field.risky_note ?? 'Alteração sensível: registrada na auditoria com o que mudou.'}</p>
              ) : null}
              {field.advisory && !deviates && !composite ? <p>Valor atual: o recomendado.</p> : null}
            </>,
            'field-hint',
          )
        : null}
      {blockedBy ? (
        <p className="field-hint">
          Disponível quando “{dependencyLabel}” estiver {dependencyValue}.
        </p>
      ) : null}
      {weakened ? (
        <p className="pol-weaken-inline" role="status">
          Esta mudança enfraquece a proteção
          {field.type === 'bool' || field.type === 'enum' ? ` (recomendado: ${shown(field.recommended)})` : ''}.
        </p>
      ) : null}
      {field.no_effect && !noteShown ? <p className="pol-no-effect">{field.no_effect}</p> : null}
      {deviates && !readOnly && !field.locked ? (
        <button
          type="button"
          className="link-button pol-restore"
          aria-label={`Restaurar recomendado: ${field.label}`}
          onClick={() => onChange(restoreField(field, content))}
        >
          Restaurar recomendado ({field.type === 'telemetry_tables' ? 'padrões do agente' : shown(field.recommended)})
        </button>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------------ int

function IntControl({
  id,
  hintId,
  field,
  value,
  set,
  disabled,
}: {
  id: string;
  hintId: string;
  field: FieldMeta;
  value: unknown;
  set: (v: unknown) => void;
  disabled: boolean;
}) {
  const isNull = value === undefined || value === null;
  return (
    <span className="inline-form">
      <input
        id={id}
        type="number"
        className="pol-number"
        min={field.min}
        max={field.max}
        step={1}
        value={isNull ? '' : String(value)}
        placeholder={field.nullable && isNull ? 'Padrão do agente' : (field.placeholder ?? undefined)}
        disabled={disabled || (!!field.nullable && isNull)}
        aria-describedby={field.help ? hintId : undefined}
        onChange={(e) => set(e.target.value === '' ? undefined : Number(e.target.value))}
      />
      {field.unit ? <span className="muted">{field.unit}</span> : null}
      {field.nullable ? (
        <label className="check">
          <input
            type="checkbox"
            checked={isNull}
            disabled={disabled}
            onChange={(e) => set(e.target.checked ? undefined : (field.recommended ?? field.min ?? 0))}
          />
          Padrão do agente
        </label>
      ) : null}
    </span>
  );
}

// ------------------------------------------------------------------ lists

function ListControl({
  field,
  value,
  set,
  disabled,
}: {
  field: FieldMeta;
  value: string[];
  set: (v: unknown) => void;
  disabled: boolean;
}) {
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);
  const add = () => {
    const entry = field.type === 'sha256_list' ? draft.trim().toLowerCase() : draft.trim();
    const problem =
      checkEntry(field.type, entry) ??
      (value.includes(entry) ? 'Este item já está na lista.' : null) ??
      (field.max_items !== undefined && value.length >= field.max_items ? `No máximo ${field.max_items} itens.` : null);
    if (problem) {
      setError(problem);
      return;
    }
    set([...value, entry]);
    setDraft('');
    setError(null);
  };
  return (
    <div className="pol-list">
      {value.length === 0 ? (
        <p className="muted small">Nenhum item.</p>
      ) : (
        <ul className="pol-list-items">
          {value.map((v) => (
            <li key={v}>
              <code className="mono">{v}</code>
              {!disabled ? (
                <button
                  type="button"
                  className="btn btn-small"
                  aria-label={`Remover ${v} de ${field.label}`}
                  onClick={() => set(value.filter((x) => x !== v))}
                >
                  Remover
                </button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {!disabled ? (
        <div className="inline-form">
          <input
            className="pol-list-input"
            aria-label={`Novo item: ${field.label}`}
            value={draft}
            placeholder={field.placeholder ?? (field.type === 'path_list' ? '/caminho/absoluto' : undefined)}
            onChange={(e) => {
              setDraft(e.target.value);
              setError(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                add();
              }
            }}
          />
          <button type="button" className="btn btn-small" onClick={add} aria-label={`Adicionar a ${field.label}`}>
            Adicionar
          </button>
        </div>
      ) : null}
      {error ? (
        <div className="inline-error" role="alert">
          {error}
        </div>
      ) : null}
      {field.max_items !== undefined ? (
        <span className="muted small">
          {value.length} de {field.max_items}
        </span>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------------ isolation rules

interface Rule {
  cidr: string;
  direction: string;
  tcp_ports: number[];
  udp_ports: number[];
}

function parsePorts(text: string): { ports: number[]; error: string | null } {
  const tokens = text.split(/[\s,;]+/).filter(Boolean);
  const ports: number[] = [];
  for (const t of tokens) {
    const n = Number(t);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return { ports, error: `Porta inválida: ${t} (1 a 65535).` };
    if (!ports.includes(n)) ports.push(n);
  }
  if (ports.length > 64) return { ports, error: 'No máximo 64 portas.' };
  return { ports, error: null };
}

function PortsInput({
  label,
  value,
  onChange,
  disabled,
}: {
  label: string;
  value: number[];
  onChange: (ports: number[]) => void;
  disabled: boolean;
}) {
  const [text, setText] = useState(value.join(', '));
  const [seen, setSeen] = useState(value);
  if (!deepEqual(seen, value)) {
    // value changed from outside (restore, another row removed): show it unless the text already says it
    setSeen(value);
    if (!deepEqual(parsePorts(text).ports, value)) setText(value.join(', '));
  }
  const parsed = parsePorts(text);
  return (
    <span className="stack-tight">
      <input
        aria-label={label}
        className="pol-ports"
        value={text}
        placeholder="todas"
        disabled={disabled}
        aria-invalid={parsed.error ? true : undefined}
        onChange={(e) => {
          setText(e.target.value);
          const p = parsePorts(e.target.value);
          if (!p.error) onChange(p.ports);
        }}
      />
      {parsed.error ? <span className="inline-error">{parsed.error}</span> : null}
    </span>
  );
}

function IsolationRules({
  field,
  value,
  set,
  disabled,
}: {
  field: FieldMeta;
  value: unknown;
  set: (v: unknown) => void;
  disabled: boolean;
}) {
  const rules: Rule[] = Array.isArray(value)
    ? value.map((r) => {
        const rec = asRecord(r);
        return {
          cidr: String(rec.cidr ?? ''),
          direction: String(rec.direction ?? 'both'),
          tcp_ports: Array.isArray(rec.tcp_ports) ? rec.tcp_ports.map(Number) : [],
          udp_ports: Array.isArray(rec.udp_ports) ? rec.udp_ports.map(Number) : [],
        };
      })
    : [];
  const update = (i: number, patch: Partial<Rule>) => set(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const max = field.max_items ?? 512;
  return (
    <div className="stack-tight">
      {rules.length === 0 ? (
        <p className="muted small">Nenhuma exceção: com o dispositivo isolado, só valem as redes de gerenciamento locais.</p>
      ) : (
        <div className="table-wrap">
          <table className="table table-compact pol-rules">
            <caption className="sr-only">{field.label}</caption>
            <thead>
              <tr>
                <th scope="col">Rede (CIDR)</th>
                <th scope="col">Direção</th>
                <th scope="col">Portas TCP</th>
                <th scope="col">Portas UDP</th>
                <th scope="col">
                  <span className="sr-only">Ações</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rules.map((rule, i) => {
                const problem = rule.cidr ? checkCidr(rule.cidr) : 'Informe a rede.';
                return (
                  <tr key={i}>
                    <td>
                      <input
                        aria-label={`Rede da exceção ${i + 1}`}
                        className="mono"
                        value={rule.cidr}
                        placeholder="10.20.0.0/16"
                        disabled={disabled}
                        aria-invalid={problem ? true : undefined}
                        onChange={(e) => update(i, { cidr: e.target.value.trim() })}
                      />
                      {problem && !disabled ? <div className="inline-error small">{problem}</div> : null}
                    </td>
                    <td>
                      <select
                        aria-label={`Direção da exceção ${i + 1}`}
                        value={rule.direction}
                        disabled={disabled}
                        onChange={(e) => update(i, { direction: e.target.value })}
                      >
                        {Object.entries(DIRECTION_LABEL).map(([k, v]) => (
                          <option key={k} value={k}>
                            {v}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <PortsInput
                        label={`Portas TCP da exceção ${i + 1}`}
                        value={rule.tcp_ports}
                        disabled={disabled}
                        onChange={(ports) => update(i, { tcp_ports: ports })}
                      />
                    </td>
                    <td>
                      <PortsInput
                        label={`Portas UDP da exceção ${i + 1}`}
                        value={rule.udp_ports}
                        disabled={disabled}
                        onChange={(ports) => update(i, { udp_ports: ports })}
                      />
                    </td>
                    <td>
                      {!disabled ? (
                        <button
                          type="button"
                          className="btn btn-small"
                          aria-label={`Remover a exceção ${i + 1}`}
                          onClick={() => set(rules.filter((_, j) => j !== i))}
                        >
                          Remover
                        </button>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {!disabled ? (
        <div>
          <button
            type="button"
            className="btn btn-small"
            disabled={rules.length >= max}
            onClick={() => set([...rules, { cidr: '', direction: 'both', tcp_ports: [], udp_ports: [] }])}
          >
            Adicionar exceção
          </button>{' '}
          <span className="muted small">
            {rules.length} de {max}. Portas vazias = todas as portas.
          </span>
        </div>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------------ telemetry tables

function TelemetryTables({
  field,
  content,
  value,
  set,
  disabled,
}: {
  field: FieldMeta;
  content: PolicyContent;
  value: unknown;
  set: (v: unknown) => void;
  disabled: boolean;
}) {
  const tables = asRecord(value);
  const recommended = withoutPaths(field.recommended);
  const update = (name: string, patch: Record<string, unknown>) =>
    set({ ...tables, [name]: { ...asRecord(tables[name]), ...patch } });
  return (
    <div className="table-wrap">
      <table className="table table-compact pol-tables">
        <caption className="sr-only">{field.label}</caption>
        <thead>
          <tr>
            <th scope="col">Tabela</th>
            <th scope="col">Liberação</th>
            <th scope="col">Coletar</th>
            <th scope="col">Enviar ao Data Lake</th>
            <th scope="col">Taxa máx. (linhas/s)</th>
            <th scope="col">Janela de agregação (s)</th>
          </tr>
        </thead>
        <tbody>
          {(field.tables ?? []).map((t) => {
            const cfg = asRecord(tables[t.name]);
            const row = withoutPaths({ [t.name]: cfg })[t.name];
            const deviates = field.advisory && !deepEqual(row, recommended[t.name]);
            const flagOn = t.flag_default === 'always' || getAt(content, ['flags', t.flag]) === true;
            return (
              <tr key={t.name} className={deviates ? 'pol-row-deviates' : undefined}>
                <th scope="row">
                  {t.label}{' '}
                  {deviates ? (
                    <Badge tone="warning" title="Diferente dos padrões recomendados">
                      Não recomendado
                    </Badge>
                  ) : null}
                  <div className="muted small pol-cell-help">{t.help}</div>
                </th>
                <td>
                  {t.flag_default === 'always' ? (
                    <span className="muted small">Sempre (pacote do agente)</span>
                  ) : flagOn ? (
                    <span className="small">Liberada pela flag</span>
                  ) : (
                    <Badge tone="warning" title={`A flag ${t.flag} está desligada: nada sai do sensor`}>
                      Bloqueada pela flag
                    </Badge>
                  )}
                </td>
                <td>
                  <input
                    type="checkbox"
                    aria-label={`Coletar ${t.label}`}
                    checked={cfg.enabled !== false}
                    disabled={disabled}
                    onChange={(e) => update(t.name, { enabled: e.target.checked })}
                  />
                </td>
                <td>
                  <input
                    type="checkbox"
                    aria-label={`Enviar ${t.label} ao Data Lake`}
                    checked={cfg.datafeed !== false}
                    disabled={disabled}
                    onChange={(e) => update(t.name, { datafeed: e.target.checked })}
                  />
                </td>
                <td>
                  <input
                    type="number"
                    className="pol-number"
                    aria-label={`Taxa máxima de ${t.label}`}
                    min={1}
                    max={10000}
                    value={typeof cfg.max_rate_per_sec === 'number' ? cfg.max_rate_per_sec : t.default_rate}
                    disabled={disabled}
                    onChange={(e) =>
                      update(t.name, { max_rate_per_sec: e.target.value === '' ? undefined : Number(e.target.value) })
                    }
                  />
                </td>
                <td>
                  {t.aggregated ? (
                    <input
                      type="number"
                      className="pol-number"
                      aria-label={`Janela de agregação de ${t.label}`}
                      min={1}
                      max={300}
                      value={typeof cfg.window_secs === 'number' ? cfg.window_secs : (t.default_window_secs ?? '')}
                      disabled={disabled}
                      onChange={(e) =>
                        update(t.name, { window_secs: e.target.value === '' ? undefined : Number(e.target.value) })
                      }
                    />
                  ) : (
                    <span className="muted" title="Tabela sem agregação">
                      —
                    </span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// ------------------------------------------------------------------ FIM rules (chunk `fim`, Windows Server)

function asFimRule(r: unknown): FimRule {
  const rec = asRecord(r);
  return {
    kind: rec.kind === 'registry' ? 'registry' : 'file',
    path: String(rec.path ?? ''),
    recursive: rec.recursive !== false,
    extensions: Array.isArray(rec.extensions) ? rec.extensions.map(String) : [],
    value: typeof rec.value === 'string' ? rec.value : null,
    values: rec.values !== false,
    alert: rec.alert === true,
  };
}

function parseExtensions(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((x) => x.replace(/^\./, ''))
    .filter(Boolean);
}

/** Free text kept while typing ("config, as"); the list is what parses. */
function ExtensionsInput({
  label,
  value,
  onChange,
  disabled,
}: {
  label: string;
  value: string[];
  onChange: (extensions: string[]) => void;
  disabled: boolean;
}) {
  const [text, setText] = useState(value.join(', '));
  const [seen, setSeen] = useState(value);
  if (!deepEqual(seen, value)) {
    setSeen(value);
    if (!deepEqual(parseExtensions(text), value)) setText(value.join(', '));
  }
  return (
    <input
      aria-label={label}
      value={text}
      placeholder="todas (ex.: config, aspx)"
      disabled={disabled}
      onChange={(e) => {
        setText(e.target.value);
        onChange(parseExtensions(e.target.value));
      }}
    />
  );
}

function FimRules({
  field,
  value,
  set,
  disabled,
}: {
  field: FieldMeta;
  value: unknown;
  set: (v: unknown) => void;
  disabled: boolean;
}) {
  const rules = Array.isArray(value) ? value.map(asFimRule) : [];
  const update = (i: number, patch: Partial<FimRule>) => set(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const max = field.max_items ?? 256;
  const alert = field.allow_alert === true;
  const noun = alert ? 'inclusão' : 'exclusão';
  return (
    <div className="stack-tight">
      {rules.length === 0 ? (
        <p className="muted small">{alert ? 'Nenhuma inclusão além das regras padrão.' : 'Nenhuma exclusão.'}</p>
      ) : (
        <div className="table-wrap">
          <table className="table table-compact pol-rules">
            <caption className="sr-only">{field.label}</caption>
            <thead>
              <tr>
                <th scope="col">Tipo</th>
                <th scope="col">Caminho</th>
                <th scope="col">Recursivo</th>
                <th scope="col">Extensões / valor</th>
                {alert ? <th scope="col">Alertar</th> : null}
                <th scope="col">
                  <span className="sr-only">Ações</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rules.map((rule, i) => {
                const problem = checkFimPath(rule.kind, rule.path);
                const n = i + 1;
                return (
                  <tr key={i}>
                    <td>
                      <select
                        aria-label={`Tipo da ${noun} ${n}`}
                        value={rule.kind}
                        disabled={disabled}
                        onChange={(e) =>
                          update(i, {
                            kind: e.target.value === 'registry' ? 'registry' : 'file',
                            extensions: [],
                            value: null,
                            values: true,
                          })
                        }
                      >
                        <option value="file">Arquivo/pasta</option>
                        <option value="registry">Registro</option>
                      </select>
                    </td>
                    <td>
                      <input
                        aria-label={`Caminho da ${noun} ${n}`}
                        className="mono"
                        value={rule.path}
                        placeholder={rule.kind === 'registry' ? 'HKLM\\SOFTWARE\\Fornecedor' : 'C:\\inetpub\\wwwroot'}
                        disabled={disabled}
                        aria-invalid={problem ? true : undefined}
                        // Spaces inside are legitimate ("Windows NT"): trimmed only when leaving the field.
                        onChange={(e) => update(i, { path: e.target.value })}
                        onBlur={(e) => e.target.value !== e.target.value.trim() && update(i, { path: e.target.value.trim() })}
                      />
                      {problem && !disabled ? <div className="inline-error small">{problem}</div> : null}
                    </td>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Recursivo (${noun} ${n})`}
                        checked={rule.recursive}
                        disabled={disabled || (rule.kind === 'registry' && rule.value !== null)}
                        onChange={(e) => update(i, { recursive: e.target.checked })}
                      />
                    </td>
                    <td>
                      {rule.kind === 'file' ? (
                        <ExtensionsInput
                          label={`Extensões da ${noun} ${n}`}
                          value={rule.extensions}
                          disabled={disabled}
                          onChange={(extensions) => update(i, { extensions })}
                        />
                      ) : (
                        <span className="stack-tight">
                          <input
                            aria-label={`Valor da ${noun} ${n}`}
                            value={rule.value ?? ''}
                            placeholder="todos os valores"
                            disabled={disabled}
                            onChange={(e) =>
                              update(i, e.target.value ? { value: e.target.value, recursive: false, values: true } : { value: null })
                            }
                          />
                          <label className="check small">
                            <input
                              type="checkbox"
                              checked={!rule.values}
                              disabled={disabled || rule.value !== null}
                              onChange={(e) => update(i, { values: !e.target.checked })}
                            />
                            Só a estrutura das chaves
                          </label>
                        </span>
                      )}
                    </td>
                    {alert ? (
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`Alertar (${noun} ${n})`}
                          checked={rule.alert}
                          disabled={disabled}
                          onChange={(e) => update(i, { alert: e.target.checked })}
                        />
                      </td>
                    ) : null}
                    <td>
                      {!disabled ? (
                        <button
                          type="button"
                          className="btn btn-small"
                          aria-label={`Remover a ${noun} ${n}`}
                          onClick={() => set(rules.filter((_, j) => j !== i))}
                        >
                          Remover
                        </button>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {!disabled ? (
        <div>
          <button
            type="button"
            className="btn btn-small"
            disabled={rules.length >= max}
            onClick={() =>
              set([
                ...rules,
                { kind: 'file', path: '', recursive: true, extensions: [], value: null, values: true, alert: false } satisfies FimRule,
              ])
            }
          >
            {alert ? 'Adicionar inclusão' : 'Adicionar exclusão'}
          </button>{' '}
          <span className="muted small">
            {rules.length} de {max}.
          </span>
        </div>
      ) : null}
    </div>
  );
}
