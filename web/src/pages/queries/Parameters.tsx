import { useEffect, useState } from 'react';
import { HUNT_VARIABLE_TYPES, type HuntVariableDef } from '../../api/hunt';
import type { MatchMode, QueryVariable } from '../../api/liveDiscover';
import { Field, Segmented, Select, TextArea, TextInput } from '../../components/ui';
import { WINDOW_PRESETS, WindowInput } from '../../components/WindowInput';
import { MATCH_LABEL, VARIABLE_NAME_RE, defaultMatch, matchModes, validateVariable, variableHint } from '../investigation/liveDiscoverModel';
import { validateValue } from './model';
import { formatInZone, inputToIso, isoToInput, periodProblem, PERIOD_PRESETS, resolvePeriod, zoneLabel, type Period, type PeriodPreset, type Zone } from './period';

export const TYPE_LABEL: Record<string, string> = {
  string: 'Texto',
  int: 'Inteiro',
  float: 'Decimal',
  datetime: 'Data e hora',
  ip: 'IP',
  sha256: 'SHA-256',
  list_string: 'Lista de textos',
};

/** A date field typed as "aaaa-mm-dd hh:mm" in the chosen zone; the value is ISO-8601 UTC. */
function ZonedInput({ label, value, zone, onChange }: { label: string; value: string | undefined; zone: Zone; onChange: (iso: string | undefined) => void }) {
  const [text, setText] = useState(() => isoToInput(value, zone));
  useEffect(() => {
    setText((current) => (inputToIso(current, zone) === value ? current : isoToInput(value, zone)));
  }, [value, zone]);
  const bad = text.trim() !== '' && inputToIso(text, zone) === undefined;
  return (
    <Field label={`${label} (${zone === 'utc' ? 'UTC' : 'hora local'})`} hint="Formato aaaa-mm-dd hh:mm." error={bad ? 'Data inválida: use aaaa-mm-dd hh:mm.' : undefined}>
      <TextInput
        value={text}
        placeholder="aaaa-mm-dd hh:mm"
        inputMode="numeric"
        autoComplete="off"
        onChange={(e) => {
          setText(e.target.value);
          onChange(inputToIso(e.target.value, zone));
        }}
      />
    </Field>
  );
}

/** Presets (15 min … 30 d), an absolute interval, and the zone it is read in (visible, UTC or local). */
export function PeriodPicker({
  period,
  zone,
  onPeriod,
  onZone,
}: {
  period: Period;
  zone: Zone;
  onPeriod: (p: Period) => void;
  onZone: (z: Zone) => void;
}) {
  const problem = periodProblem(period);
  const win = resolvePeriod(period);
  return (
    <div className="q-period">
      <div className="q-period-row">
        <Segmented<PeriodPreset | 'custom'>
          legend="Período"
          value={period.preset}
          onChange={(v) => onPeriod(v === 'custom' ? { preset: 'custom', from: win.from, to: win.to } : { preset: v })}
          options={[...PERIOD_PRESETS.map((p) => ({ value: p.value, label: p.label })), { value: 'custom' as const, label: 'Intervalo' }]}
        />
        <Segmented<Zone>
          legend="Fuso horário"
          value={zone}
          onChange={onZone}
          options={[
            { value: 'utc', label: 'UTC' },
            { value: 'local', label: 'Local' },
          ]}
        />
      </div>
      {period.preset === 'custom' ? (
        <div className="q-period-row">
          <ZonedInput label="De" value={period.from} zone={zone} onChange={(from) => onPeriod({ ...period, from })} />
          <ZonedInput label="Até" value={period.to} zone={zone} onChange={(to) => onPeriod({ ...period, to })} />
        </div>
      ) : null}
      <p className={`small ${problem ? 'q-problem' : 'muted'}`}>
        {problem ?? (
          <>
            {formatInZone(win.from, zone)} a {period.preset === 'custom' ? formatInZone(win.to, zone) : 'agora'} · fuso <strong>{zoneLabel(zone)}</strong>
            {period.preset === 'custom' ? ' · escolha até 31 dias' : ''}
          </>
        )}
      </p>
    </div>
  );
}

/** The error of a value, in the rules of its engine: the live types are the agent's, the data lake's are the API's. */
export function variableError(v: HuntVariableDef, raw: string, live: boolean, mode?: MatchMode): string | null {
  if (live) return raw.trim() === '' ? null : validateVariable(v as unknown as QueryVariable, raw, mode ?? defaultMatch(v as unknown as QueryVariable));
  return validateValue(v, raw);
}

/**
 * The values of the query's variables, one field each; what is typed is in the link. A field says what is wrong only
 * after it was left (or after a run was tried): the form does not scold before the analyst typed anything.
 */
export function VariablesForm({
  variables,
  values,
  onValue,
  live = false,
  matches = {},
  onMatch,
  showErrors = false,
}: {
  variables: HuntVariableDef[];
  values: Record<string, string>;
  onValue: (name: string, value: string) => void;
  /** Live queries: the hours/days windows are offered as periods and a text may be compared by "contém" / "começa com". */
  live?: boolean;
  matches?: Record<string, MatchMode>;
  onMatch?: (name: string, mode: MatchMode) => void;
  /** A run was tried: every error shows. */
  showErrors?: boolean;
}) {
  const [touched, setTouched] = useState<Set<string>>(new Set());
  if (variables.length === 0) return <p className="small muted">Esta consulta não tem variáveis.</p>;
  return (
    <div className="q-vars">
      {variables.map((v) => {
        const value = values[v.name] ?? '';
        const live_ = v as unknown as QueryVariable;
        const modes = live ? matchModes(live_) : [];
        const mode = matches[v.name] ?? (live ? defaultMatch(live_) : undefined);
        const error = showErrors || touched.has(v.name) ? variableError(v, value, live, mode) : null;
        const hintLive = live && value ? variableHint(live_, value) : null;
        const hint =
          hintLive ??
          (v.description || (v.type === 'string' && !live ? 'Use % como curinga; vazio vale “qualquer”.' : v.type === 'list_string' ? 'Separe por vírgula ou linha.' : undefined));
        const blur = () => setTouched((s) => new Set(s).add(v.name));
        const control =
          live && v.type === 'integer' && v.name in WINDOW_PRESETS ? (
            <WindowInput v={{ ...live_, label: v.label || v.name }} value={value} onValue={(next) => onValue(v.name, next)} />
          ) : v.type === 'list_string' ? (
            <TextArea rows={2} value={value} required={v.required} aria-required={v.required || undefined} onBlur={blur} onChange={(e) => onValue(v.name, e.target.value)} />
          ) : (
            <TextInput
              value={value}
              required={v.required}
              aria-required={v.required || undefined}
              inputMode={['int', 'float', 'integer', 'port'].includes(v.type) ? 'decimal' : undefined}
              autoComplete="off"
              spellCheck={false}
              onBlur={blur}
              onChange={(e) => onValue(v.name, e.target.value)}
            />
          );
        return (
          <div key={v.name} className="q-var">
            {modes.length > 1 && onMatch ? (
              <Select aria-label={`Comparação de ${v.label || v.name}`} value={mode} onChange={(e) => onMatch(v.name, e.target.value as MatchMode)}>
                {modes.map((m) => (
                  <option key={m} value={m}>
                    {MATCH_LABEL[m]}
                  </option>
                ))}
              </Select>
            ) : null}
            <Field label={v.label || v.name} required={v.required} error={error ?? undefined} hint={hint}>
              {control}
            </Field>
          </div>
        );
      })}
    </div>
  );
}

/**
 * The variable table of the designer: one row per `$$…$$` of the SQL (the rows follow the text). The "nome na SQL" is
 * the placeholder itself, read-only: rename it in the SQL. "Valor para testar" is the value the next run uses.
 */
export function VariableTable({
  variables,
  live,
  onChange,
  values,
  onValue,
}: {
  variables: HuntVariableDef[];
  live: boolean;
  onChange: (next: HuntVariableDef[]) => void;
  values: Record<string, string>;
  onValue: (name: string, value: string) => void;
}) {
  const set = (name: string, patch: Partial<HuntVariableDef>) => onChange(variables.map((v) => (v.name === name ? { ...v, ...patch } : v)));
  if (variables.length === 0) {
    return (
      <p className="small muted">
        Escreva <code className="mono">$$Nome$$</code> no SQL para criar uma variável: a linha aparece aqui.
      </p>
    );
  }
  return (
    <div className="table-wrap">
      <table className="table table-dense q-var-table">
        <caption className="sr-only">Variáveis da consulta</caption>
        <thead>
          <tr>
            <th scope="col">Nome descritivo</th>
            <th scope="col">Tipo</th>
            <th scope="col">Nome na SQL</th>
            <th scope="col">Descrição</th>
            <th scope="col">Valor padrão</th>
            <th scope="col">Valor para testar</th>
            <th scope="col">Obrigatório</th>
          </tr>
        </thead>
        <tbody>
          {variables.map((v) => {
            const badName = live && !VARIABLE_NAME_RE.test(v.name);
            return (
              <tr key={v.name}>
                <td>
                  <TextInput aria-label={`Nome descritivo de ${v.name}`} value={v.label} onChange={(e) => set(v.name, { label: e.target.value })} />
                </td>
                <td>
                  <Select aria-label={`Tipo de ${v.name}`} value={v.type} onChange={(e) => set(v.name, { type: e.target.value })}>
                    {(HUNT_VARIABLE_TYPES.includes(v.type as never) ? HUNT_VARIABLE_TYPES : [...HUNT_VARIABLE_TYPES, v.type]).map((t) => (
                      <option key={t} value={t}>
                        {TYPE_LABEL[t] ?? t}
                      </option>
                    ))}
                  </Select>
                </td>
                <td>
                  <code className="mono">$${v.name}$$</code>
                  {badName ? (
                    <span className="field-error" role="alert">
                      No endpoint use minúsculas, números e _ (ex.: sha256).
                    </span>
                  ) : null}
                </td>
                <td>
                  <TextInput aria-label={`Descrição de ${v.name}`} value={v.description ?? ''} onChange={(e) => set(v.name, { description: e.target.value })} />
                </td>
                <td>
                  <TextInput aria-label={`Valor padrão de ${v.name}`} value={v.default} onChange={(e) => set(v.name, { default: e.target.value })} />
                </td>
                <td>
                  <TextInput aria-label={`Valor para testar de ${v.name}`} value={values[v.name] ?? ''} onChange={(e) => onValue(v.name, e.target.value)} />
                </td>
                <td className="col-center">
                  <input type="checkbox" aria-label={`${v.name} é obrigatório`} checked={v.required} onChange={(e) => set(v.name, { required: e.target.checked })} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
