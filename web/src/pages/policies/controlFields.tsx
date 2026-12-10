/**
 * Form widgets of the host-control policies (docs/features/politicas-de-controle.md §2): device exceptions,
 * category defaults, firewall rules and localized messages. Each row keeps the keys the console does not edit
 * (e.g. a firewall rule's `profiles`), so saving never drops what another client wrote.
 */
import { Fragment, useId, useState } from 'react';
import type { FieldMeta, PolicyContent, PolicyTypeMeta } from '../../api/policies';
import { Link } from 'react-router';
import { Modal } from '../../components/Modal';
import '../../components/choiceCards.css';
import { Badge, Field } from '../../components/ui';
import { DEVICE_CONTROL_PATH } from '../../lib/routes';
import { deepEqual } from './content';
import {
  asList,
  categoryOptions,
  checkAddresses,
  checkDeviceException,
  checkFirewallRule,
  checkPorts,
  exceptionKind,
  exceptionV2Fields,
  fromUnixSeconds,
  isRec,
  ACCESS_LEVELS,
  MAX_MESSAGE,
  MAX_SERIAL,
  MAX_TEXT,
  nextId,
  parseUsbClass,
  patchRecord,
  splitList,
  toUnixSeconds,
  usbClassText,
  v2Features,
  type ExceptionKind,
  type Rec,
} from './controlContent';
import {
  DEVICE_ACCESS_LABEL,
  FIREWALL_ACTION_LABEL,
  FIREWALL_DIRECTION_LABEL,
  FIREWALL_PROTOCOL_LABEL,
  MESSAGE_LANGUAGE_LABEL,
} from './policyLabels';

interface WidgetProps {
  field: FieldMeta;
  value: unknown;
  set: (v: unknown) => void;
  disabled: boolean;
}

/** The access levels of the metadata (labels from the server), restricted to what the agent accepts: there is no
 * per-category audit (the policy's `mode` is the audit). */
function accessOptions(field: FieldMeta): { value: string; label: string }[] {
  const fromMeta = (field.options ?? []).filter((o) => ACCESS_LEVELS.includes(o.value));
  return fromMeta.length ? fromMeta : ACCESS_LEVELS.map((v) => ({ value: v, label: DEVICE_ACCESS_LABEL[v] }));
}

function rows(value: unknown): Rec[] {
  return Array.isArray(value) ? value.map((r) => (isRec(r) ? r : {})) : [];
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v);
}

/** A setting of the device_control v2 schema: the agent version that applies it, in the operator's terms. */
function V2Badge({ what }: { what?: string }) {
  return (
    <Badge
      tone="info"
      title={`Exige o agente Windows 3.3.0-dev.819 ou mais novo${what ? ` para ${what}` : ''}; os anteriores recebem a política sem este item.`}
    >
      Agente recente
    </Badge>
  );
}

function RowProblems({ problems, colSpan }: { problems: string[]; colSpan: number }) {
  if (!problems.length) return null;
  return (
    <tr className="pol-row-problems">
      <td colSpan={colSpan}>
        <ul className="inline-error small">
          {problems.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      </td>
    </tr>
  );
}

/** Free text kept while typing ("80, 443-"); the parsed list is committed on every change, so the form's
 * checks see what was typed and block the save until it is valid. */
function ListText({
  label,
  value,
  onChange,
  disabled,
  placeholder,
  check,
}: {
  label: string;
  value: string[];
  onChange: (list: string[]) => void;
  disabled: boolean;
  placeholder: string;
  check: (list: string[]) => string | null;
}) {
  const [textValue, setText] = useState(value.join(', '));
  const [seen, setSeen] = useState(value);
  if (!deepEqual(seen, value)) {
    setSeen(value);
    if (!deepEqual(splitList(textValue), value)) setText(value.join(', '));
  }
  const problem = check(splitList(textValue));
  return (
    <input
      aria-label={label}
      className="pol-ports mono"
      value={textValue}
      placeholder={placeholder}
      disabled={disabled}
      aria-invalid={problem ? true : undefined}
      title={problem ?? undefined}
      onChange={(e) => {
        setText(e.target.value);
        onChange(splitList(e.target.value));
      }}
    />
  );
}

// ------------------------------------------------------------------ device exceptions

const KIND_LABEL: Record<ExceptionKind, string> = {
  usb: 'USB (VID/PID)',
  instance: 'ID de instância',
  bluetooth: 'Bluetooth',
};

/** "VID 0781 · PID 5581 · série 4C53*", "Bluetooth 001A7DDA7113" or the instance id: who the exception names. */
function identityText(rec: Rec): string {
  const kind = exceptionKind(rec);
  if (kind === 'bluetooth') return `Bluetooth ${str(rec.bt_address) || '—'}`;
  if (kind === 'instance') return str(rec.instance_id) || 'ID de instância —';
  const parts = [`VID ${str(rec.vid) || '—'}`];
  if (str(rec.pid)) parts.push(`PID ${str(rec.pid)}`);
  const serial = str(rec.serial_pattern ?? rec.serial);
  if (serial) parts.push(`série ${serial}`);
  const cls = usbClassText(rec.usb_class);
  if (cls) parts.push(`classe ${cls}`);
  return parts.join(' · ');
}

const ACCESS_TONE: Record<string, 'success' | 'info' | 'danger'> = { allow: 'success', read_only: 'info', block: 'danger' };

/**
 * The exceptions of a device_control policy: a readable list (who, what access, for which categories, until when)
 * and a dialog to add or edit one, so the policy never needs a table wider than the screen. Most exceptions start
 * from a device seen on the hosts ("USB e periféricos"); this is the place to review and adjust them.
 */
export function DeviceExceptions({ field, value, set, disabled }: WidgetProps) {
  const list = rows(value);
  const max = field.max_items ?? 1024;
  const cats = categoryOptions(field);
  const [editing, setEditing] = useState<{ index: number | null; draft: Rec } | null>(null);
  const catLabel = (c: string) => cats.find((x) => x.value === c)?.label ?? c;
  return (
    <div className="stack-tight">
      <p className="small">
        Para liberar ou bloquear um dispositivo já visto nos hosts, comece por{' '}
        <Link to={DEVICE_CONTROL_PATH}>USB e periféricos</Link>: a exceção chega aqui preenchida.
      </p>
      {list.length === 0 ? (
        <p className="muted small">Nenhuma exceção: vale o padrão de cada categoria.</p>
      ) : (
        <ul className="pol-exc-list" aria-label={field.label}>
          {list.map((rec, i) => {
            const n = i + 1;
            const problems = disabled ? [] : checkDeviceException(rec, list.slice(0, i));
            const v2 = exceptionV2Fields(rec);
            const chosen = asList(rec.categories);
            const access = str(rec.access);
            const name = str(rec.label ?? rec.note) || `Exceção ${n}`;
            return (
              <li key={i} className={`pol-exc ${problems.length ? 'pol-exc-invalid' : ''}`}>
                <div className="pol-exc-main">
                  <strong>{name}</strong>
                  <span className="mono small pol-exc-id">{identityText(rec)}</span>
                  <span className="muted small">
                    {chosen.length ? chosen.map(catLabel).join('; ') : 'Todas as categorias'}
                    {rec.expires_at !== undefined && fromUnixSeconds(rec.expires_at) ? (
                      <> · até {new Date(Number(rec.expires_at) * 1000).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' })}</>
                    ) : null}
                  </span>
                  {problems.length ? (
                    <ul className="inline-error small">
                      {problems.map((p) => (
                        <li key={p}>{p}</li>
                      ))}
                    </ul>
                  ) : null}
                </div>
                <span className="badge-row pol-exc-side">
                  <Badge tone={ACCESS_TONE[access] ?? 'neutral'}>{DEVICE_ACCESS_LABEL[access] ?? (access || 'Sem acesso')}</Badge>
                  {v2.length ? <V2Badge what={v2.join(', ')} /> : null}
                  {!disabled ? (
                    <>
                      <button
                        type="button"
                        className="btn btn-small"
                        aria-label={`Editar ${name}`}
                        onClick={() => setEditing({ index: i, draft: { ...rec } })}
                      >
                        Editar
                      </button>
                      <button
                        type="button"
                        className="btn btn-small btn-ghost"
                        aria-label={`Remover ${name}`}
                        onClick={() => set(list.filter((_, j) => j !== i))}
                      >
                        Remover
                      </button>
                    </>
                  ) : null}
                </span>
              </li>
            );
          })}
        </ul>
      )}
      {!disabled ? (
        <div>
          <button
            type="button"
            className="btn btn-small"
            disabled={list.length >= max}
            onClick={() => setEditing({ index: null, draft: { id: nextId('excecao', list), vid: '', access: 'allow' } })}
          >
            Adicionar exceção
          </button>{' '}
          <span className="muted small">
            {list.length} de {max}. Vale a exceção mais específica; no empate, a mais branda.
          </span>
        </div>
      ) : null}
      {editing ? (
        <ExceptionDialog
          field={field}
          initial={editing.draft}
          others={list.filter((_, j) => j !== editing.index)}
          isNew={editing.index === null}
          onCancel={() => setEditing(null)}
          onApply={(rec) => {
            set(editing.index === null ? [...list, rec] : list.map((r, j) => (j === editing.index ? rec : r)));
            setEditing(null);
          }}
        />
      ) : null}
    </div>
  );
}

/** Add or edit one exception. The draft stays here until "Aplicar": cancelling leaves the policy untouched. */
function ExceptionDialog({
  field,
  initial,
  others,
  isNew,
  onCancel,
  onApply,
}: {
  field: FieldMeta;
  initial: Rec;
  others: Rec[];
  isNew: boolean;
  onCancel: () => void;
  onApply: (rec: Rec) => void;
}) {
  const [rec, setRec] = useState<Rec>(initial);
  const id = useId();
  const cats = categoryOptions(field);
  const kind = exceptionKind(rec);
  const chosen = asList(rec.categories);
  const problems = checkDeviceException(rec, others);
  const update = (patch: Rec) => setRec((r) => patchRecord(r, patch));
  // The identity key of a kind stays while empty (a cleared field must not switch the exception to another kind).
  const setIdentity = (key: string, v: string) => setRec((r) => ({ ...r, [key]: v }));
  const changeKind = (next: ExceptionKind) => {
    const keep = patchRecord({}, { id: rec.id, access: rec.access, categories: rec.categories, expires_at: rec.expires_at, label: rec.label ?? rec.note });
    const identity = next === 'bluetooth' ? 'bt_address' : next === 'instance' ? 'instance_id' : 'vid';
    setRec({ ...keep, [identity]: '' });
  };
  const serialText = str(rec.serial_pattern ?? rec.serial);
  return (
    <Modal title={isNew ? 'Nova exceção' : `Editar: ${str(rec.label ?? rec.note) || str(rec.id)}`} onClose={onCancel}>
      <form
        className="stack"
        aria-label="Exceção de dispositivo"
        onSubmit={(e) => {
          e.preventDefault();
          if (!problems.length) onApply(rec);
        }}
      >
        <Field label="Nome">
          <input
            value={str(rec.label ?? rec.note)}
            maxLength={MAX_TEXT}
            placeholder="Ex.: pendrives da TI"
            // The agent's field is `label`; a `note` from an older draft is moved to it.
            onChange={(e) => update({ label: e.target.value, note: undefined })}
          />
        </Field>
        <fieldset className="choice-cards choice-cards-row">
          <legend>Identificar por</legend>
          {(Object.keys(KIND_LABEL) as ExceptionKind[]).map((k) => (
            <label key={k}>
              <input type="radio" name={`${id}-kind`} checked={kind === k} onChange={() => changeKind(k)} />
              <span>{KIND_LABEL[k]}</span>
            </label>
          ))}
        </fieldset>
        {kind === 'usb' ? (
          <div className="pol-exc-identity">
            <Field label="VID">
              <input className="mono" value={str(rec.vid)} maxLength={4} placeholder="0781" onChange={(e) => update({ vid: e.target.value.trim().toLowerCase() })} />
            </Field>
            <Field label="PID (opcional)">
              <input className="mono" value={str(rec.pid)} maxLength={4} placeholder="5581" onChange={(e) => update({ pid: e.target.value.trim().toLowerCase() })} />
            </Field>
            <Field label="Número de série (opcional)">
              <input
                className="mono"
                value={serialText}
                maxLength={MAX_SERIAL}
                placeholder="4C530001… (aceita * e ?)"
                onChange={(e) => {
                  const v = e.target.value.trim();
                  update(/[*?]/.test(v) ? { serial: undefined, serial_pattern: v } : { serial: v, serial_pattern: undefined });
                }}
              />
            </Field>
          </div>
        ) : kind === 'instance' ? (
          <Field label="ID de instância">
            <input
              className="mono"
              value={str(rec.instance_id)}
              maxLength={512}
              placeholder="USB\VID_0781&PID_5581\4C530001"
              onChange={(e) => setIdentity('instance_id', e.target.value.trim())}
            />
          </Field>
        ) : (
          <Field label="Endereço Bluetooth">
            <input
              className="mono"
              value={str(rec.bt_address)}
              maxLength={17}
              placeholder="00:1A:7D:DA:71:13"
              onChange={(e) => setIdentity('bt_address', e.target.value.replace(/[:\-\s]/g, '').toUpperCase())}
            />
          </Field>
        )}
        <fieldset className="choice-cards choice-cards-row">
          <legend>Acesso</legend>
          {accessOptions(field).map((a) => (
            <label key={a.value}>
              <input type="radio" name={`${id}-access`} checked={str(rec.access) === a.value} onChange={() => update({ access: a.value })} />
              <span>{a.label}</span>
            </label>
          ))}
        </fieldset>
        <fieldset className="pol-exc-cats">
          <legend>Categorias (nenhuma marcada vale para todas)</legend>
          {cats.map((c) => (
            <label key={c.value} className="check small">
              <input
                type="checkbox"
                checked={chosen.includes(c.value)}
                onChange={(e) => update({ categories: e.target.checked ? [...chosen, c.value] : chosen.filter((x) => x !== c.value) })}
              />
              {c.label}
              {c.v2 ? <V2Badge /> : null}
            </label>
          ))}
        </fieldset>
        <Field label="Vence em (opcional)">
          <input type="datetime-local" value={fromUnixSeconds(rec.expires_at)} onChange={(e) => update({ expires_at: toUnixSeconds(e.target.value) })} />
        </Field>
        <details className="details">
          <summary>Avançado</summary>
          <div className="pol-exc-identity">
            <Field label="ID da exceção">
              <input className="mono" value={str(rec.id)} maxLength={64} onChange={(e) => update({ id: e.target.value.trim() })} />
            </Field>
            {kind === 'usb' ? (
              <Field label="Classe USB (opcional)">
                <input
                  className="mono"
                  value={usbClassText(rec.usb_class)}
                  maxLength={8}
                  placeholder="08/06/50"
                  onChange={(e) => update({ usb_class: parseUsbClass(e.target.value.toLowerCase()) })}
                />
              </Field>
            ) : null}
          </div>
        </details>
        {problems.length ? (
          <div role="alert">
            <ul className="inline-error">
              {problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          </div>
        ) : null}
        <div className="modal-actions">
          <button type="button" className="btn" onClick={onCancel}>
            Cancelar
          </button>
          <button type="submit" className="btn btn-primary" disabled={problems.length > 0}>
            {isNew ? 'Adicionar' : 'Aplicar'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

// ------------------------------------------------------------------ category defaults

export function DeviceCategoryDefaults({ field, value, set, disabled }: WidgetProps) {
  const id = useId();
  const current = isRec(value) ? value : {};
  const actions = accessOptions(field);
  const cats = categoryOptions(field);
  const choose = (cat: string, access: string | undefined) => set(patchRecord(current, { [cat]: access }));
  return (
    <div className="table-wrap">
      <table className="table table-compact pol-rules">
        <caption className="sr-only">{field.label}</caption>
        <thead>
          <tr>
            <th scope="col">Categoria</th>
            {actions.map((a) => (
              <th scope="col" key={a.value}>
                {a.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {cats.map((c) => {
            // Absent: allow; encrypted removable storage follows removable storage (agent contract §1.1).
            const inherits = c.value === 'encrypted_removable_storage';
            const chosen = str(current[c.value]) || (inherits ? '' : 'allow');
            return (
              <tr key={c.value}>
                <th scope="row">
                  {c.label} {c.v2 ? <V2Badge /> : null}
                  {inherits && !current[c.value] ? <div className="muted small">Segue o armazenamento removível.</div> : null}
                  {inherits && current[c.value] && !disabled ? (
                    <div>
                      <button type="button" className="link-button small" onClick={() => choose(c.value, undefined)}>
                        Seguir o armazenamento removível
                      </button>
                    </div>
                  ) : null}
                </th>
                {actions.map((a) => {
                  const unavailable = a.value === 'read_only' && !c.readOnly;
                  return (
                    <td key={a.value}>
                      {unavailable ? (
                        <span className="muted" title="Esta categoria não guarda arquivos: não tem somente leitura.">
                          —
                        </span>
                      ) : (
                        <input
                          type="radio"
                          name={`${id}-${c.value}`}
                          aria-label={`${c.label}: ${a.label}`}
                          checked={chosen === a.value}
                          disabled={disabled}
                          onChange={() => choose(c.value, a.value)}
                        />
                      )}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// ------------------------------------------------------------------ firewall rules

export function FirewallRulesList({ field, value, set, disabled }: WidgetProps) {
  const list = rows(value);
  const max = field.max_items ?? 512;
  const update = (i: number, patch: Rec) => set(list.map((r, j) => (j === i ? patchRecord(r, patch) : r)));
  return (
    <div className="stack-tight">
      {list.length === 0 ? (
        <p className="muted small">Nenhuma regra: vale o padrão de cada sentido.</p>
      ) : (
        <div className="table-wrap">
          <table className="table table-compact pol-rules">
            <caption className="sr-only">{field.label}</caption>
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Sentido</th>
                <th scope="col">Ação</th>
                <th scope="col">Protocolo</th>
                <th scope="col">Portas locais</th>
                <th scope="col">Portas remotas</th>
                <th scope="col">Endereços remotos</th>
                <th scope="col">Programa (Windows)</th>
                <th scope="col">Nome</th>
                <th scope="col">
                  <span className="sr-only">Ações</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {list.map((rec, i) => {
                const n = i + 1;
                const protocol = str(rec.protocol) || 'any';
                const portsOk = protocol === 'tcp' || protocol === 'udp';
                const problems = disabled ? [] : checkFirewallRule(rec, list.slice(0, i));
                return (
                  <Fragment key={i}>
                    <tr>
                      <td>
                        <input
                          aria-label={`ID da regra ${n}`}
                          className="mono pol-ctl-id"
                          value={str(rec.id)}
                          maxLength={64}
                          disabled={disabled}
                          onChange={(e) => update(i, { id: e.target.value.trim() })}
                        />
                      </td>
                      <td>
                        <select
                          aria-label={`Sentido da regra ${n}`}
                          value={str(rec.direction)}
                          disabled={disabled}
                          onChange={(e) => update(i, { direction: e.target.value })}
                        >
                          {Object.entries(FIREWALL_DIRECTION_LABEL).map(([k, v]) => (
                            <option key={k} value={k}>
                              {v}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <select
                          aria-label={`Ação da regra ${n}`}
                          value={str(rec.action)}
                          disabled={disabled}
                          onChange={(e) => update(i, { action: e.target.value })}
                        >
                          {Object.entries(FIREWALL_ACTION_LABEL).map(([k, v]) => (
                            <option key={k} value={k}>
                              {v}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <select
                          aria-label={`Protocolo da regra ${n}`}
                          value={protocol}
                          disabled={disabled}
                          onChange={(e) =>
                            update(
                              i,
                              e.target.value === 'tcp' || e.target.value === 'udp'
                                ? { protocol: e.target.value }
                                : { protocol: e.target.value === 'any' ? undefined : e.target.value, local_ports: undefined, remote_ports: undefined },
                            )
                          }
                        >
                          {Object.entries(FIREWALL_PROTOCOL_LABEL).map(([k, v]) => (
                            <option key={k} value={k}>
                              {v}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <ListText
                          label={`Portas locais da regra ${n}`}
                          value={asList(rec.local_ports)}
                          disabled={disabled || !portsOk}
                          placeholder={portsOk ? 'todas' : 'só TCP/UDP'}
                          check={checkPorts}
                          onChange={(list) => update(i, { local_ports: list })}
                        />
                      </td>
                      <td>
                        <ListText
                          label={`Portas remotas da regra ${n}`}
                          value={asList(rec.remote_ports)}
                          disabled={disabled || !portsOk}
                          placeholder={portsOk ? 'todas' : 'só TCP/UDP'}
                          check={checkPorts}
                          onChange={(list) => update(i, { remote_ports: list })}
                        />
                      </td>
                      <td>
                        <ListText
                          label={`Endereços remotos da regra ${n}`}
                          value={asList(rec.remote_addresses)}
                          disabled={disabled}
                          placeholder="todos"
                          check={checkAddresses}
                          onChange={(list) => update(i, { remote_addresses: list })}
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Programa da regra ${n}`}
                          className="mono"
                          value={str(rec.program)}
                          placeholder="C:\Program Files\App\app.exe"
                          maxLength={1024}
                          disabled={disabled}
                          // Spaces inside are legitimate ("Program Files"): trimmed only when leaving the field.
                          onChange={(e) => update(i, { program: e.target.value })}
                          onBlur={(e) => e.target.value !== e.target.value.trim() && update(i, { program: e.target.value.trim() })}
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Nome da regra ${n}`}
                          value={str(rec.name ?? rec.note)}
                          maxLength={MAX_TEXT}
                          disabled={disabled}
                          // The agent's field is `name`; a `note` from an older draft is moved to it.
                          onChange={(e) => update(i, { name: e.target.value, note: undefined })}
                        />
                      </td>
                      <td>
                        {!disabled ? (
                          <button
                            type="button"
                            className="btn btn-small"
                            aria-label={`Remover a regra ${n}`}
                            onClick={() => set(list.filter((_, j) => j !== i))}
                          >
                            Remover
                          </button>
                        ) : null}
                      </td>
                    </tr>
                    <RowProblems problems={problems} colSpan={10} />
                  </Fragment>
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
            disabled={list.length >= max}
            onClick={() => set([...list, { id: nextId('regra', list), direction: 'in', action: 'allow', protocol: 'tcp' }])}
          >
            Adicionar regra
          </button>{' '}
          <span className="muted small">
            {list.length} de {max}. Bloquear vence permitir. O canal com a plataforma, o loopback e as conexões já
            estabelecidas são sempre mantidos pelo agente. Portas: 443 ou 8000-8080; endereços: IP ou rede (10.0.0.0/8).
          </span>
        </div>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------------ localized messages

export function LocalizedMessages({ field, value, set, disabled }: WidgetProps) {
  const current = isRec(value) ? value : {};
  const languages = field.languages?.length
    ? field.languages
    : Object.entries(MESSAGE_LANGUAGE_LABEL).map(([v, l]) => ({ value: v, label: l }));
  return (
    <div className="stack-tight">
      {languages.map((lang) => {
        const textValue = str(current[lang.value]);
        return (
          <label key={lang.value} className="stack-tight">
            <span className="small">
              {lang.label} <span className="muted">({Array.from(textValue).length}/{MAX_MESSAGE})</span>
            </span>
            <textarea
              aria-label={`${field.label}: ${lang.label}`}
              rows={2}
              value={textValue}
              maxLength={MAX_MESSAGE}
              disabled={disabled}
              placeholder="Texto padrão do agente"
              onChange={(e) => {
                const next = patchRecord(current, { [lang.value]: e.target.value });
                set(Object.keys(next).length ? next : undefined);
              }}
            />
          </label>
        );
      })}
    </div>
  );
}

// ------------------------------------------------------------------ downgrade notice

/** device_control: settings that agents without the v2 schema do not receive (contract §1). The count of those
 * devices comes from the impact review (PolicyForm). */
export function DowngradeNotice({ meta, content }: { meta: PolicyTypeMeta; content: PolicyContent }) {
  const features = v2Features(meta, content);
  if (!features.length) return null;
  return (
    <div className="state state-warning" role="note">
      <strong>Itens que só o agente Windows 3.3.0-dev.819 ou mais novo aplica:</strong> {features.join('; ')}. No Linux e
      nos agentes Windows anteriores, a política chega sem eles: sem uma exceção, o dispositivo cai no padrão da
      categoria e pode ficar <strong>mais restritivo</strong>. A revisão de impacto mostra quantos dispositivos ficam
      assim.
    </div>
  );
}
