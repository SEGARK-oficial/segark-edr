/**
 * Form widgets of the host-control policies (docs/features/politicas-de-controle.md §2): device exceptions,
 * category defaults, firewall rules and localized messages. Each row keeps the keys the console does not edit
 * (e.g. a firewall rule's `profiles`), so saving never drops what another client wrote.
 */
import { Fragment, useId, useState } from 'react';
import type { FieldMeta, PolicyContent, PolicyTypeMeta } from '../../api/policies';
import { Badge } from '../../components/ui';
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

function V2Badge({ what }: { what?: string }) {
  return (
    <Badge tone="info" title={`Só agentes com o esquema v2${what ? ` aplicam ${what}` : ''}; os demais recebem a versão reduzida.`}>
      v2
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
  bluetooth: 'Endereço Bluetooth',
};

export function DeviceExceptions({ field, value, set, disabled }: WidgetProps) {
  const list = rows(value);
  const max = field.max_items ?? 1024;
  const cats = categoryOptions(field);
  const update = (i: number, patch: Rec) => set(list.map((r, j) => (j === i ? patchRecord(r, patch) : r)));
  // The identity key of a kind stays while empty (a cleared field must not switch the row to another kind).
  const setIdentity = (i: number, key: string, v: string) => set(list.map((r, j) => (j === i ? { ...r, [key]: v } : r)));
  const changeKind = (i: number, kind: ExceptionKind) => {
    const r = list[i];
    const keep = patchRecord({}, { id: r.id, access: r.access, categories: r.categories, expires_at: r.expires_at, note: r.note, label: r.label });
    const identity = kind === 'bluetooth' ? 'bt_address' : kind === 'instance' ? 'instance_id' : 'vid';
    set(list.map((x, j) => (j === i ? { ...keep, [identity]: '' } : x)));
  };
  return (
    <div className="stack-tight">
      {list.length === 0 ? (
        <p className="muted small">Nenhuma exceção: vale o padrão de cada categoria.</p>
      ) : (
        <div className="table-wrap">
          <table className="table table-compact pol-rules">
            <caption className="sr-only">{field.label}</caption>
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Identificar por</th>
                <th scope="col">Dispositivo</th>
                <th scope="col">Categorias</th>
                <th scope="col">Acesso</th>
                <th scope="col">Vence em</th>
                <th scope="col">Rótulo</th>
                <th scope="col">
                  <span className="sr-only">Ações</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {list.map((rec, i) => {
                const n = i + 1;
                const kind = exceptionKind(rec);
                const problems = disabled ? [] : checkDeviceException(rec, list.slice(0, i));
                const v2 = exceptionV2Fields(rec);
                const chosen = asList(rec.categories);
                const serialText = str(rec.serial_pattern ?? rec.serial);
                return (
                  <Fragment key={i}>
                    <tr>
                      <td>
                        <input
                          aria-label={`ID da exceção ${n}`}
                          className="mono pol-ctl-id"
                          value={str(rec.id)}
                          disabled={disabled}
                          maxLength={64}
                          onChange={(e) => update(i, { id: e.target.value.trim() })}
                        />
                        {v2.length ? (
                          <div>
                            <V2Badge what={v2.join(', ')} />
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <select
                          aria-label={`Identificar a exceção ${n} por`}
                          value={kind}
                          disabled={disabled}
                          onChange={(e) => changeKind(i, e.target.value as ExceptionKind)}
                        >
                          {(Object.keys(KIND_LABEL) as ExceptionKind[]).map((k) => (
                            <option key={k} value={k}>
                              {KIND_LABEL[k]}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        {kind === 'usb' ? (
                          <span className="pol-ctl-device">
                            <input
                              aria-label={`VID da exceção ${n}`}
                              className="mono pol-ctl-hex"
                              placeholder="VID"
                              value={str(rec.vid)}
                              maxLength={4}
                              disabled={disabled}
                              onChange={(e) => update(i, { vid: e.target.value.trim().toLowerCase() })}
                            />
                            <input
                              aria-label={`PID da exceção ${n}`}
                              className="mono pol-ctl-hex"
                              placeholder="PID"
                              value={str(rec.pid)}
                              maxLength={4}
                              disabled={disabled}
                              onChange={(e) => update(i, { pid: e.target.value.trim().toLowerCase() })}
                            />
                            <input
                              aria-label={`Número de série da exceção ${n}`}
                              className="mono"
                              placeholder="série (aceita * e ?)"
                              title="Com * ou ? vira um padrão (v2)."
                              value={serialText}
                              maxLength={MAX_SERIAL}
                              disabled={disabled}
                              onChange={(e) => {
                                const v = e.target.value.trim();
                                update(i, /[*?]/.test(v) ? { serial: undefined, serial_pattern: v } : { serial: v, serial_pattern: undefined });
                              }}
                            />
                            <input
                              aria-label={`Classe USB da exceção ${n}`}
                              className="mono pol-ctl-class"
                              placeholder="classe (08/06/50)"
                              title="Classe USB (v2): classe, classe/subclasse ou classe/subclasse/protocolo, em hexadecimal."
                              value={usbClassText(rec.usb_class)}
                              maxLength={8}
                              disabled={disabled}
                              onChange={(e) => update(i, { usb_class: parseUsbClass(e.target.value.toLowerCase()) })}
                            />
                          </span>
                        ) : kind === 'instance' ? (
                          <input
                            aria-label={`ID de instância da exceção ${n}`}
                            className="mono"
                            placeholder="USB\VID_0781&PID_5581\4C530001"
                            value={str(rec.instance_id)}
                            maxLength={512}
                            disabled={disabled}
                            onChange={(e) => setIdentity(i, 'instance_id', e.target.value.trim())}
                          />
                        ) : (
                          <input
                            aria-label={`Endereço Bluetooth da exceção ${n}`}
                            className="mono"
                            placeholder="001A7DDA7113"
                            value={str(rec.bt_address)}
                            maxLength={17}
                            disabled={disabled}
                            onChange={(e) => setIdentity(i, 'bt_address', e.target.value.replace(/[:\-\s]/g, '').toUpperCase())}
                          />
                        )}
                      </td>
                      <td>
                        <details className="pol-ctl-cats">
                          <summary>{chosen.length ? `${chosen.length} de ${cats.length}` : 'Todas'}</summary>
                          {cats.map((c) => (
                            <label key={c.value} className="check small">
                              <input
                                type="checkbox"
                                aria-label={`${c.label} (exceção ${n})`}
                                checked={chosen.includes(c.value)}
                                disabled={disabled}
                                onChange={(e) =>
                                  update(i, {
                                    categories: e.target.checked ? [...chosen, c.value] : chosen.filter((x) => x !== c.value),
                                  })
                                }
                              />
                              {c.label}
                              {c.v2 ? <V2Badge /> : null}
                            </label>
                          ))}
                        </details>
                      </td>
                      <td>
                        <select
                          aria-label={`Acesso da exceção ${n}`}
                          value={str(rec.access)}
                          disabled={disabled}
                          onChange={(e) => update(i, { access: e.target.value })}
                        >
                          {accessOptions(field).map((a) => (
                            <option key={a.value} value={a.value}>
                              {a.label}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <input
                          type="datetime-local"
                          aria-label={`Vencimento da exceção ${n}`}
                          value={fromUnixSeconds(rec.expires_at)}
                          disabled={disabled}
                          onChange={(e) => update(i, { expires_at: toUnixSeconds(e.target.value) })}
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Rótulo da exceção ${n}`}
                          value={str(rec.label ?? rec.note)}
                          maxLength={MAX_TEXT}
                          disabled={disabled}
                          // The agent's field is `label`; a `note` from an older draft is moved to it.
                          onChange={(e) => update(i, { label: e.target.value, note: undefined })}
                        />
                      </td>
                      <td>
                        {!disabled ? (
                          <button
                            type="button"
                            className="btn btn-small"
                            aria-label={`Remover a exceção ${n}`}
                            onClick={() => set(list.filter((_, j) => j !== i))}
                          >
                            Remover
                          </button>
                        ) : null}
                      </td>
                    </tr>
                    <RowProblems problems={problems} colSpan={8} />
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
            onClick={() => set([...list, { id: nextId('excecao', list), vid: '', access: 'allow' }])}
          >
            Adicionar exceção
          </button>{' '}
          <span className="muted small">
            {list.length} de {max}. Vence a exceção mais específica; no empate, a mais branda. Categorias vazias = todas.
          </span>
        </div>
      ) : null}
    </div>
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
      <strong>Recursos da versão 2 em uso:</strong> {features.join('; ')}. Agentes que não anunciam o esquema v2 (Linux
      e versões anteriores do agente Windows) recebem a versão reduzida, sem esses itens. Sem uma exceção, o dispositivo
      cai no padrão da categoria: a política pode ficar <strong>mais restritiva</strong> nesses agentes. A revisão de
      impacto mostra quantos dispositivos recebem a versão reduzida.
    </div>
  );
}
