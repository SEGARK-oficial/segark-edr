/**
 * "Definir acesso" from a peripheral seen on the hosts: the exception it adds to a device_control policy (contract
 * politicas-de-controle §2). Pure functions, so the identity, the reuse of an existing exception and the id are tested
 * apart from the dialog.
 */
import type { Peripheral } from '../../api/fleetControls';
import type { PolicyContent } from '../../api/policies';
import { checkDeviceException, isRec, RULE_ID_RE, type Rec } from '../policies/controlContent';

export type AccessLevel = 'allow' | 'read_only' | 'block';
/** `unit`: this one device (serial); `model`: every device of the model (VID and PID); `instance`: the OS's instance id. */
export type AccessScope = 'unit' | 'model' | 'instance';

export interface AccessRequest {
  peripheral: Pick<Peripheral, 'vid' | 'pid' | 'serial' | 'instance_id' | 'name'>;
  scope: AccessScope;
  access: AccessLevel;
  label: string;
  /** Unix seconds; absent: no expiry. */
  expiresAt?: number;
}

/** The scopes a peripheral can be identified by, most specific first. */
export function scopesFor(p: AccessRequest['peripheral']): AccessScope[] {
  const out: AccessScope[] = [];
  if (p.vid && p.pid && p.serial) out.push('unit');
  if (p.vid) out.push('model');
  if (!p.vid && p.instance_id) out.push('instance');
  return out;
}

function identity(req: AccessRequest): Rec {
  const p = req.peripheral;
  if (req.scope === 'unit') return { vid: p.vid, pid: p.pid, serial: p.serial };
  if (req.scope === 'model') return p.pid ? { vid: p.vid, pid: p.pid } : { vid: p.vid };
  return { instance_id: p.instance_id };
}

const IDENTITY_KEYS = ['vid', 'pid', 'serial', 'serial_pattern', 'instance_id', 'bt_address', 'usb_class'];

function norm(v: unknown): string {
  return v === undefined || v === null ? '' : String(v).toLowerCase();
}

/** Same hardware identity (the agent compares without case). */
function sameIdentity(a: Rec, b: Rec): boolean {
  return IDENTITY_KEYS.every((k) => (k === 'usb_class' ? a[k] === undefined && b[k] === undefined : norm(a[k]) === norm(b[k])));
}

function slug(text: string): string {
  return text
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

/** A new exception id from the label, not taken by `others` (the agent's id rule: `[A-Za-z0-9._-]{1,64}`). */
export function exceptionId(label: string, others: Rec[]): string {
  const base = slug(label) || 'dispositivo';
  const used = new Set(others.map((o) => String(o.id ?? '')));
  if (!used.has(base)) return base;
  for (let n = 2; ; n += 1) {
    const id = `${base}-${n}`;
    if (!used.has(id)) return id;
  }
}

export interface ExceptionChange {
  content: PolicyContent;
  exception: Rec;
  /** An exception with the same identity existed: its access, label and expiry were replaced (no duplicate). */
  replaced: boolean;
  /** The exception's problems, in the editor's words (none: the server accepts it). */
  problems: string[];
}

/** The policy content with the exception for `req` added (or the existing one for the same hardware updated). */
export function withException(content: PolicyContent, req: AccessRequest): ExceptionChange {
  const next = structuredClone(content) as PolicyContent;
  const section = isRec(next.device_control) ? (next.device_control as Rec) : {};
  next.device_control = section;
  const list: Rec[] = Array.isArray(section.exceptions) ? (section.exceptions as unknown[]).filter(isRec) : [];
  const id = identity(req);
  const index = list.findIndex((e) => sameIdentity(e, id));
  const label = req.label.trim();
  const others = list.filter((_, i) => i !== index);
  const base: Rec =
    index >= 0
      ? { ...list[index] }
      : { id: exceptionId(label || req.peripheral.name || '', list), ...id };
  const exception: Rec = { ...base, access: req.access };
  if (label) exception.label = label;
  else delete exception.label;
  if (req.expiresAt !== undefined) exception.expires_at = req.expiresAt;
  else delete exception.expires_at;
  // The id rule is checked again: an old exception may carry one the editor would refuse today.
  if (!RULE_ID_RE.test(String(exception.id))) exception.id = exceptionId(label, others);
  section.exceptions = index >= 0 ? list.map((e, i) => (i === index ? exception : e)) : [...list, exception];
  return { content: next, exception, replaced: index >= 0, problems: checkDeviceException(exception, others) };
}
