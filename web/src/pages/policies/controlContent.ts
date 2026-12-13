/**
 * Client-side checks of the host-control policies (docs/features/politicas-de-controle.md §1-§2, agent contracts
 * controle-dispositivos, firewall-politica). The server validates again with the agent's parser; these only say,
 * next to the field, what can never be accepted.
 */
import type { FieldMeta, PolicyContent, PolicyTypeMeta } from '../../api/policies';
import { allFields, checkIpOrCidr, getAt } from './content';
import { checkNetworkBlockEntry, checkNetworkBlockLimits } from './networkBlockContent';
import { DEVICE_CATEGORIES_V1, DEVICE_CATEGORIES_V2, DEVICE_CATEGORY_LABEL, READ_ONLY_CATEGORIES } from './policyLabels';

export type Rec = Record<string, unknown>;

export function isRec(value: unknown): value is Rec {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** `rec` with `patch` applied; empty text, empty lists and `undefined` remove the key. */
export function patchRecord(rec: Rec, patch: Rec): Rec {
  const out: Rec = { ...rec };
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined || v === '' || (Array.isArray(v) && v.length === 0)) delete out[k];
    else out[k] = v;
  }
  return out;
}

export const RULE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
/** Levels of `defaults.<category>` and `exceptions[].access` (no per-category audit: `mode` is the audit). */
export const ACCESS_LEVELS = ['allow', 'read_only', 'block'];
/** An exception's `label` and a firewall rule's `name` (backend policy/device_control.py, firewall.py). */
export const MAX_TEXT = 128;
export const MAX_SERIAL = 128;
const HEX4 = /^[0-9a-fA-F]{4}$/;
const HEX2 = /^[0-9a-fA-F]{2}$/;
const HEX12 = /^[0-9a-fA-F]{12}$/;

/** A new id not used by `taken` (`prefix-1`, `prefix-2`, …). */
export function nextId(prefix: string, taken: unknown[]): string {
  const used = new Set(taken.map((r) => (isRec(r) ? String(r.id ?? '') : '')));
  let n = taken.length + 1;
  while (used.has(`${prefix}-${n}`)) n += 1;
  return `${prefix}-${n}`;
}

function text(rec: Rec, key: string): string {
  const v = rec[key];
  return typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v);
}

function controlChars(value: string): boolean {
  return [...value].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127);
}

// ------------------------------------------------------------------ device exceptions

/** How an exception identifies the hardware (one of the agent's identities). */
export type ExceptionKind = 'usb' | 'instance' | 'bluetooth';

export function exceptionKind(rec: Rec): ExceptionKind {
  if (rec.bt_address !== undefined) return 'bluetooth';
  if (rec.instance_id !== undefined && rec.vid === undefined && rec.usb_class === undefined) return 'instance';
  return 'usb';
}

/** `08`, `08/06` or `08/06/50` ⇄ `{class, subclass?, protocol?}`. */
export function usbClassText(value: unknown): string {
  if (!isRec(value)) return '';
  return [value.class, value.subclass, value.protocol].filter((x) => x !== undefined && x !== null && x !== '').join('/');
}

export function parseUsbClass(textValue: string): Rec | undefined {
  const parts = textValue.split('/').map((p) => p.trim());
  if (!textValue.trim()) return undefined;
  const [cls, subclass, protocol] = parts;
  return patchRecord({}, { class: cls, subclass, protocol });
}

/** Unix seconds of a `datetime-local` value (local time), or undefined. */
export function toUnixSeconds(local: string): number | undefined {
  if (!local) return undefined;
  const ms = new Date(local).getTime();
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : undefined;
}

/** `datetime-local` value (local time, minutes) of Unix seconds. */
export function fromUnixSeconds(seconds: unknown): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return '';
  const d = new Date(seconds * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Problems of one exception, in the order the operator fixes them. */
export function checkDeviceException(rec: Rec, others: Rec[] = []): string[] {
  const problems: string[] = [];
  const id = text(rec, 'id');
  if (!RULE_ID_RE.test(id)) problems.push('ID: 1 a 64 caracteres entre letras, números, ".", "_" e "-".');
  else if (others.some((o) => o.id === id)) problems.push(`ID "${id}" repetido.`);
  const vid = text(rec, 'vid');
  const pid = text(rec, 'pid');
  const serial = text(rec, 'serial');
  const pattern = text(rec, 'serial_pattern');
  const instance = text(rec, 'instance_id');
  const bt = text(rec, 'bt_address');
  const cls = rec.usb_class;
  if (vid && !HEX4.test(vid)) problems.push('VID: 4 dígitos hexadecimais (ex.: 0781).');
  if (pid && !HEX4.test(pid)) problems.push('PID: 4 dígitos hexadecimais (ex.: 5581).');
  if (pid && !vid) problems.push('O PID exige o VID.');
  if (serial && pattern) problems.push('Use o número de série exato ou o padrão, não os dois.');
  if ((serial || pattern) && !(vid && pid)) problems.push('O número de série exige VID e PID.');
  if (pattern) {
    if (!/[^*?]/.test(pattern)) problems.push('O padrão de série precisa de ao menos um caractere além de * e ?.');
    if (controlChars(pattern)) problems.push('O padrão de série tem caracteres de controle.');
  }
  if (serial && controlChars(serial)) problems.push('O número de série tem caracteres de controle.');
  if (cls !== undefined) {
    const c = isRec(cls) ? cls : {};
    const parts = [c.class, c.subclass, c.protocol].filter((x) => x !== undefined).map(String);
    if (!parts.every((p) => HEX2.test(p)) || c.class === undefined)
      problems.push('Classe USB: 2 dígitos hexadecimais por nível (ex.: 08, 08/06 ou 08/06/50).');
    else if (c.protocol !== undefined && c.subclass === undefined) problems.push('O protocolo USB exige a subclasse.');
    else if (['03', '09'].includes(String(c.class))) problems.push('As classes 03 (HID) e 09 (hub) não são aceitas.');
    if (instance) problems.push('A classe USB não combina com o ID de instância.');
  }
  if (bt) {
    if (!HEX12.test(bt)) problems.push('Endereço Bluetooth: 12 dígitos hexadecimais, sem separador (ex.: 001A7DDA7113).');
    if (vid || instance || cls !== undefined) problems.push('O endereço Bluetooth identifica o dispositivo sozinho.');
  } else if (!vid && !instance && cls === undefined) {
    problems.push('Identifique o dispositivo: VID, ID de instância, classe USB ou endereço Bluetooth.');
  }
  if (instance && controlChars(instance)) problems.push('O ID de instância tem caracteres de controle.');
  if (!ACCESS_LEVELS.includes(text(rec, 'access'))) problems.push('Escolha o acesso.');
  else if (
    rec.access === 'read_only' &&
    Array.isArray(rec.categories) &&
    rec.categories.length > 0 &&
    !rec.categories.some((c) => READ_ONLY_CATEGORIES.includes(String(c)))
  )
    problems.push('Somente leitura exige uma categoria de armazenamento (removível, óptica ou portátil).');
  const label = text(rec, 'label') || text(rec, 'note');
  if (Array.from(label).length > MAX_TEXT || controlChars(label)) problems.push(`Rótulo: até ${MAX_TEXT} caracteres, sem caracteres de controle.`);
  if (rec.expires_at !== undefined && (typeof rec.expires_at !== 'number' || !Number.isInteger(rec.expires_at)))
    problems.push('Data de vencimento inválida.');
  return problems;
}

/** Fields of an exception that only the v2 schema has (removed for agents without it). */
export function exceptionV2Fields(rec: Rec): string[] {
  const out: string[] = [];
  if (rec.serial_pattern !== undefined) out.push('padrão de série');
  if (rec.usb_class !== undefined) out.push('classe USB');
  if (rec.bt_address !== undefined) out.push('endereço Bluetooth');
  if (rec.expires_at !== undefined) out.push('vencimento');
  if (Array.isArray(rec.categories) && rec.categories.some((c) => DEVICE_CATEGORIES_V2.includes(String(c))))
    out.push('categoria nova');
  return out;
}

// ------------------------------------------------------------------ category defaults

export interface CategoryOption {
  value: string;
  label: string;
  v2: boolean;
  readOnly: boolean;
}

export function categoryOptions(field: Pick<FieldMeta, 'categories'>): CategoryOption[] {
  if (field.categories?.length) {
    return field.categories.map((c) => ({
      value: c.value,
      label: c.label,
      v2: c.v2 ?? DEVICE_CATEGORIES_V2.includes(c.value),
      readOnly: c.read_only ?? READ_ONLY_CATEGORIES.includes(c.value),
    }));
  }
  return [...DEVICE_CATEGORIES_V1, ...DEVICE_CATEGORIES_V2].map((value) => ({
    value,
    label: DEVICE_CATEGORY_LABEL[value] ?? value,
    v2: DEVICE_CATEGORIES_V2.includes(value),
    readOnly: READ_ONLY_CATEGORIES.includes(value),
  }));
}

export function checkCategoryDefaults(field: Pick<FieldMeta, 'categories'>, value: unknown): string[] {
  if (!isRec(value)) return [];
  const options = categoryOptions(field);
  const problems: string[] = [];
  for (const [cat, access] of Object.entries(value)) {
    const opt = options.find((o) => o.value === cat);
    if (!opt) problems.push(`Categoria desconhecida: ${cat}.`);
    else if (!ACCESS_LEVELS.includes(String(access))) problems.push(`${opt.label}: escolha permitir, somente leitura ou bloquear.`);
    else if (access === 'read_only' && !opt.readOnly) problems.push(`${opt.label}: não tem o nível somente leitura.`);
  }
  return problems;
}

// ------------------------------------------------------------------ firewall rules

export const MAX_PORTS = 32;
export const MAX_ADDRESSES = 64;

/** `"22"`, `"8000-8080"`: the agent's port grammar. */
export function checkPort(token: string): string | null {
  const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(token);
  if (!m) return `Porta inválida: ${token} (use 443 ou 8000-8080).`;
  const a = Number(m[1]);
  const b = m[2] === undefined ? a : Number(m[2]);
  if (a < 1 || b > 65535 || a > 65535) return `Porta fora de 1 a 65535: ${token}.`;
  if (b < a) return `Faixa invertida: ${token}.`;
  return null;
}

export function splitList(textValue: string): string[] {
  return textValue.split(/[\s,;]+/).filter(Boolean);
}

export function checkPorts(list: string[]): string | null {
  if (list.length > MAX_PORTS) return `No máximo ${MAX_PORTS} portas ou faixas por lista.`;
  for (const p of list) {
    const problem = checkPort(p);
    if (problem) return problem;
  }
  return null;
}

export function checkAddresses(list: string[]): string | null {
  if (list.length > MAX_ADDRESSES) return `No máximo ${MAX_ADDRESSES} endereços ou redes por lista.`;
  for (const a of list) {
    const problem = checkIpOrCidr(a);
    if (problem) return problem;
  }
  return null;
}

/** Absolute Windows path without wildcard (`program`). */
export function checkProgram(path: string): string | null {
  if (!/^([A-Za-z]:\\|%[A-Za-z0-9()]+%\\)/.test(path)) return 'Programa: caminho absoluto do Windows (ex.: C:\\Program Files\\App\\app.exe).';
  if (/[*?"<>|]/.test(path) || controlChars(path)) return 'Programa: sem curinga (* ?) nem " < > |.';
  return null;
}

export function checkFirewallRule(rec: Rec, others: Rec[] = []): string[] {
  const problems: string[] = [];
  const id = text(rec, 'id');
  if (!RULE_ID_RE.test(id)) problems.push('ID: 1 a 64 caracteres entre letras, números, ".", "_" e "-".');
  else if (others.some((o) => o.id === id)) problems.push(`ID "${id}" repetido.`);
  if (!['in', 'out'].includes(text(rec, 'direction'))) problems.push('Escolha o sentido.');
  if (!['allow', 'block'].includes(text(rec, 'action'))) problems.push('Escolha a ação.');
  const protocol = text(rec, 'protocol') || 'any';
  const ports = [...asList(rec.local_ports), ...asList(rec.remote_ports)];
  if (ports.length && protocol !== 'tcp' && protocol !== 'udp') problems.push('Portas só valem com TCP ou UDP.');
  for (const key of ['local_ports', 'remote_ports']) {
    const problem = checkPorts(asList(rec[key]));
    if (problem) problems.push(problem);
  }
  for (const key of ['remote_addresses', 'local_addresses']) {
    const problem = checkAddresses(asList(rec[key]));
    if (problem) problems.push(problem);
  }
  const name = text(rec, 'name') || text(rec, 'note');
  if (Array.from(name).length > MAX_TEXT || controlChars(name)) problems.push(`Nome: até ${MAX_TEXT} caracteres, sem caracteres de controle.`);
  const program = text(rec, 'program');
  if (program) {
    const problem = checkProgram(program);
    if (problem) problems.push(problem);
  }
  return problems;
}

export function asList(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String) : [];
}

// ------------------------------------------------------------------ messages

export const MAX_MESSAGE = 512;

export function checkMessages(value: unknown): string[] {
  if (!isRec(value)) return [];
  const problems: string[] = [];
  for (const [lang, msg] of Object.entries(value)) {
    const s = typeof msg === 'string' ? msg : '';
    if (Array.from(s).length > MAX_MESSAGE) problems.push(`${lang}: no máximo ${MAX_MESSAGE} caracteres.`);
    if ([...s].some((c) => c.charCodeAt(0) < 32 && c !== '\n')) problems.push(`${lang}: o texto tem caracteres de controle.`);
  }
  return problems;
}

// ------------------------------------------------------------------ whole content

/** Problems of the host-control fields, for PolicyForm's list (one line per row). */
export function controlIssues(field: FieldMeta, value: unknown): string[] {
  const issues: string[] = [];
  if (field.type === 'device_exceptions' && Array.isArray(value)) {
    const rows = value.map((r) => (isRec(r) ? r : {}));
    rows.forEach((r, i) => {
      for (const p of checkDeviceException(r, rows.slice(0, i))) issues.push(`${field.label}, linha ${i + 1}: ${p}`);
    });
  } else if (field.type === 'firewall_rules_list' && Array.isArray(value)) {
    const rows = value.map((r) => (isRec(r) ? r : {}));
    rows.forEach((r, i) => {
      for (const p of checkFirewallRule(r, rows.slice(0, i))) issues.push(`${field.label}, linha ${i + 1}: ${p}`);
    });
  } else if (field.type === 'network_block_entries' && Array.isArray(value)) {
    const rows = value.map((r) => (isRec(r) ? r : {}));
    rows.forEach((r, i) => {
      for (const p of checkNetworkBlockEntry(r, rows.slice(0, i))) issues.push(`${field.label}, linha ${i + 1}: ${p}`);
    });
    for (const p of checkNetworkBlockLimits(rows, field.max_address_entries, field.max_domain_entries)) issues.push(`${field.label}: ${p}`);
  } else if (field.type === 'device_category_defaults') {
    for (const p of checkCategoryDefaults(field, value)) issues.push(`${field.label}: ${p}`);
  } else if (field.type === 'localized_messages') {
    for (const p of checkMessages(value)) issues.push(`${field.label}: ${p}`);
  }
  return issues;
}

/** v2-only settings this content uses: agents without the v2 schema receive the content without them
 * (contract §1, "rebaixamento por capacidade"). Empty for other policy types. */
export function v2Features(meta: PolicyTypeMeta, content: PolicyContent): string[] {
  if (meta.type !== 'device_control') return [];
  const found = new Set<string>();
  for (const field of allFields(meta)) {
    const value = getAt(content, field.path);
    if (value === undefined || value === null) continue;
    if (field.type === 'device_exceptions' && Array.isArray(value)) {
      for (const r of value) if (isRec(r)) for (const f of exceptionV2Fields(r)) found.add(`exceções com ${f}`);
    } else if (field.type === 'device_category_defaults' && isRec(value)) {
      // A v2 category left at "allow" changes nothing on a v1 agent (it does not classify those devices);
      // encrypted removable storage falls back to removable storage there.
      const same = (c: string) =>
        value[c] === (c === 'encrypted_removable_storage' ? (value.removable_storage ?? 'allow') : 'allow');
      const v2 = Object.keys(value).filter((c) => !same(c) && categoryOptions(field).find((o) => o.value === c)?.v2);
      for (const c of v2) found.add(`padrão de "${DEVICE_CATEGORY_LABEL[c] ?? c}"`);
    } else if (field.type === 'localized_messages' && isRec(value) && Object.keys(value).length > 0) {
      found.add('mensagens por idioma');
    } else if (field.path[field.path.length - 1] === 'portable_read_only_fallback' && value !== 'audit') {
      // `audit` is the v1 behaviour: nothing changes for those agents.
      found.add(field.label);
    }
  }
  return [...found];
}

/** Every host-control problem of a content (PolicyForm adds them to `validateContent`'s). */
export function controlContentIssues(meta: PolicyTypeMeta, content: PolicyContent): string[] {
  const issues = allFields(meta).flatMap((field) => controlIssues(field, getAt(content, field.path)));
  if (meta.type === 'network_block') issues.push(...networkBlockDynamicIssues(content));
  return issues;
}

/** network_block `dynamic`: the default validity cannot exceed the maximum one (60 s ≤ default ≤ max ≤ 30 days). */
export function networkBlockDynamicIssues(content: PolicyContent): string[] {
  const dynamic = getAt(content, ['network_block', 'dynamic']);
  if (!isRec(dynamic)) return [];
  const { default_ttl_secs: def, max_ttl_secs: max } = dynamic;
  if (typeof def === 'number' && typeof max === 'number' && def > max)
    return ['Bloqueio dinâmico: a validade padrão não pode passar da validade máxima.'];
  return [];
}
