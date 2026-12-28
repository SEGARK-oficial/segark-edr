import type { Decision, GovMode } from '../../api/aiGovernance';
import { AUTO_LOCK_LABEL, RISK_ACTION_LABEL, RISK_TITLE, duration } from './governanceLabels';

/**
 * A política de ferramentas como formulário. O formulário nunca reconstrói o documento: cada mudança altera só o campo
 * dela numa cópia, e tudo o que ele não conhece (outras seções, outras chaves de uma regra) passa intacto. Por isso
 * abrir e salvar sem mexer devolve o mesmo documento, e o JSON avançado e o formulário editam a mesma coisa.
 */
export type Doc = Record<string, unknown>;
const isObj = (v: unknown): v is Doc => v !== null && typeof v === 'object' && !Array.isArray(v);
const obj = (v: unknown): Doc => (isObj(v) ? v : {});

export const DECISIONS: Decision[] = ['allow', 'audit', 'ask', 'deny'];
export const ACTIONS = ['read', 'write', 'destructive', 'execute', 'unknown'] as const;
/** Os critérios que o formulário edita; os demais aparecem escritos e só mudam no JSON. */
export const FORM_MATCH = ['server', 'tool', 'action'] as const;
export type FormMatch = (typeof FORM_MATCH)[number];

export interface RuleForm {
  index: number;
  id: string;
  label: string;
  decision: Decision;
  match: Record<FormMatch, string>;
  /** Critérios fora do formulário (`channel`, `resource`, `args`…), como vieram. */
  otherMatch: [string, unknown][];
  /** `null`: usa a aprovação padrão da política. */
  approval: { ttl_s: number; four_eyes: boolean } | null;
  expiresAt: string | null;
  /** Exceção formal (responsável e justificativa): só permitir ou auditar, com validade. */
  exception: boolean;
}

/** Clientes em que o agente sabe instalar o gancho (configuração gerenciada, só no Linux). */
export const HOOK_CLIENTS = [
  { id: 'claude_code', name: 'Claude Code' },
  { id: 'codex', name: 'Codex' },
] as const;
export type HookClient = (typeof HOOK_CLIENTS)[number]['id'];
export type Channel = 'hook' | 'mcp_gateway';
export type Fallback = 'allow' | 'deny';
export type RiskClass = 'low' | 'high';

/** Reação a risco (contrato do agente §15). Ausente no documento = tudo desligado. */
export type RiskAction = 'off' | 'audit' | 'ask' | 'deny';
export type RiskSignal = 'injection' | 'tool_change';
export interface RiskForm {
  injection: { action: RiskAction; window_s: number };
  tool_change: { action: RiskAction };
  auto_lock: { mode: GovMode; ttl_s: number };
}
export const RISK_ACTIONS: RiskAction[] = ['off', 'audit', 'ask', 'deny'];

export interface PolicyForm {
  mode: GovMode;
  risk: RiskForm;
  /** Em quais clientes a configuração gerenciada proíbe o modo que pula as permissões. */
  forbidBypass: Record<HookClient, boolean>;
  /** Em quais clientes a política instala o gancho; sem nenhum, só o gateway MCP consulta estas regras. */
  hooks: Record<HookClient, boolean>;
  /** O que acontece com a chamada quando o serviço de decisão do host não responde. */
  contingency: Record<Channel, Record<RiskClass, Fallback>>;
  unknown: { hook: Decision; mcp_gateway: Decision };
  approval: { ttl_s: number; four_eyes: boolean };
  rules: RuleForm[];
}

const text = (v: unknown) => (typeof v === 'string' ? v : '');
const approvalOf = (v: unknown, base = { ttl_s: 900, four_eyes: false }) => {
  const a = obj(v);
  return { ttl_s: typeof a.ttl_s === 'number' ? a.ttl_s : base.ttl_s, four_eyes: typeof a.four_eyes === 'boolean' ? a.four_eyes : base.four_eyes };
};

/** O documento tem uma forma que o formulário consegue mostrar? Senão, só o JSON avançado. */
export function formProblem(doc: Doc): string | null {
  const g = doc.governance;
  if (g === undefined) return null;
  if (!isObj(g)) return 'governance não é um objeto';
  if (g.rules !== undefined && !Array.isArray(g.rules)) return 'governance.rules não é uma lista';
  for (const [i, r] of ((g.rules ?? []) as unknown[]).entries()) {
    if (!isObj(r) || !isObj(r.match)) return `governance.rules[${i}] não é uma regra`;
    if (!DECISIONS.includes(r.decision as Decision)) return `governance.rules[${i}].decision não é uma decisão conhecida`;
    for (const k of FORM_MATCH) if (r.match[k] !== undefined && typeof r.match[k] !== 'string') return `governance.rules[${i}].match.${k} não é texto`;
  }
  return null;
}

/** `null` quando a revisão não tem governança de ferramentas (documento só de execução). */
export function readForm(doc: Doc): PolicyForm | null {
  if (!isObj(doc.governance)) return null;
  const g = doc.governance;
  const unknown = obj(g.unknown);
  const managed = obj(g.managed_config);
  const fallback = (ch: Channel, risk: RiskClass, base: Fallback): Fallback => {
    const v = obj(obj(g.contingency)[ch])[risk];
    return v === 'allow' || v === 'deny' ? v : base;
  };
  const risk = obj(g.risk);
  const [injection, change, lock] = [obj(risk.injection), obj(risk.tool_change), obj(risk.auto_lock)];
  const seconds = (v: unknown) => (typeof v === 'number' ? v : 900);
  return {
    risk: {
      injection: { action: RISK_ACTIONS.find((a) => a === injection.action) ?? 'off', window_s: seconds(injection.window_s) },
      tool_change: { action: RISK_ACTIONS.find((a) => a === change.action) ?? 'off' },
      auto_lock: { mode: (['audit', 'enforce'] as const).find((m) => m === lock.mode) ?? 'off', ttl_s: seconds(lock.ttl_s) },
    },
    forbidBypass: { claude_code: obj(managed.claude_code).forbid_bypass === true, codex: obj(managed.codex).forbid_bypass === true },
    hooks: { claude_code: obj(managed.claude_code).hook === true, codex: obj(managed.codex).hook === true },
    contingency: {
      hook: { low: fallback('hook', 'low', 'allow'), high: fallback('hook', 'high', 'deny') },
      mcp_gateway: { low: fallback('mcp_gateway', 'low', 'deny'), high: fallback('mcp_gateway', 'high', 'deny') },
    },
    mode: (['off', 'audit', 'enforce'] as const).find((m) => m === g.mode) ?? 'audit',
    unknown: {
      hook: DECISIONS.find((d) => d === unknown.hook) ?? 'audit',
      mcp_gateway: DECISIONS.find((d) => d === unknown.mcp_gateway) ?? 'deny',
    },
    approval: approvalOf(g.approval),
    rules: ((g.rules ?? []) as Doc[]).map((r, index) => {
      const match = obj(r.match);
      return {
        index,
        id: text(r.id),
        label: text(r.label),
        decision: r.decision as Decision,
        match: { server: text(match.server), tool: text(match.tool), action: text(match.action) },
        otherMatch: Object.entries(match).filter(([k]) => !(FORM_MATCH as readonly string[]).includes(k)),
        approval: isObj(r.approval) ? approvalOf(r.approval, approvalOf(g.approval)) : null,
        expiresAt: text(r.expires_at) || null,
        exception: isObj(r.exception),
      };
    }),
  };
}

/** Uma cópia do documento com `governance` mudada; o resto é o mesmo objeto. */
const withGov = (doc: Doc, change: (g: Doc) => Doc): Doc => ({ ...doc, governance: change(obj(doc.governance)) });
const rulesOf = (g: Doc) => (Array.isArray(g.rules) ? (g.rules as Doc[]) : []);

export const setMode = (doc: Doc, mode: GovMode) => withGov(doc, (g) => ({ ...g, mode }));
export const setUnknown = (doc: Doc, channel: 'hook' | 'mcp_gateway', d: Decision) => withGov(doc, (g) => ({ ...g, unknown: { ...obj(g.unknown), [channel]: d } }));

export const setHook = (doc: Doc, client: HookClient, on: boolean) =>
  withGov(doc, (g) => {
    const managed = obj(g.managed_config);
    return { ...g, managed_config: { ...managed, [client]: { ...obj(managed[client]), hook: on } } };
  });
/** Desligar devolve o documento sem a chave: um agente que não a conhece não perde nada. */
export const setForbidBypass = (doc: Doc, client: HookClient, on: boolean) =>
  withGov(doc, (g) => {
    const managed = obj(g.managed_config);
    const { forbid_bypass: _drop, ...rest } = obj(managed[client]);
    return { ...g, managed_config: { ...managed, [client]: on ? { ...rest, forbid_bypass: true } : rest } };
  });
/** Muda uma reação. Com todas desligadas, `risk` sai do documento. */
export const setRisk = <K extends keyof RiskForm>(doc: Doc, key: K, patch: Partial<RiskForm[K]>) =>
  withGov(doc, (g) => {
    const risk: Doc = { ...obj(g.risk), [key]: { ...(key === 'auto_lock' ? { mode: 'off' } : { action: 'off' }), ...obj(obj(g.risk)[key]), ...patch } };
    const on = Object.values(risk).some((v) => (obj(v).action ?? obj(v).mode ?? 'off') !== 'off');
    const { risk: _drop, ...rest } = g;
    return on ? { ...rest, risk } : rest;
  });
export const setContingency = (doc: Doc, channel: Channel, risk: RiskClass, v: Fallback) =>
  withGov(doc, (g) => {
    const c = obj(g.contingency);
    return { ...g, contingency: { ...c, [channel]: { ...obj(c[channel]), [risk]: v } } };
  });

/**
 * O que o administrador não espera desta política: ela não alcança ninguém, nega em Auditoria ou deixa passar em
 * Aplicação quando o serviço de decisão para. A contingência do agente não olha o modo.
 */
export function policyWarnings(f: PolicyForm): string[] {
  if (f.mode === 'off') return [];
  const out: string[] = [];
  if (!HOOK_CLIENTS.some((c) => f.hooks[c.id])) {
    out.push('Nenhum cliente tem o gancho ligado: só passam por estas regras as chamadas de servidores MCP que usam o gateway.');
  }
  const has = (v: Fallback, risk: RiskClass) => f.contingency.hook[risk] === v || f.contingency.mcp_gateway[risk] === v;
  if (f.mode === 'audit' && (has('deny', 'low') || has('deny', 'high'))) {
    out.push('Mesmo em Auditoria, com o serviço de decisão parado, as chamadas marcadas como “Negar” abaixo são negadas.');
  }
  if (f.mode === 'enforce' && has('allow', 'high')) {
    out.push('Com o serviço de decisão parado, há ações de alto risco que seguem sem aprovação.');
  }
  if (f.mode === 'enforce' && (['ask', 'deny'].includes(f.risk.injection.action) || f.risk.auto_lock.mode === 'enforce')) {
    out.push('O sinal de injeção pode errar: antes de reter, negar ou travar, deixe em Auditar e veja as chamadas marcadas.');
  }
  return out;
}

export interface RulePatch {
  label?: string;
  decision?: Decision;
  match?: Partial<Record<FormMatch, string>>;
  approval?: { ttl_s: number; four_eyes: boolean } | null;
  expiresAt?: string | null;
}

/** Muda só o que o patch traz. Campo vazio sai do documento (o agente recusa texto vazio). */
export function patchRule(doc: Doc, index: number, patch: RulePatch): Doc {
  return withGov(doc, (g) => ({
    ...g,
    rules: rulesOf(g).map((r, i) => {
      if (i !== index) return r;
      const next: Doc = { ...r };
      const put = (target: Doc, key: string, value: unknown) => {
        if (value === undefined || value === null || value === '') delete target[key];
        else target[key] = value;
      };
      if (patch.label !== undefined) put(next, 'label', patch.label);
      if (patch.decision !== undefined) {
        next.decision = patch.decision;
        // aprovação só existe em regra que pede aprovação: fora dela o agente recusa o documento
        if (patch.decision !== 'ask') delete next.approval;
      }
      if (patch.match) {
        const match: Doc = { ...obj(r.match) };
        for (const [k, v] of Object.entries(patch.match)) put(match, k, v.trim());
        next.match = match;
      }
      if (patch.approval !== undefined) put(next, 'approval', patch.approval && { ...obj(r.approval), ...patch.approval });
      if (patch.expiresAt !== undefined) put(next, 'expires_at', patch.expiresAt);
      return next;
    }),
  }));
}

export function addRule(doc: Doc): Doc {
  return withGov(doc, (g) => {
    const rules = rulesOf(g);
    const ids = new Set(rules.map((r) => r.id));
    let n = rules.length + 1;
    while (ids.has(`regra-${n}`)) n += 1;
    return { ...g, rules: [...rules, { id: `regra-${n}`, decision: 'ask', match: {} }] };
  });
}

export const removeRule = (doc: Doc, index: number) => withGov(doc, (g) => ({ ...g, rules: rulesOf(g).filter((_, i) => i !== index) }));

/** O que impede a regra de valer, em palavras; o servidor valida o resto. */
export function ruleProblem(r: RuleForm): string | null {
  if (!r.match.server && !r.match.tool && !r.match.action && !r.otherMatch.length) return 'Diga a que a regra se aplica: servidor, ferramenta ou classe de ação.';
  if (!r.match.server && r.otherMatch.some(([k]) => k === 'server_version')) return 'Esta regra fixa a versão do servidor: ela precisa do servidor.';
  if (r.exception && (r.decision === 'ask' || r.decision === 'deny')) return 'Uma exceção só pode permitir ou auditar.';
  if (r.exception && !r.expiresAt) return 'Uma exceção precisa de validade.';
  return null;
}

/** `AAAA-MM-DDTHH:MM:SSZ`, o único formato que o agente aceita. */
export function toPolicyUtc(local: string): string | null {
  if (!local) return null;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? null : `${d.toISOString().slice(0, 19)}Z`;
}

/** Uma revisão que ainda não foi usada: a data de hoje e o próximo número livre. */
export function nextRev(used: string[], now = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const day = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
  let n = 1;
  while (used.includes(`${day}.${n}`)) n += 1;
  return `${day}.${n}`;
}

const same = (a: unknown, b: unknown): boolean => {
  if (Object.is(a, b)) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((v, i) => same(v, b[i]));
  if (isObj(a) && isObj(b)) {
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every((k) => Object.hasOwn(b, k) && same(a[k], b[k]));
  }
  return false;
};

export interface Change {
  text: string;
  /** Passa a interromper ou a deixar seguir mais do que antes: merece destaque antes de salvar. */
  weight?: 'restrict' | 'relax';
}

const RANK: Record<string, number> = { off: 0, allow: 0, audit: 1, ask: 2, enforce: 2, deny: 3 };
const weigh = (from: unknown, to: unknown): Change['weight'] => {
  const d = (RANK[String(to)] ?? 0) - (RANK[String(from)] ?? 0);
  return d > 0 ? 'restrict' : d < 0 ? 'relax' : undefined;
};

/** O que muda de uma revisão para o rascunho, em frases; a `rev` não conta como mudança. */
export function describeChanges(
  before: Doc | null,
  after: Doc,
  words: { mode: Record<string, string>; decision: Record<string, string>; channel: Record<string, string>; risk: Record<string, string>; rule: (r: RuleForm, form: PolicyForm) => string },
): Change[] {
  // JSON válido com a estrutura errada: diz o que está errado, em vez de quebrar ao ler as regras
  const problem = formProblem(after);
  if (problem) return [{ text: `Documento fora do formato esperado: ${problem}` }];
  if (!before) return [{ text: 'Primeira política salva nesta organização' }];
  const out: Change[] = [];
  const [a, b] = [readForm(before), readForm(after)];
  if (!a && b) out.push({ text: 'Passa a ter regras de ferramenta', weight: 'restrict' });
  if (a && !b) out.push({ text: 'Deixa de ter regras de ferramenta', weight: 'relax' });
  if (a && b) {
    if (a.mode !== b.mode) out.push({ text: `Modo: ${words.mode[a.mode]} → ${words.mode[b.mode]}`, weight: weigh(a.mode, b.mode) });
    for (const ch of ['hook', 'mcp_gateway'] as const) {
      if (a.unknown[ch] !== b.unknown[ch]) {
        out.push({ text: `Sem regra (${words.channel[ch]}): ${words.decision[a.unknown[ch]]} → ${words.decision[b.unknown[ch]]}`, weight: weigh(a.unknown[ch], b.unknown[ch]) });
      }
    }
    for (const c of HOOK_CLIENTS) {
      if (a.hooks[c.id] !== b.hooks[c.id]) out.push({ text: `Gancho no ${c.name}: ${b.hooks[c.id] ? 'passa a ser instalado' : 'deixa de ser instalado'}`, weight: b.hooks[c.id] ? 'restrict' : 'relax' });
    }
    for (const ch of ['hook', 'mcp_gateway'] as const) {
      for (const risk of ['low', 'high'] as const) {
        const [x, y] = [a.contingency[ch][risk], b.contingency[ch][risk]];
        if (x !== y) out.push({ text: `Serviço parado (${words.channel[ch]}, ${words.risk[risk]}): ${words.decision[x]} → ${words.decision[y]}`, weight: weigh(x, y) });
      }
    }
    for (const c of HOOK_CLIENTS) {
      if (a.forbidBypass[c.id] !== b.forbidBypass[c.id]) {
        out.push({ text: `Modo sem permissões no ${c.name}: ${b.forbidBypass[c.id] ? 'passa a ser proibido' : 'deixa de ser proibido'}`, weight: b.forbidBypass[c.id] ? 'restrict' : 'relax' });
      }
    }
    for (const k of ['injection', 'tool_change'] as const) {
      const [x, y] = [a.risk[k].action, b.risk[k].action];
      if (x !== y) out.push({ text: `${RISK_TITLE[k]}: ${RISK_ACTION_LABEL[x]} → ${RISK_ACTION_LABEL[y]}`, weight: weigh(x, y) });
    }
    if (a.risk.auto_lock.mode !== b.risk.auto_lock.mode) {
      const [x, y] = [a.risk.auto_lock.mode, b.risk.auto_lock.mode];
      out.push({ text: `${RISK_TITLE.auto_lock}: ${AUTO_LOCK_LABEL[x]} → ${AUTO_LOCK_LABEL[y]}`, weight: weigh(x, y) });
    }
    // o prazo do sinal também conta para a trava, mesmo sem a elevação
    const watching = b.risk.injection.action !== 'off' || b.risk.auto_lock.mode !== 'off';
    if (a.risk.injection.window_s !== b.risk.injection.window_s && watching) out.push({ text: `${RISK_TITLE.injection}: vale por ${duration(b.risk.injection.window_s)}` });
    if (a.risk.auto_lock.ttl_s !== b.risk.auto_lock.ttl_s && b.risk.auto_lock.mode !== 'off') out.push({ text: `${RISK_TITLE.auto_lock}: dura ${duration(b.risk.auto_lock.ttl_s)}` });
    const raw = (d: Doc) => new Map(rulesOf(obj(d.governance)).map((r) => [String(r.id), r]));
    const [ra, rb] = [raw(before), raw(after)];
    for (const r of b.rules) {
      const old = a.rules.find((x) => x.id === r.id);
      if (!old) out.push({ text: `Regra nova: ${words.rule(r, b)}`, weight: weigh('allow', r.decision) });
      else if (!same(ra.get(r.id), rb.get(r.id))) out.push({ text: `Regra ${r.label || r.id}: ${words.rule(r, b)}`, weight: weigh(old.decision, r.decision) });
    }
    for (const r of a.rules) if (!rb.has(r.id)) out.push({ text: `Regra removida: ${words.rule(r, a)}`, weight: weigh(r.decision, 'allow') });
    const ga = obj(before.governance);
    const gb = obj(after.governance);
    // o que o formulário mostra já saiu em frase; o resto dessas chaves só muda no JSON
    const hidden = (g: Doc, k: string): unknown => {
      if (k === 'managed_config') {
        const m = obj(g[k]);
        return Object.fromEntries(Object.entries(m).map(([c, v]) => [c, isObj(v) && HOOK_CLIENTS.some((x) => x.id === c) ? { ...v, hook: undefined, forbid_bypass: undefined } : v]).filter(([, v]) => !isObj(v) || Object.values(v).some((x) => x !== undefined)));
      }
      return g[k];
    };
    for (const k of new Set([...Object.keys(ga), ...Object.keys(gb)])) {
      if (['mode', 'unknown', 'rules', 'contingency', 'risk'].includes(k)) continue;
      if (!same(hidden(ga, k) ?? {}, hidden(gb, k) ?? {})) out.push({ text: `Mudou no JSON: governance.${k}` });
    }
  }
  for (const k of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (k === 'rev' || k === 'governance') continue;
    if (!same(before[k], after[k])) out.push({ text: `Mudou no JSON: ${k}` });
  }
  return out;
}
