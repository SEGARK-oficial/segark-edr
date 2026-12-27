import { describe, expect, it } from 'vitest';
import { addRule, describeChanges, formProblem, nextRev, patchRule, policyWarnings, readForm, removeRule, ruleProblem, setContingency, setForbidBypass, setHook, setMode, setRisk, setUnknown, toPolicyUtc, type Doc } from './policyForm';

/** Documento fictício com tudo o que o formulário não mostra, inclusive campos que ele nem conhece. */
const full = (): Doc => ({
  v: 3,
  rev: '2026-12-20.1',
  mode: 'enforce',
  defaults: { ai_agent: 'monitor' },
  groups: { dev: 'allow' },
  rules: [{ id: 'exec-1', action: 'block', match: { path: '/opt/ficticio' } }],
  notify_user: true,
  message: 'Fale com a segurança (fictício)',
  exec_trust: { profile: 'standard', campo_novo: [1, { a: null }] },
  conversation_capture_groups: [{ id: 'g', group: 'x', mode: 'off' }],
  governance: {
    mode: 'enforce',
    unknown: { hook: 'audit', mcp_gateway: 'deny' },
    contingency: { hook: { low: 'allow', high: 'deny' }, mcp_gateway: { low: 'deny', high: 'deny' } },
    hold_s: 110,
    approval: { ttl_s: 900, four_eyes: true },
    managed_config: { futuro: 'x' },
    servers: [{ id: 'repo', versions: ['1.0'], trust_annotations: false }],
    tools: [{ server: 'repo', tool: 't', action: 'write', resource_arg: '/a' }],
    conversation_capture: { mode: 'full', exclusions: [] },
    rules: [
      { id: 'r1', decision: 'ask', label: 'Apagar', match: { server: 'repo', action: 'destructive', channel: 'hook', args: { force: true } }, approval: { ttl_s: 600, four_eyes: true, campo_novo: 1 }, campo_novo: { z: [] } },
      { id: 'r2', decision: 'audit', match: { tool_identity: 'sha256:ab' }, expires_at: '2027-01-01T00:00:00Z', exception: { owner: 'ana', justification: 'teste fictício' } },
    ],
  },
});
const gov = (d: Doc) => d.governance as Doc & { rules: Doc[] };
const words = { mode: { enforce: 'Aplicação', audit: 'Auditoria' }, decision: { allow: 'permitir', ask: 'pedir', deny: 'negar', audit: 'auditar' }, channel: { hook: 'gancho', mcp_gateway: 'gateway' }, risk: { low: 'leitura', high: 'demais' }, rule: (r: { id: string }) => r.id };

describe('formulário da política: ida e volta', () => {
  it('writing back what is already there gives the same document, unknown fields included', () => {
    const doc = full();
    const f = readForm(doc)!;
    let out = setMode(doc, f.mode);
    out = setUnknown(out, 'hook', f.unknown.hook);
    out = setUnknown(out, 'mcp_gateway', f.unknown.mcp_gateway);
    for (const r of f.rules) {
      out = patchRule(out, r.index, { label: r.label, decision: r.decision, match: r.match, approval: r.approval, expiresAt: r.expiresAt });
    }
    expect(out).toEqual(full());
    expect(JSON.parse(JSON.stringify(out, null, 2))).toEqual(full());
    expect(describeChanges(full(), out, words)).toEqual([]);
    // e o original não foi tocado
    expect(doc).toEqual(full());
  });

  it('a change touches only its own field', () => {
    const doc = full();
    const out = patchRule(doc, 0, { match: { action: 'write', tool: ' push ' } });
    const want = full();
    gov(want).rules[0].match = { server: 'repo', action: 'write', channel: 'hook', args: { force: true }, tool: 'push' };
    expect(out).toEqual(want);
    // a aprovação muda os dois campos dela e guarda o que não conhece
    expect(gov(patchRule(doc, 0, { approval: { ttl_s: 300, four_eyes: false } })).rules[0].approval).toEqual({ ttl_s: 300, four_eyes: false, campo_novo: 1 });
  });

  it('keeps the document acceptable: no empty text, no approval outside "ask", no repeated id', () => {
    const doc = full();
    const denied = gov(patchRule(doc, 0, { decision: 'deny', label: '', match: { server: '' } })).rules[0];
    expect(denied).toEqual({ id: 'r1', decision: 'deny', match: { action: 'destructive', channel: 'hook', args: { force: true } }, campo_novo: { z: [] } });
    const ids = gov(addRule(addRule({ ...doc, governance: { ...gov(doc), rules: [{ id: 'regra-2', decision: 'deny', match: { tool: 'x' } }] } }))).rules.map((r) => r.id);
    expect(new Set(ids).size).toBe(3);
    expect(gov(removeRule(doc, 0)).rules.map((r) => r.id)).toEqual(['r2']);
  });

  it('names each change, what tightens and what loosens, and what only the JSON can change', () => {
    let out = setMode(full(), 'audit');
    out = patchRule(out, 0, { decision: 'deny' });
    out = removeRule(out, 1);
    out = { ...out, message: 'outra', governance: { ...gov(out), hold_s: 60 } };
    expect(describeChanges(full(), out, words)).toEqual([
      { text: 'Modo: Aplicação → Auditoria', weight: 'relax' },
      { text: 'Regra Apagar: r1', weight: 'restrict' },
      { text: 'Regra removida: r2', weight: 'relax' },
      { text: 'Mudou no JSON: governance.hold_s' },
      { text: 'Mudou no JSON: message' },
    ]);
  });

  it('says why a rule is incomplete, and refuses to show what it cannot represent', () => {
    const rules = readForm(addRule(full()))!.rules;
    expect(ruleProblem(rules[0])).toBeNull();
    expect(ruleProblem(rules[2])).toMatch(/Diga a que a regra se aplica/);
    expect(ruleProblem({ ...rules[1], expiresAt: null })).toMatch(/precisa de validade/);
    expect(ruleProblem({ ...rules[1], decision: 'deny' })).toMatch(/só pode permitir ou auditar/);
    expect(formProblem(full())).toBeNull();
    expect(formProblem({ governance: { rules: [{ id: 'a', decision: 'deny', match: { tool: ['x'] } }] } })).toMatch(/match\.tool/);
    expect(formProblem({ governance: [] })).toBeTruthy();
    expect(readForm({ v: 1 })).toBeNull();
  });

  it('writes the only date format the agent takes, and a revision not used yet', () => {
    expect(toPolicyUtc('2027-01-02T03:04')).toMatch(/^2027-01-0[123]T\d\d:04:00Z$/);
    expect(toPolicyUtc('')).toBeNull();
    const day = new Date(2026, 11, 22);
    expect(nextRev(['2026-12-22.1', '2026-12-22.2', 'x'], day)).toBe('2026-12-22.3');
    expect(nextRev([], day)).toBe('2026-12-22.1');
  });
});

describe('gancho e contingência no formulário', () => {
  it('turning a hook on keeps the other client options and is named in the changes', () => {
    const doc = full();
    gov(doc).managed_config = { claude_code: { allow_managed_hooks_only: true }, futuro: 'x' };
    const out = setHook(doc, 'claude_code', true);
    expect(gov(out).managed_config).toEqual({ claude_code: { allow_managed_hooks_only: true, hook: true }, futuro: 'x' });
    expect(readForm(out)!.hooks).toEqual({ claude_code: true, codex: false });
    expect(describeChanges(doc, out, words)).toEqual([{ text: 'Gancho no Claude Code: passa a ser instalado', weight: 'restrict' }]);
    // o que o formulário não mostra dentro do cliente continua aparecendo como mudança do JSON
    const json = { ...out, governance: { ...gov(out), managed_config: { claude_code: { hook: true }, futuro: 'x' } } };
    expect(describeChanges(out, json, words)).toEqual([{ text: 'Mudou no JSON: governance.managed_config' }]);
  });

  it('an explicit "off" hook is the same as an absent one', () => {
    const doc = full();
    delete gov(doc).managed_config;
    expect(describeChanges(doc, setHook(doc, 'codex', false), words)).toEqual([]);
  });

  it('names a contingency change and what it does to safety', () => {
    const out = setContingency(full(), 'hook', 'high', 'allow');
    expect(gov(out).contingency).toEqual({ hook: { low: 'allow', high: 'allow' }, mcp_gateway: { low: 'deny', high: 'deny' } });
    expect(describeChanges(full(), out, words)).toEqual([{ text: 'Serviço parado (gancho, demais): negar → permitir', weight: 'relax' }]);
  });

  it('warns when audit can still deny, when enforcement can leak and when nothing is mediated', () => {
    const f = (d: Doc) => policyWarnings(readForm(d)!);
    expect(f(setMode(full(), 'off'))).toEqual([]);
    expect(f(setMode(full(), 'audit')).join(' ')).toMatch(/Nenhum cliente.*Mesmo em Auditoria/);
    const hooked = setHook(full(), 'codex', true);
    expect(f(hooked)).toEqual([]);
    expect(f(setContingency(hooked, 'hook', 'high', 'allow')).join(' ')).toMatch(/alto risco que seguem/);
  });
});

describe('risco no formulário', () => {
  it('turning everything back off leaves the document as it was', () => {
    let doc = setRisk(full(), 'injection', { action: 'audit' });
    doc = setRisk(doc, 'auto_lock', { ttl_s: 600 });
    expect(gov(doc).risk).toEqual({ injection: { action: 'audit' }, auto_lock: { mode: 'off', ttl_s: 600 } });
    expect(setRisk(doc, 'injection', { action: 'off' })).toEqual(full());
    const forbid = setForbidBypass(full(), 'codex', true);
    expect(gov(forbid).managed_config).toEqual({ futuro: 'x', codex: { forbid_bypass: true } });
    expect(gov(setForbidBypass(forbid, 'codex', false)).managed_config).toEqual({ futuro: 'x', codex: {} });
  });

  it('names each change with its weight', () => {
    let doc = setRisk(full(), 'injection', { action: 'deny', window_s: 600 });
    doc = setRisk(doc, 'auto_lock', { mode: 'enforce' });
    doc = setForbidBypass(doc, 'claude_code', true);
    expect(describeChanges(full(), doc, words)).toEqual([
      { text: 'Modo sem permissões no Claude Code: passa a ser proibido', weight: 'restrict' },
      { text: 'Texto com sinal de injeção: Desligado → Negar', weight: 'restrict' },
      { text: 'Trava automática da sessão: Desligada → Travar', weight: 'restrict' },
      { text: 'Texto com sinal de injeção: vale por 10 min' },
    ]);
    expect(describeChanges(doc, full(), words)[1].weight).toBe('relax');
  });

  it('warns about reacting before auditing', () => {
    const warns = (d: Doc) => policyWarnings(readForm(d)!).join(' ');
    const deny = setRisk(full(), 'injection', { action: 'deny' });
    expect(warns(deny)).toMatch(/deixe em Auditar/);
    expect(warns(setRisk(full(), 'auto_lock', { mode: 'enforce' }))).toMatch(/deixe em Auditar/);
    expect(warns(setMode(deny, 'audit'))).not.toMatch(/deixe em Auditar/);
    expect(warns(setRisk(full(), 'injection', { action: 'audit' }))).not.toMatch(/deixe em Auditar/);
  });
});
