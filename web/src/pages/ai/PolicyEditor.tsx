import { useState } from 'react';
import { govApi, type Decision, type GovMode, type PolicyPage, type Validation } from '../../api/aiGovernance';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { DateTimeInput } from '../../components/DateTimeInput';
import { JsonEditor, parseJsonObject } from '../../components/JsonEditor';
import { NavigationGuard } from '../../components/NavigationGuard';
import { roleHint } from '../../components/RoleGate';
import { Badge, Button, Card, Field, InlineError, Mono, Segmented, Time } from '../../components/ui';
import { formatNumber, isoToLocalInput, plural } from '../../lib/format';
import { ACTION_CLASS_LABEL, AUTO_LOCK_LABEL, CHANNEL_LABEL, DECISION_LABEL, MODE_LABEL, MODE_NOTE, RISK_ACTION_LABEL, RISK_LABEL, RISK_TITLE, duration } from './governanceLabels';
import {
  ACTIONS,
  DECISIONS,
  HOOK_CLIENTS,
  RISK_ACTIONS,
  addRule,
  describeChanges,
  formProblem,
  nextRev,
  patchRule,
  policyWarnings,
  readForm,
  removeRule,
  ruleProblem,
  setContingency,
  setForbidBypass,
  setHook,
  setMode,
  setRisk,
  setUnknown,
  toPolicyUtc,
  type Change,
  type Doc,
  type Fallback,
  type PolicyForm,
  type RiskAction,
  type RuleForm,
} from './policyForm';

const TONE: Record<Decision, 'neutral' | 'info' | 'warning' | 'danger'> = { allow: 'neutral', audit: 'info', ask: 'warning', deny: 'danger' };

/** "ferramenta delete_branch no servidor github, ação destrutiva". */
function scopeText(r: RuleForm): string {
  return (
    [
      r.match.tool ? `ferramenta ${r.match.tool}` : null,
      r.match.server ? (r.match.server === 'builtin' ? 'ferramentas do próprio cliente' : `servidor ${r.match.server}`) : null,
      r.match.action ? `ação ${ACTION_CLASS_LABEL[r.match.action] ?? r.match.action}` : null,
      ...r.otherMatch.map(([k, v]) => `${k} ${typeof v === 'string' ? v : JSON.stringify(v)}`),
    ]
      .filter(Boolean)
      .join(', ') || 'nada ainda'
  );
}

const approversText = (a: PolicyForm['approval']) => `${a.four_eyes ? 'dois aprovadores' : 'um aprovador'}, vale ${duration(a.ttl_s)}`;

const WORDS = {
  mode: MODE_LABEL,
  decision: DECISION_LABEL,
  channel: CHANNEL_LABEL,
  risk: RISK_LABEL,
  rule: (r: RuleForm, form: PolicyForm) => `${DECISION_LABEL[r.decision].toLowerCase()} ${scopeText(r)}${r.decision === 'ask' ? ` (${approversText(r.approval ?? form.approval)})` : ''}`,
};

export function PolicyEditor({ page, text, setText, starter, onSaved }: { page: PolicyPage; text: string; setText: (t: string) => void; starter: Doc; onSaved: () => void }) {
  const auth = useAuth();
  const [view, setView] = useState<'form' | 'json'>('form');
  const [result, setResult] = useState<Validation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const cur = page.current;
  const parsed = parseJsonObject(text);
  const doc = 'value' in parsed ? parsed.value : null;
  const before = (cur?.document as Doc | undefined) ?? null;
  const changes = doc ? describeChanges(before, doc, WORDS) : [];
  const form = doc && !formProblem(doc) ? readForm(doc) : null;
  const badRule = form?.rules.find((r) => ruleProblem(r)) ?? null;
  const used = [...page.versions.map((v) => v.rev), ...(cur ? [cur.rev] : [])];
  // a revisão escrita no JSON vale se ainda não foi usada; senão, a próxima livre
  const rev = doc && typeof doc.rev === 'string' && doc.rev && ![...used, starter.rev].includes(doc.rev) ? doc.rev : nextRev(used);
  const edit = (next: Doc) => {
    setText(JSON.stringify(next, null, 2));
    setResult(null);
    setError(null);
  };
  const validate = async () => {
    if (!doc) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await govApi.validate(doc));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const blocked = !doc ? 'Corrija o JSON primeiro.' : badRule ? `Complete a regra ${badRule.label || badRule.id}.` : !changes.length ? 'Nada mudou.' : null;
  return (
    <Card
      title={cur ? 'Regras de ferramenta' : 'Primeira política'}
      subtitle={
        cur ? (
          <>
            Revisão vigente <Mono>{cur.rev}</Mono>, salva por {cur.created_by?.name ?? '—'} <Time value={cur.created_at} />
            {cur.comment ? ` · ${cur.comment}` : ''}
          </>
        ) : (
          'Nenhuma política salva. Este modelo só registra. Escolha abaixo em quais clientes instalar o gancho.'
        )
      }
      actions={
        <Segmented
          legend="Forma de editar"
          value={view}
          onChange={setView}
          options={[
            { value: 'form', label: 'Formulário' },
            { value: 'json', label: 'JSON avançado' },
          ]}
        />
      }
    >
      {view === 'json' ? (
        <>
          <p className="muted small">O mesmo documento do formulário, inteiro. Um campo a mais, um nome errado ou um limite estourado recusam tudo.</p>
          <JsonEditor label="Documento da política (JSON)" value={text} onChange={(t) => { setText(t); setResult(null); }} rows={22} />
        </>
      ) : !doc ? (
        <p className="state state-error" role="alert">
          O JSON tem um erro, e o formulário não consegue mostrá-lo. Corrija em “JSON avançado”.
        </p>
      ) : formProblem(doc) ? (
        <p className="state state-warning" role="status">
          O formulário não mostra este documento ({formProblem(doc)}). Edite em “JSON avançado”.
        </p>
      ) : form ? (
        <FormView
          form={form}
          doc={doc}
          edit={edit}
          views={cur?.governance?.rules ?? []}
          // só no Linux há gancho e gateway; o host sem a capacidade recebe a política sem estas opções
          withoutRisk={page.delivery.filter((d) => d.os !== 'windows' && d.announcement.ai_governance > 0 && !d.announcement.risk).length}
        />
      ) : (
        <div className="empty-state compact state-empty">
          <div className="state-body">
            Esta revisão só controla a execução de aplicativos: não decide sobre ferramentas de IA.{' '}
            <Button size="sm" onClick={() => edit({ ...doc, v: typeof doc.v === 'number' && doc.v >= 2 ? doc.v : 2, governance: starter.governance })}>
              Acrescentar regras de ferramenta
            </Button>
          </div>
        </div>
      )}
      <InlineError error={error} />
      {result ? (
        result.valid ? (
          <p className="state state-success" role="status">
            O documento é válido{result.governance ? `: ${MODE_LABEL[result.governance.mode].toLowerCase()}, ${plural(result.governance.rules, 'regra', 'regras')}` : ', sem regras de ferramenta'}, {formatNumber(result.bytes)} bytes.
          </p>
        ) : (
          <p className="state state-error" role="alert">
            Recusada em <Mono>{result.error.path}</Mono>: {result.error.message}
          </p>
        )
      ) : null}
      {changes.length ? (
        <section className="ai-policy-changes" aria-label="Mudanças ainda não salvas">
          <h3 className="ai-guard-title">{plural(changes.length, 'mudança ainda não salva', 'mudanças ainda não salvas')}</h3>
          <ChangeList changes={changes} />
        </section>
      ) : null}
      <div className="button-row ai-policy-actions">
        <Button onClick={validate} disabled={busy || !doc}>
          {busy ? 'Validando…' : 'Validar'}
        </Button>
        {before && changes.length ? (
          <Button variant="ghost" onClick={() => edit(before)}>
            Descartar mudanças
          </Button>
        ) : null}
        {auth.can('admin') ? (
          <ConfirmButton
            tone="primary"
            label="Revisar e salvar…"
            title="Salvar a política"
            confirmLabel="Salvar"
            disabled={blocked !== null}
            disabledReason={blocked ?? undefined}
            description={
              <>
                <p>
                  Vira a revisão <Mono>{rev}</Mono> e vai assinada aos hosts que a aceitam. As aprovações pendentes ficam presas à revisão anterior.
                </p>
                <ChangeList changes={changes} />
                {form?.mode === 'enforce' ? <p>No modo Aplicação, negar bloqueia e pedir aprovação para o agente de IA até alguém decidir.</p> : null}
              </>
            }
            reason={{ label: 'Comentário da revisão (opcional)', maxLength: 500 }}
            onConfirm={(comment) => govApi.savePolicy({ ...(doc ?? {}), rev }, comment)}
            onDone={onSaved}
          />
        ) : (
          <span className="muted small">{roleHint('admin', 'para salvar')}</span>
        )}
        {auth.can('admin') && blocked ? <span className="muted small">{blocked}</span> : null}
      </div>
      <NavigationGuard when={auth.can('admin') && !!before && changes.length > 0} title="Sair sem salvar a política?" leaveLabel="Sair sem salvar">
        <p>As mudanças da política ainda não foram salvas e serão perdidas.</p>
      </NavigationGuard>
    </Card>
  );
}

function ChangeList({ changes }: { changes: Change[] }) {
  return (
    <ul className="ai-guard-list">
      {changes.map((c) => (
        <li key={c.text}>
          {c.text}
          {c.weight ? <strong className="small"> · {c.weight === 'restrict' ? 'mais restritivo' : 'menos restritivo'}</strong> : null}
        </li>
      ))}
    </ul>
  );
}

type FormViewProps = {
  form: PolicyForm;
  doc: Doc;
  edit: (next: Doc) => void;
  views: { id: string; specificity: number; expired: boolean }[];
  withoutRisk: number;
};

function FormView({ form, doc, edit, views, withoutRisk }: FormViewProps) {
  const [open, setOpen] = useState<string | null>(null);
  const warnings = policyWarnings(form);
  return (
    <div className="ai-policy-form">
      <div>
        <Segmented<GovMode>
          showLegend
          legend="Modo"
          value={form.mode}
          onChange={(m) => edit(setMode(doc, m))}
          options={(['off', 'audit', 'enforce'] as const).map((m) => ({ value: m, label: MODE_LABEL[m] }))}
        />
        <p className="field-hint">{MODE_NOTE[form.mode]}</p>
      </div>
      {warnings.length ? (
        <div className="state state-warning" role="status">
          <ul className="ai-policy-warnings">
            {warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}
      <fieldset className="ai-policy-unknown">
        <legend>Instalar o gancho em</legend>
        {HOOK_CLIENTS.map((c) => (
          <label key={c.id} className="ai-policy-check">
            <input type="checkbox" checked={form.hooks[c.id]} onChange={(e) => edit(setHook(doc, c.id, e.target.checked))} />
            {c.name}
          </label>
        ))}
        <p className="field-hint">Só em hosts Linux. O gancho leva cada chamada de ferramenta do cliente a estas regras.</p>
      </fieldset>
      <fieldset className="ai-policy-unknown">
        <legend>Quando nenhuma regra se aplica</legend>
        {(['hook', 'mcp_gateway'] as const).map((ch) => (
          <label key={ch}>
            {CHANNEL_LABEL[ch]}
            <select value={form.unknown[ch]} onChange={(e) => edit(setUnknown(doc, ch, e.target.value as Decision))}>
              {DECISIONS.map((d) => (
                <option key={d} value={d}>
                  {DECISION_LABEL[d]}
                </option>
              ))}
            </select>
          </label>
        ))}
      </fieldset>
      <fieldset className="ai-policy-unknown ai-policy-pairs">
        <legend>Se o serviço de decisão do host parar</legend>
        {(['hook', 'mcp_gateway'] as const).flatMap((ch) =>
          (['low', 'high'] as const).map((risk) => (
            <label key={`${ch}-${risk}`}>
              {CHANNEL_LABEL[ch]}, {RISK_LABEL[risk]}
              <select value={form.contingency[ch][risk]} onChange={(e) => edit(setContingency(doc, ch, risk, e.target.value as Fallback))}>
                <option value="allow">{DECISION_LABEL.allow}</option>
                <option value="deny">{DECISION_LABEL.deny}</option>
              </select>
            </label>
          )),
        )}
        <p className="field-hint">Vale em qualquer modo. Travas e regras de negar ou de aprovação continuam valendo.</p>
      </fieldset>
      <RiskFields form={form} doc={doc} edit={edit} without={withoutRisk} />
      <section aria-labelledby="regras-ferramenta">
        <h3 id="regras-ferramenta" className="ai-guard-title">
          Regras
        </h3>
        <p className="muted small">Quando duas se aplicam, vale a mais específica; no empate, a mais restritiva. A ordem não importa.</p>
        {form.rules.length === 0 ? <p className="muted">Nenhuma regra: tudo segue o padrão acima.</p> : null}
        <ul className="ai-rules" aria-label="Regras de ferramenta">
          {form.rules.map((r) => {
            const key = `${r.index}:${r.id}`;
            const view = views.find((v) => v.id === r.id);
            const problem = ruleProblem(r);
            const expired = r.expiresAt !== null && Date.parse(r.expiresAt) < Date.now();
            const editing = open === key || (problem !== null && open === null);
            return (
              <li key={key} className="ai-rule">
                <div className="ai-rule-head">
                  <Badge tone={TONE[r.decision]}>{DECISION_LABEL[r.decision]}</Badge>
                  <div className="ai-rule-text">
                    <strong>{r.label || scopeText(r)}</strong>
                    <div className="cell-sub">
                      {[
                        r.label ? scopeText(r) : null,
                        r.decision === 'ask' ? approversText(r.approval ?? form.approval) + (r.approval ? '' : ' (padrão da política)') : null,
                        r.exception ? 'exceção' : null,
                        view ? `precedência ${formatNumber(view.specificity)}` : null,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                      {r.expiresAt ? (
                        <>
                          {' · '}
                          {expired ? 'venceu' : 'vale até'} <Time value={r.expiresAt} />
                        </>
                      ) : null}
                    </div>
                  </div>
                  <div className="button-row">
                    <Button size="sm" aria-expanded={editing} aria-label={`${editing ? 'Fechar' : 'Editar'} a regra ${r.id}`} onClick={() => setOpen(editing ? '' : key)}>
                      {editing ? 'Fechar' : 'Editar'}
                    </Button>
                    <Button size="sm" variant="ghost" aria-label={`Remover a regra ${r.id}`} onClick={() => edit(removeRule(doc, r.index))}>
                      Remover
                    </Button>
                  </div>
                </div>
                {editing ? <RuleFields r={r} form={form} doc={doc} edit={edit} problem={problem} /> : null}
              </li>
            );
          })}
        </ul>
        <Button
          size="sm"
          icon="plus"
          onClick={() => {
            const next = addRule(doc);
            const rules = readForm(next)!.rules;
            const last = rules[rules.length - 1];
            setOpen(`${last.index}:${last.id}`);
            edit(next);
          }}
        >
          Nova regra
        </Button>
      </section>
    </div>
  );
}

const TTLS = [300, 600, 900, 1800, 3600];

/** O que cada escolha faz com a chamada, na hora de escolher. */
const INJECTION_NOTE: Record<RiskAction, string> = {
  off: 'O sinal só aparece na sessão.',
  audit: 'As chamadas sensíveis que vierem depois são marcadas e seguem.',
  ask: 'As chamadas sensíveis que vierem depois esperam aprovação.',
  deny: 'As chamadas sensíveis que vierem depois são negadas.',
};
const TOOL_NOTE: Record<RiskAction, string> = {
  off: 'A mudança só invalida as aprovações antigas.',
  audit: 'As chamadas da ferramenta são marcadas e seguem, até alguém aprovar a nova definição.',
  ask: 'As chamadas da ferramenta esperam aprovação.',
  deny: 'As chamadas da ferramenta são negadas até alguém aprovar a nova definição.',
};
const LOCK_NOTE = {
  off: 'O agente nunca trava uma sessão sozinho.',
  audit: 'Depois de um sinal de injeção, registra quando travaria: chamada que toca credencial ou manda dado para fora.',
  enforce: 'Depois de um sinal de injeção, a chamada que toca credencial ou manda dado para fora é negada e a sessão para de usar ferramentas.',
} as const;

/** Reações a risco: só tornam a decisão mais restritiva, nunca menos. */
function RiskFields({ form, doc, edit, without }: { form: PolicyForm; doc: Doc; edit: (next: Doc) => void; without: number }) {
  const { injection, tool_change: change, auto_lock: lock } = form.risk;
  const used = injection.action !== 'off' || change.action !== 'off' || lock.mode !== 'off' || HOOK_CLIENTS.some((c) => form.forbidBypass[c.id]);
  const times = (v: number) => [...new Set([...TTLS, v])].sort((a, b) => a - b);
  return (
    <section aria-labelledby="reacoes-risco" className="ai-policy-risk">
      <h3 id="reacoes-risco" className="ai-guard-title">
        Risco
      </h3>
      <p className="muted small">Só torna a decisão das regras mais restritiva. Comece por Auditar: o sinal de injeção é uma estimativa.</p>
      <div className="ai-policy-risk-row">
        <Field label={RISK_TITLE.injection} hint={INJECTION_NOTE[injection.action]}>
          <select value={injection.action} onChange={(e) => edit(setRisk(doc, 'injection', { action: e.target.value as RiskAction }))}>
            {RISK_ACTIONS.map((a) => (
              <option key={a} value={a}>
                {RISK_ACTION_LABEL[a]}
              </option>
            ))}
          </select>
        </Field>
        {/* a trava também parte do sinal, mesmo sem a reação acima */}
        {injection.action !== 'off' || lock.mode !== 'off' ? (
          <Field label="O sinal vale por">
            <select value={injection.window_s} onChange={(e) => edit(setRisk(doc, 'injection', { window_s: Number(e.target.value) }))}>
              {times(injection.window_s).map((s) => (
                <option key={s} value={s}>
                  {duration(s)}
                </option>
              ))}
            </select>
          </Field>
        ) : null}
      </div>
      <div className="ai-policy-risk-row">
        <Field label={RISK_TITLE.auto_lock} hint={LOCK_NOTE[lock.mode]}>
          <select value={lock.mode} onChange={(e) => edit(setRisk(doc, 'auto_lock', { mode: e.target.value as GovMode }))}>
            {(['off', 'audit', 'enforce'] as const).map((m) => (
              <option key={m} value={m}>
                {AUTO_LOCK_LABEL[m]}
              </option>
            ))}
          </select>
        </Field>
        {lock.mode !== 'off' ? (
          <Field label="A trava dura">
            <select value={lock.ttl_s} onChange={(e) => edit(setRisk(doc, 'auto_lock', { ttl_s: Number(e.target.value) }))}>
              {times(lock.ttl_s).map((s) => (
                <option key={s} value={s}>
                  {duration(s)}
                </option>
              ))}
            </select>
          </Field>
        ) : null}
      </div>
      <div className="ai-policy-risk-row">
        <Field label={RISK_TITLE.tool_change} hint={TOOL_NOTE[change.action]}>
          <select value={change.action} onChange={(e) => edit(setRisk(doc, 'tool_change', { action: e.target.value as RiskAction }))}>
            {RISK_ACTIONS.map((a) => (
              <option key={a} value={a}>
                {RISK_ACTION_LABEL[a]}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <fieldset className="ai-policy-unknown">
        <legend>Proibir o modo que pula as permissões em</legend>
        {HOOK_CLIENTS.map((c) => (
          <label key={c.id} className="ai-policy-check">
            <input type="checkbox" checked={form.forbidBypass[c.id]} onChange={(e) => edit(setForbidBypass(doc, c.id, e.target.checked))} />
            {c.name}
          </label>
        ))}
        <p className="field-hint">Muda a configuração do cliente no host: quem usa esse modo hoje deixa de conseguir.</p>
      </fieldset>
      {used && without ? (
        <p className="state state-warning" role="status">
          {plural(without, 'host tem um agente que não aplica', 'hosts têm um agente que não aplica')} estas opções: {without === 1 ? 'ele recebe' : 'eles recebem'} a política sem elas. Atualize o agente.
        </p>
      ) : null}
    </section>
  );
}

function RuleFields({ r, form, doc, edit, problem }: { r: RuleForm; form: PolicyForm; doc: Doc; edit: (next: Doc) => void; problem: string | null }) {
  const patch = (p: Parameters<typeof patchRule>[2]) => edit(patchRule(doc, r.index, p));
  const approval = r.approval ?? form.approval;
  const ttls = [...new Set([...TTLS, approval.ttl_s])].sort((a, b) => a - b);
  return (
    <div className="ai-rule-fields">
      <div className="ai-sim-grid">
        <Field label="Servidor MCP" hint="Vazio vale para todos; “builtin” são as ferramentas do próprio cliente.">
          <input className="mono" value={r.match.server} maxLength={64} onChange={(e) => patch({ match: { server: e.target.value } })} />
        </Field>
        <Field label="Ferramenta" hint="Vazio vale para todas.">
          <input className="mono" value={r.match.tool} maxLength={128} onChange={(e) => patch({ match: { tool: e.target.value } })} />
        </Field>
        <Field label="Classe de ação">
          <select value={r.match.action} onChange={(e) => patch({ match: { action: e.target.value } })}>
            <option value="">Qualquer</option>
            {ACTIONS.map((a) => (
              <option key={a} value={a}>
                {ACTION_CLASS_LABEL[a]}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Decisão">
          <select value={r.decision} onChange={(e) => patch({ decision: e.target.value as Decision })}>
            {DECISIONS.filter((d) => !r.exception || d === 'allow' || d === 'audit' || d === r.decision).map((d) => (
              <option key={d} value={d}>
                {DECISION_LABEL[d]}
              </option>
            ))}
          </select>
        </Field>
        {r.decision === 'ask' ? (
          <>
            <Field label="Aprovadores">
              <select
                value={r.approval ? (r.approval.four_eyes ? '2' : '1') : ''}
                onChange={(e) => patch({ approval: e.target.value ? { ttl_s: approval.ttl_s, four_eyes: e.target.value === '2' } : null })}
              >
                <option value="">Padrão da política ({form.approval.four_eyes ? 'dois' : 'um'})</option>
                <option value="1">Um</option>
                <option value="2">Dois, pessoas diferentes</option>
              </select>
            </Field>
            <Field label="A aprovação vale" hint={r.approval ? undefined : 'O padrão da política.'}>
              <select value={approval.ttl_s} disabled={!r.approval} onChange={(e) => patch({ approval: { ttl_s: Number(e.target.value), four_eyes: approval.four_eyes } })}>
                {ttls.map((s) => (
                  <option key={s} value={s}>
                    {duration(s)}
                  </option>
                ))}
              </select>
            </Field>
          </>
        ) : null}
        <Field label="Validade da regra" hint="Vazio não vence.">
          <DateTimeInput value={isoToLocalInput(r.expiresAt)} onChange={(v) => patch({ expiresAt: toPolicyUtc(v) })} />
        </Field>
        <Field label="Nome (opcional)">
          <input value={r.label} maxLength={256} onChange={(e) => patch({ label: e.target.value })} />
        </Field>
      </div>
      {r.otherMatch.length || r.exception ? (
        <p className="muted small">
          Só no JSON avançado: {[...r.otherMatch.map(([k]) => k), r.exception ? 'exceção (responsável e justificativa)' : null].filter(Boolean).join(', ')}. O formulário mantém como está.
        </p>
      ) : null}
      {problem ? (
        <p className="inline-error" role="status">
          {problem}
        </p>
      ) : null}
    </div>
  );
}
