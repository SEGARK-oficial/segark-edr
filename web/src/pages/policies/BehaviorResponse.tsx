/** "Resposta automática": the behavioural engine's response latch, dry-run, ceiling per minute and per-rule
 * permission (policy v3), with the prevention risk spelled out, a typed confirmation for every risky change and the
 * second administrator when the tenant requires one (the server marks the change risky: `types.risky_changes`).
 * Below, each device's response gate as its last status reports it. Saving creates a version from the published
 * content; publishing is a second, confirmed step. */
import { useMemo, useState } from 'react';
import {
  behaviorPolicyApi,
  type BehaviorSection,
  type ResponseAction,
  type ResponseDevice,
  type ResponseLatch,
  type ResponseStatus,
} from '../../api/behaviorPolicy';
import { policiesApi, type PolicyContent, type PolicyDetail, type PolicyVersion } from '../../api/policies';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Badge, Card, Field, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { REFUSAL_LABEL } from '../devices/DeviceBehaviorCard';
import { clone } from './content';

export const RISK_PHRASE = 'ACEITO O RISCO';
const ACTION_LABEL: Record<ResponseAction, string> = {
  kill_process: 'Encerrar o processo (kill_process)',
  contain_ai_instance: 'Encerrar o agente de IA que disparou a regra',
};
const SAFE_LATCH: ResponseLatch = { enabled: false, dry_run: true, max_per_min: 5 };

type Permissions = Record<string, ResponseAction[]>;

function sectionOf(content: PolicyContent | undefined): BehaviorSection {
  const s = content?.behavior;
  return s && typeof s === 'object' ? (s as BehaviorSection) : {};
}

function latchOf(section: BehaviorSection): ResponseLatch {
  return { ...SAFE_LATCH, ...(section.response ?? {}) };
}

function permissionsOf(section: BehaviorSection): Permissions {
  const out: Permissions = {};
  for (const [rule, o] of Object.entries(section.rules ?? {})) {
    if (o.mode === 'alert' && o.response?.length) out[rule] = [...o.response];
  }
  return out;
}

/** The same rules as the server's `types._behavior_risky` for what this tab edits: the latch on, the dry-run left, an
 * action permitted (raising a rule to alert, risky there too, is only the promotion's). */
export function riskyResponseChanges(
  before: ResponseLatch,
  after: ResponseLatch,
  permittedBefore: Permissions,
  permittedAfter: Permissions,
  versions: Record<string, number>,
): string[] {
  const out: string[] = [];
  if (after.enabled && !before.enabled) out.push('Ligar a trava global da resposta automática');
  if (!after.dry_run && before.dry_run) out.push('Sair do dry-run (a ação passa a valer de verdade)');
  for (const [rule, actions] of Object.entries(permittedAfter)) {
    const added = actions.filter((a) => !(permittedBefore[rule] ?? []).includes(a));
    if (added.length) out.push(`Permitir ${added.join(', ')} à regra ${rule} v${versions[rule]}`);
  }
  return out;
}

/** The device's own report decides what it says about the dry-run: Windows reads the policy and only simulates. */
function gate(d: ResponseDevice, policyDryRun: boolean): string {
  if (!d.receives_response) return `Não recebe a resposta (o agente lê até a v${d.policy_version_sent})`;
  if (!d.reports_gate) return 'O agente ainda não informou o portão de resposta';
  const e = d.engine;
  return [
    e.responseLatch === 'on' ? 'Trava ligada' : 'Trava desligada',
    e.responseDryRun === 'false'
      ? 'fora do dry-run'
      : e.responseDryRun === 'true'
        ? `dry-run${policyDryRun ? '' : ' (a política pede execução, mas este dispositivo só simula)'}`
        : 'dry-run não informado',
    e.responseBreaker === 'open' ? 'disjuntor ABERTO' : 'disjuntor fechado',
  ].join(' · ');
}

function refusals(map: Record<string, number>): string {
  const entries = Object.entries(map);
  return entries.length ? entries.map(([code, n]) => `${REFUSAL_LABEL[code] ?? code}: ${formatNumber(n)}`).join(' · ') : '—';
}

const n = (v?: string) => (v === undefined ? '—' : formatNumber(Number(v)));

export function BehaviorResponse({
  policy,
  readOnly,
  secondApproval,
  onChange,
}: {
  policy: PolicyDetail;
  readOnly: boolean;
  secondApproval: boolean;
  onChange: () => void;
}) {
  const auth = useAuth();
  const canSee = auth.can('analyst');
  const status = useAsync((signal) => behaviorPolicyApi.responseStatus(policy.id, signal), [policy.id, policy.published_version], {
    enabled: canSee,
  });
  const published = policy.versions.find((v) => v.version === policy.published_version);
  return (
    <div className="stack">
      <RiskNotice />
      {published ? (
        <ResponseForm
          key={published.version}
          policy={policy}
          published={published}
          containRules={status.data?.contain_rules ?? []}
          readOnly={readOnly}
          secondApproval={secondApproval}
          onChange={() => {
            onChange();
            status.reload();
          }}
        />
      ) : (
        <p className="state state-info">Publique uma versão desta política antes de configurar a resposta.</p>
      )}
      {canSee ? (
        <Loadable state={status} skeleton="table">
          {(s) => <DevicesCard status={s} />}
        </Loadable>
      ) : null}
    </div>
  );
}

function RiskNotice() {
  return (
    <div className="state state-error" role="note" aria-label="Risco da resposta automática">
      <strong>Aceite de prevenção: leia antes de ligar.</strong>
      <ul>
        <li>
          Com a trava ligada e fora do dry-run, o agente pode <strong>encerrar um processo automaticamente</strong> quando
          uma regra em alerta e com permissão dispara, inclusive um processo <strong>legítimo</strong> (falso positivo).
        </li>
        <li>
          Ligue primeiro em <strong>dry-run</strong>: o agente só registra o que faria (contadores “em dry-run” abaixo).
          Acompanhe as propostas e as recusas por alguns dias antes de sair do dry-run.
        </li>
        <li>
          <strong>Encerrar o processo</strong> ainda não tem executor: fora do dry-run o agente recusa com o motivo{' '}
          <Mono>no_executor</Mono>.
        </li>
        <li>
          <strong>Encerrar o agente de IA</strong> age de verdade no Linux: fecha o agente (Claude Code, Codex…) e o que ele
          abriu, e a pessoa perde a sessão. Exige também o aceite de prevenção na política do host. No Windows só simula.
        </li>
        <li>
          A permissão vale para uma regra numa versão: uma versão nova da
          regra perde a promoção e a permissão.
        </li>
      </ul>
    </div>
  );
}

function ResponseForm({
  policy,
  published,
  containRules,
  readOnly,
  secondApproval,
  onChange,
}: {
  policy: PolicyDetail;
  published: PolicyVersion;
  containRules: string[];
  readOnly: boolean;
  secondApproval: boolean;
  onChange: () => void;
}) {
  const notify = useNotify();
  const section = sectionOf(published.content);
  const before = latchOf(section);
  const permittedBefore = permissionsOf(section);
  const promoted = useMemo(
    () =>
      Object.fromEntries(
        Object.entries(section.rules ?? {})
          .filter(([, o]) => o.mode === 'alert')
          .map(([rule, o]) => [rule, o.version]),
      ) as Record<string, number>,
    [section.rules],
  );
  const [latch, setLatch] = useState<ResponseLatch>(before);
  const [permitted, setPermitted] = useState<Permissions>(permittedBefore);
  const [note, setNote] = useState('');
  const [created, setCreated] = useState<PolicyVersion | null>(null);

  const risky = riskyResponseChanges(before, latch, permittedBefore, permitted, promoted);
  const changed =
    JSON.stringify(latch) !== JSON.stringify(before) || JSON.stringify(permitted) !== JSON.stringify(permittedBefore);
  const capOk = Number.isInteger(latch.max_per_min) && latch.max_per_min >= 1 && latch.max_per_min <= 60;

  // containing an instance only makes sense for a sequence of the instance; one already permitted can be taken back
  const offered = (rule: string): ResponseAction[] =>
    containRules.includes(rule) || permittedBefore[rule]?.includes('contain_ai_instance') ? ['kill_process', 'contain_ai_instance'] : ['kill_process'];
  const containing = Object.entries(permitted).some(([, actions]) => actions.includes('contain_ai_instance'));

  const toggleAction = (rule: string, action: ResponseAction) => {
    setPermitted((prev) => {
      const actions = prev[rule] ?? [];
      const next = actions.includes(action) ? actions.filter((a) => a !== action) : [...actions, action];
      const out = { ...prev };
      if (next.length) out[rule] = next;
      else delete out[rule];
      return out;
    });
  };

  const content = (): PolicyContent => {
    const out = clone(published.content);
    const s = clone(section);
    const rules = { ...(s.rules ?? {}) };
    for (const [rule, o] of Object.entries(rules)) {
      const actions = o.mode === 'alert' ? permitted[rule] : undefined;
      const { response: _drop, ...rest } = o;
      rules[rule] = actions?.length ? { ...rest, response: actions } : rest;
    }
    s.rules = rules;
    s.response = latch;
    out.behavior = s;
    return out;
  };

  const save = async () => {
    const v = await policiesApi.createVersion(policy.id, content(), note.trim());
    setCreated(v);
    notify('success', `Versão ${v.version} criada (rascunho). Confira e publique no passo 2.`);
    onChange();
  };

  const publish = async () => {
    if (!created) return;
    const res = await policiesApi.publish(policy.id, created.version);
    if (res.approval_required) {
      notify('warning', `A versão ${created.version} tem alterações de risco e aguarda a aprovação de outro administrador (Histórico de versões).`);
    } else {
      notify('success', `Versão ${created.version} publicada; ${plural(res.devices_changed, 'dispositivo atualizado', 'dispositivos atualizados')}.`);
    }
    setCreated(null);
    onChange();
  };

  const disabled = readOnly || !!created;
  return (
    <Card title="Resposta automática do motor comportamental" subtitle={`Parte da v${published.version} (em vigor).`}>
      <fieldset className="stack" disabled={disabled}>
        <legend className="muted small">Trava global e limites</legend>
        <label>
          <input type="checkbox" checked={latch.enabled} onChange={(e) => setLatch({ ...latch, enabled: e.target.checked })} />{' '}
          Trava global ligada (sem ela, nenhuma regra responde)
        </label>
        <label>
          <input type="checkbox" checked={latch.dry_run} onChange={(e) => setLatch({ ...latch, dry_run: e.target.checked })} />{' '}
          Dry-run: só registrar o que faria (recomendado)
        </label>
        <Field label="Teto de ações por minuto" hint="De 1 a 60 por dispositivo; acima dele o agente recusa (rate_limited).">
          <input
            type="number"
            min={1}
            max={60}
            value={latch.max_per_min}
            onChange={(e) => setLatch({ ...latch, max_per_min: Number(e.target.value) })}
          />
        </Field>
      </fieldset>
      <fieldset className="stack" disabled={disabled}>
        <legend className="muted small">Permissão por regra e versão (só regras em alerta)</legend>
        {Object.keys(promoted).length === 0 ? (
          <p className="muted small">Nenhuma regra está em alerta na versão em vigor: promova uma regra antes (aba Promoção a alerta).</p>
        ) : (
          <ul aria-label="Permissões por regra">
            {Object.entries(promoted).map(([rule, version]) => (
              <li key={rule}>
                <Mono>{rule}</Mono> v{version}:{' '}
                {offered(rule).map((a) => (
                  <label key={a}>
                    <input
                      type="checkbox"
                      checked={(permitted[rule] ?? []).includes(a)}
                      onChange={() => toggleAction(rule, a)}
                      aria-label={`${ACTION_LABEL[a]} em ${rule} v${version}`}
                    />{' '}
                    {ACTION_LABEL[a]}
                  </label>
                ))}
              </li>
            ))}
          </ul>
        )}
      </fieldset>
      {containing ? (
        <p className="state state-warning" role="status">
          {latch.dry_run
            ? 'Encerrar o agente de IA está permitido e, em dry-run, só é registrado. Os dispositivos com agente anterior recebem a política sem esta ação.'
            : 'O agente de IA será encerrado de verdade, com tudo o que ele abriu. Olhe antes o que ficou registrado em dry-run.'}
        </p>
      ) : null}
      {risky.length ? (
        <div className="pol-risky" role="status">
          <strong>
            {secondApproval
              ? 'Mudanças de risco (exigem confirmação digitada e a aprovação de outro administrador):'
              : 'Mudanças de risco (exigem confirmação digitada; ficam na auditoria com o diff):'}
          </strong>
          <ul>
            {risky.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </div>
      ) : null}
      {!readOnly && !created ? (
        <>
          <Field label="Nota da versão">
            <input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
          </Field>
          <div className="button-row">
            <ConfirmButton
              tone={risky.length ? 'danger' : 'primary'}
              label="Criar a nova versão"
              disabled={!changed || !capOk || !note.trim()}
              disabledReason={!changed ? 'Nada mudou.' : !capOk ? 'O teto vai de 1 a 60.' : 'Escreva a nota da versão.'}
              title="Criar a nova versão da resposta automática?"
              description={
                <>
                  <p>
                    Trava {latch.enabled ? 'ligada' : 'desligada'}, {latch.dry_run ? 'em dry-run' : 'FORA do dry-run'}, até{' '}
                    {latch.max_per_min} por minuto;{' '}
                    {Object.keys(permitted).length
                      ? `permissão em ${Object.keys(permitted).join(', ')}`
                      : 'nenhuma regra com permissão'}
                    . A versão fica em rascunho até ser publicada (passo 2).
                  </p>
                  {risky.length ? (
                    <p>
                      <strong>Uma ação automática pode encerrar um processo legítimo.</strong> Confirme que leu o aviso de
                      risco.
                    </p>
                  ) : null}
                </>
              }
              typeToConfirm={risky.length ? RISK_PHRASE : undefined}
              confirmLabel="Criar versão"
              onConfirm={save}
            />
          </div>
        </>
      ) : null}
      {created ? (
        <div className="stack">
          <p>
            <strong>Passo 2: publicar a v{created.version}.</strong> Só os agentes que já aplicam a resposta automática recebem esta parte;
            os demais seguem sem ela.
          </p>
          {created.risky_changes.length && secondApproval ? (
            <p className="state state-warning" role="status">
              Ao publicar, a v{created.version} aguarda a aprovação de outro administrador (nem você nem quem pediu a
              publicação podem aprovar).
            </p>
          ) : null}
          <div className="button-row">
            <ConfirmButton
              tone={created.risky_changes.length ? 'danger' : 'primary'}
              label={`Publicar a v${created.version}`}
              title={`Publicar a versão ${created.version}?`}
              description={
                created.risky_changes.length
                  ? `Mudanças de risco: ${created.risky_changes.map((c) => c.label).join('; ')}.`
                  : 'Os dispositivos desta política recebem a nova configuração na próxima política aplicada.'
              }
              typeToConfirm={created.risky_changes.length ? RISK_PHRASE : undefined}
              confirmLabel="Publicar"
              onConfirm={publish}
            />
            <button type="button" className="btn" onClick={() => setCreated(null)}>
              Publicar depois (Histórico de versões)
            </button>
          </div>
        </div>
      ) : null}
    </Card>
  );
}

function DevicesCard({ status: s }: { status: ResponseStatus }) {
  return (
    <Card
      title="Estado da resposta por dispositivo"
      subtitle={`Último status de cada dispositivo desta política (${plural(s.total, 'dispositivo', 'dispositivos')}${s.truncated ? `, mostrando ${s.devices.length}` : ''}).`}
    >
      <dl className="pol-version-meta">
        <div>
          <dt>Em vigor</dt>
          <dd>
            {s.published_version ? `v${s.published_version}` : '—'} · trava {s.latch.enabled ? 'ligada' : 'desligada'} ·{' '}
            {s.latch.dry_run ? 'dry-run' : 'fora do dry-run'} · até {s.latch.max_per_min}/min
          </dd>
        </div>
        <div>
          <dt>Propostas / recusadas / em dry-run / executadas</dt>
          <dd>
            {[s.totals.proposed, s.totals.refused, s.totals.dry_run, s.totals.executed].map((v) => formatNumber(v)).join(' / ')}
          </dd>
        </div>
        <div>
          <dt>Recusas por motivo</dt>
          <dd>{refusals(s.refused_by)}</dd>
        </div>
      </dl>
      {s.devices.length === 0 ? (
        <p className="muted small">Nenhum dispositivo usa esta política agora.</p>
      ) : (
        <div className="table-wrap">
          <table className="table table-dense" aria-label="Resposta por dispositivo">
            <thead>
              <tr>
                <th>Dispositivo</th>
                <th>Versão da política</th>
                <th>Portão</th>
                <th>Propostas / recusadas / dry-run / executadas</th>
                <th>Recusas por motivo</th>
                <th>Último status</th>
              </tr>
            </thead>
            <tbody>
              {s.devices.map((d) => (
                <tr key={d.device_id}>
                  <td>{d.hostname}</td>
                  <td>
                    v{d.policy_version_sent}
                    {d.receives_response ? null : <Badge tone="warning">sem resposta</Badge>}
                  </td>
                  <td>
                    {gate(d, s.latch.dry_run)}
                    {d.containment_dropped?.length ? (
                      <div className="cell-sub">Não encerra agentes de IA: o agente deste dispositivo não conhece a ação ({d.containment_dropped.join(', ')})</div>
                    ) : null}
                  </td>
                  <td>
                    {[d.engine.responseProposed, d.engine.responseRefused, d.engine.responseDryRunActions, d.engine.responseExecuted]
                      .map(n)
                      .join(' / ')}
                  </td>
                  <td>{refusals(d.refused_by)}</td>
                  <td>
                    <Time value={d.last_status_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
