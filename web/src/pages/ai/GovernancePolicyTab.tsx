import { useState, type FormEvent } from 'react';
import { govApi, type Channel, type DeliveryState, type PolicyPage, type Simulation } from '../../api/aiGovernance';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { parseJsonObject } from '../../components/JsonEditor';
import { Badge, Card, Field, InlineError, KeyValue, Loadable, Mono, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import {
  ANNOUNCED_LABEL,
  AUTO_LOCK_CAUSE,
  ACTION_CLASS_LABEL,
  CHANNEL_LABEL,
  DELIVERY_STATE_LABEL,
  DELIVERY_STATE_TONE,
  deliveryText,
  EFFECTIVE_LABEL,
  EFFECTIVE_TONE,
  duration,
  reasonText,
  short,
} from './governanceLabels';
import { PolicyEditor } from './PolicyEditor';

/**
 * As regras de ferramenta (governance da política `app_control`, contrato do agente §2 a §5): o editor por formulário ou
 * JSON, a simulação de uma chamada fictícia pelo mesmo decisor do agente e o que cada host recebe.
 */

/**
 * Ponto de partida quando ainda não há política: auditoria, e nada é negado nem com o serviço de decisão parado (a
 * contingência do agente não olha o modo). Os ganchos começam desligados: instalar em todos os hosts é decisão de quem salva.
 */
export const STARTER = {
  v: 2,
  rev: 'rascunho-1',
  mode: 'enforce',
  defaults: { ai_agent: 'monitor' },
  rules: [],
  governance: {
    mode: 'audit',
    unknown: { hook: 'audit', mcp_gateway: 'audit' },
    contingency: { hook: { low: 'allow', high: 'allow' }, mcp_gateway: { low: 'allow', high: 'allow' } },
    managed_config: { claude_code: { hook: false }, codex: { hook: false } },
    hold_s: 110,
    approval: { ttl_s: 900, four_eyes: false },
    servers: [],
    tools: [],
    rules: [],
  },
};

export function GovernancePolicyTab() {
  const page = useAsync((signal) => govApi.policy(signal), []);
  return (
    <Loadable state={page} skeleton="page">
      {(d) => <PolicyView key={d.current?.id ?? 'nova'} page={d} reload={page.reload} />}
    </Loadable>
  );
}

function PolicyView({ page, reload }: { page: PolicyPage; reload: () => void }) {
  const cur = page.current;
  const g = cur?.governance;
  const [text, setText] = useState(() => JSON.stringify(cur?.document ?? STARTER, null, 2));
  return (
    <div className="stack">
      <div className="ai-policy-grid">
        <div className="stack">
          <PolicyEditor page={page} text={text} setText={setText} starter={STARTER} onSaved={reload} />
          {g ? (
            <Card title="Outras opções desta revisão" subtitle="Mudam no JSON avançado.">
              <KeyValue
                items={[
                  ['Espera por aprovação', `até ${duration(g.hold_s)} com a chamada retida`],
                  ['Aprovação padrão', `vale ${duration(g.approval.ttl_s)}${g.approval.four_eyes ? ', dois aprovadores' : ', um aprovador'}`],
                  ['Catálogo', `${plural(g.servers, 'servidor fixado', 'servidores fixados')} · ${plural(g.tools, 'ferramenta classificada', 'ferramentas classificadas')}`],
                ]}
              />
            </Card>
          ) : null}
        </div>
        <SimulationCard editorText={text} hasCurrent={!!cur} edited={!!cur && text !== JSON.stringify(cur.document, null, 2)} />
      </div>
      <DeliveryCard page={page} />
    </div>
  );
}

function SimulationCard({ editorText, hasCurrent, edited }: { editorText: string; hasCurrent: boolean; edited: boolean }) {
  const [picked, setSource] = useState<'editor' | 'current' | null>(null);
  // quem está mudando a política quer testar a mudança
  const source = picked ?? (hasCurrent && !edited ? 'current' : 'editor');
  const [channel, setChannel] = useState<Channel>('mcp_gateway');
  const [client, setClient] = useState('claude_code');
  const [server, setServer] = useState('github');
  const [version, setVersion] = useState('');
  const [tool, setTool] = useState('delete_branch');
  const [args, setArgs] = useState('{"repo": "acme/api", "branch": "feature-x"}');
  const [instance, setInstance] = useState('');
  const [locked, setLocked] = useState(false);
  const [risk, setRisk] = useState({ injection: false, tool_changed: false });
  const [result, setResult] = useState<Simulation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const argsParsed = (() => {
    if (!args.trim()) return { value: {} as unknown };
    try {
      return { value: JSON.parse(args) as unknown };
    } catch {
      return { error: 'Argumentos: JSON inválido.' };
    }
  })();
  const doc = parseJsonObject(editorText);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if ('error' in argsParsed) return;
    setBusy(true);
    setError(null);
    try {
      setResult(
        await govApi.simulate({
          document: source === 'editor' && 'value' in doc ? doc.value : null,
          call: {
            channel,
            client: client.trim(),
            server: server.trim(),
            tool: tool.trim(),
            args: argsParsed.value,
            server_version: version.trim() || null,
            instance: instance.trim() || null,
          },
          locks: locked ? [{ scope: 'host' }] : [],
          risk,
        }),
      );
    } catch (err) {
      setError(err);
      setResult(null);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Simular uma chamada" subtitle="Uma chamada fictícia, decidida como o agente decidiria. Nada é executado.">
      <form className="ai-sim-form" onSubmit={submit}>
        <Segmented
          showLegend
          legend="Política"
          value={source}
          onChange={setSource}
          options={[
            { value: 'current', label: 'Vigente', disabled: hasCurrent ? undefined : 'Nenhuma política salva ainda.' },
            { value: 'editor', label: 'Em edição' },
          ]}
        />
        <Segmented
          showLegend
          legend="Onde a chamada passa"
          value={channel}
          onChange={setChannel}
          options={[
            { value: 'mcp_gateway', label: CHANNEL_LABEL.mcp_gateway },
            { value: 'hook', label: CHANNEL_LABEL.hook },
          ]}
        />
        <div className="ai-sim-grid">
          <Field label="Cliente">
            <input value={client} onChange={(e) => setClient(e.target.value)} className="mono" required />
          </Field>
          <Field label="Servidor" hint={channel === 'hook' ? 'Ferramentas nativas do cliente: builtin.' : undefined}>
            <input value={server} onChange={(e) => setServer(e.target.value)} className="mono" required />
          </Field>
          <Field label="Versão do servidor" hint="Vazio = desconhecida.">
            <input value={version} onChange={(e) => setVersion(e.target.value)} className="mono" />
          </Field>
          <Field label="Ferramenta">
            <input value={tool} onChange={(e) => setTool(e.target.value)} className="mono" required />
          </Field>
          <Field label="Instância" hint="Vazio = desconhecida.">
            <input value={instance} onChange={(e) => setInstance(e.target.value)} className="mono" />
          </Field>
        </div>
        <Field label="Argumentos (JSON)" hint="Só para a simulação: o resultado mostra apenas os nomes das chaves." error={'error' in argsParsed ? argsParsed.error : undefined}>
          <textarea value={args} onChange={(e) => setArgs(e.target.value)} rows={3} className="mono" />
        </Field>
        <label className="ai-check">
          <input type="checkbox" checked={locked} onChange={(e) => setLocked(e.target.checked)} /> Com o host travado
        </label>
        <label className="ai-check">
          <input type="checkbox" checked={risk.injection} onChange={(e) => setRisk({ ...risk, injection: e.target.checked })} /> Depois de um sinal de injeção
        </label>
        <label className="ai-check">
          <input type="checkbox" checked={risk.tool_changed} onChange={(e) => setRisk({ ...risk, tool_changed: e.target.checked })} /> Com a definição da ferramenta alterada
        </label>
        <InlineError error={error} />
        <div className="button-row">
          <button type="submit" className="btn btn-primary" disabled={busy || 'error' in argsParsed || (source === 'editor' && 'error' in doc)}>
            {busy ? 'Simulando…' : 'Simular'}
          </button>
        </div>
      </form>
      {result ? <SimResult r={result} /> : null}
    </Card>
  );
}

function SimResult({ r }: { r: Simulation }) {
  return (
    <section className="ai-sim-result" aria-label="Resultado da simulação">
      <p role="status">
        <Badge tone={EFFECTIVE_TONE[r.effective] ?? 'neutral'}>{EFFECTIVE_LABEL[r.effective]}</Badge> · {reasonText(r.reason)}
        {r.forwards ? ' · seguiria ao servidor' : ' · não seguiria'}
      </p>
      {r.auto_lock ? (
        <p>
          {r.auto_lock.locks ? `Travaria a sessão por ${duration(r.auto_lock.ttl_s)}` : 'Só registraria que travaria a sessão'}: a chamada {AUTO_LOCK_CAUSE[r.auto_lock.cause] ?? r.auto_lock.cause}.
        </p>
      ) : null}
      <KeyValue
        items={[
          ['Regra', r.rule ? <span key="r"><Mono>{r.rule.id}</Mono> · especificidade {formatNumber(r.rule.specificity)}</span> : null],
          ['Aprovação', r.approval ? `vale ${duration(r.approval.ttl_s)}${r.approval.four_eyes ? ', dois aprovadores' : ''}` : null],
          ['Desconhecido', r.unknown_fields.length ? r.unknown_fields.join(', ') : null],
          ['Classe da ação', r.normalized ? ACTION_CLASS_LABEL[r.normalized.action] ?? r.normalized.action : null],
          ['Chaves', r.normalized ? r.normalized.arg_keys.join(', ') || 'nenhuma' : null],
          ['Parâmetros', r.normalized ? <Mono key="p" title={r.normalized.params_hash}>{short(r.normalized.params_hash, 16)}</Mono> : null],
          ['Revisão', r.policy?.rev ? <Mono key="v">{r.policy.rev}</Mono> : 'sem política'],
        ]}
      />
    </section>
  );
}

function DeliveryCard({ page }: { page: PolicyPage }) {
  const counts = page.delivery.reduce<Partial<Record<DeliveryState, number>>>((acc, d) => ({ ...acc, [d.state]: (acc[d.state] ?? 0) + 1 }), {});
  const summary = (['applied', 'waiting_agent', 'signing', 'outdated', 'failed', 'not_announced'] as const)
    .filter((s) => counts[s])
    .map((s) => `${DELIVERY_STATE_LABEL[s]}: ${formatNumber(counts[s] ?? 0)}`)
    .join(' · ');
  return (
    <Card
      title="Entrega aos hosts"
      subtitle="Cada host recebe só as partes que o agente dele sabe aplicar. A situação vem do que foi assinado e do que o agente informa ter aplicado."
      flush
    >
      {page.delivery.length === 0 ? (
        <p className="ai-card-pad muted">Nenhum host.</p>
      ) : (
        <>
          {summary ? (
            <p className="ai-card-pad small" id="delivery-summary">
              {summary}
            </p>
          ) : null}
          <div className="table-wrap">
            <CardTable className="table table-dense" aria-describedby={summary ? 'delivery-summary' : undefined}>
              <caption className="sr-only">Entrega da política de controle de aplicativos por host</caption>
              <thead>
                <tr>
                  <th scope="col">Host</th>
                  <th scope="col">Onde o agente aplica</th>
                  <th scope="col">Deve receber</th>
                  <th scope="col">Estado</th>
                </tr>
              </thead>
              <tbody>
                {page.delivery.map((d) => (
                  <tr key={d.device_id}>
                    <td className="cell-stack">
                      <DeviceRef deviceId={d.device_id} hostname={d.hostname} />
                    </td>
                    <td className="cell-stack">
                      {d.app_control_native
                        ? 'nos aplicativos, pelo Windows'
                        : d.announcement.channels.length ? d.announcement.channels.map((c) => ANNOUNCED_LABEL[c] ?? c).join(', ') : <span className="muted">em nenhuma ferramenta</span>}
                    </td>
                    <td className="cell-stack">
                      {!page.current
                        ? 'Nada salvo ainda'
                        : d.delivers === null
                          ? 'Nada: o agente não conhece a política de controle de aplicativos'
                          : deliveryText(d)}
                    </td>
                    <td className="cell-stack">
                      <Badge tone={DELIVERY_STATE_TONE[d.state] ?? 'neutral'}>{DELIVERY_STATE_LABEL[d.state]}</Badge>
                      {d.sent ? (
                        <div className="cell-sub">
                          Enviada: revisão <Mono>{d.sent.rev ?? '—'}</Mono>
                        </div>
                      ) : null}
                      {d.sent && d.manifest?.status === 'signed' && d.manifest.signed_at ? (
                        <div className="cell-sub">
                          Assinada <Time value={d.manifest.signed_at} />
                        </div>
                      ) : null}
                      {d.state === 'waiting_agent' ? (
                        <div className="cell-sub">O agente aplicou {d.applied_rev ? `o envio ${d.applied_rev}` : 'nenhum envio'}</div>
                      ) : null}
                      {d.state === 'failed' && d.manifest?.error ? <div className="cell-sub">{d.manifest.error}</div> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        </>
      )}
    </Card>
  );
}
