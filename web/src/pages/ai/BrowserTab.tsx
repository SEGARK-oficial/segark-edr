import { useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';
import {
  browserApi,
  type AccountKind,
  type ArtifactFormat,
  type BrowserAction,
  type BrowserDecisionItem,
  type BrowserPolicyPage,
  type BrowserPolicySummary,
  type BrowserSimulation,
  type BrowserValidation,
  type Direction,
  type NetworkItem,
} from '../../api/browserData';
import { saveBlob } from '../../api/client';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { CopyButton } from '../../components/CopyButton';
import { DeviceRef } from '../../components/DeviceRef';
import { JsonEditor, parseJsonObject } from '../../components/JsonEditor';
import { roleHint } from '../../components/RoleGate';
import { Badge, Button, Card, Field, InlineError, KeyValue, Loadable, Mono, OffsetPager, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { AiViews } from './AiPage';
import { LakeDown } from './LakeDown';
import {
  ACCOUNT_LABEL,
  ACTION_LABEL,
  ARTIFACT_LABEL,
  ATTRIBUTION_LABEL,
  BROWSER_DECISION_LABEL,
  BROWSER_EFFECTIVE_LABEL,
  BROWSER_EFFECTIVE_TONE,
  BROWSER_MODE_LABEL,
  BROWSER_MODE_NOTE,
  BROWSER_REASON_LABEL,
  CONFIDENCE_LABEL,
  CONFIDENCE_TONE,
  DIRECTION_LABEL,
  DOMAIN_SOURCE_LABEL,
  TOKEN_STATE_LABEL,
  TOKEN_STATE_TONE,
  UNSUPPORTED_LABEL,
  bytesText,
  limitText,
} from './browserLabels';
import './ai.css';

/**
 * Navegador, rede e dados (fase 4A; contrato do agente `docs/contratos/navegador-rede-dados.md`): a cobertura da
 * extensão gerenciada por navegador e conta, as decisões que ela relatou (só metadados), os destinos de rede das
 * instâncias de IA (bytes e nomes, nunca conteúdo), a política do navegador com validação e simulação, e a
 * distribuição (artefatos de gestão e token de ingestão). A aba e os filtros ficam na URL.
 */

const VIEWS: { value: 'politica' | 'decisoes' | 'rede' | 'distribuicao'; label: string }[] = [
  { value: 'politica', label: 'Política' },
  { value: 'decisoes', label: 'Decisões' },
  { value: 'rede', label: 'Destinos de rede' },
  { value: 'distribuicao', label: 'Distribuição' },
];

export function BrowserTab() {
  return (
    <AiViews views={VIEWS} legend="Visão do navegador">
      {(view) => (view === 'politica' ? <PolicyTab /> : view === 'decisoes' ? <DecisionsTab /> : view === 'rede' ? <NetworkTab /> : <DistributionTab />)}
    </AiViews>
  );
}

// ----------------------------------------------------------------------------- decisões

const DAYS = [1, 7, 30, 90];
const EFFECTIVE_FILTER = ['block', 'mask', 'warn_confirmed', 'warn_cancelled', 'report', 'would_block', 'would_mask', 'would_warn'] as const;

function useFilters(view: 'decisoes' | 'rede') {
  const [params, setParams] = useSearchParams();
  const set = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  };
  return { params, set, clear: () => setParams({ tab: 'navegador', secao: view }, { replace: true }) };
}

function DecisionsTab() {
  const { params, set, clear } = useFilters('decisoes');
  const days = DAYS.includes(Number(params.get('days'))) ? Number(params.get('days')) : 7;
  const account = (['corporate', 'personal', 'unknown'] as const).find((a) => a === params.get('account')) ?? '';
  const direction = (['input', 'output'] as const).find((a) => a === params.get('direction')) ?? '';
  const effective = EFFECTIVE_FILTER.find((a) => a === params.get('effective')) ?? '';
  const [offset, setOffset] = useState(0);
  const page = useAsync(
    (signal) =>
      browserApi.decisions(
        { days, account: account || undefined, direction: direction || undefined, effective: effective || undefined, limit: 50, offset },
        signal,
      ),
    [days, account, direction, effective, offset],
  );
  const change = (key: string, value: string | null) => {
    setOffset(0);
    set(key, value);
  };
  const active = [account ? ACCOUNT_LABEL[account].toLowerCase() : null, direction ? DIRECTION_LABEL[direction].toLowerCase() : null, effective ? BROWSER_EFFECTIVE_LABEL[effective].toLowerCase() : null].filter(Boolean);
  return (
    <>
      <div className="toolbar ai-toolbar" role="group" aria-label="Filtros das decisões">
        <label className="ai-inline-field">
          Período
          <select value={days} onChange={(e) => change('days', e.target.value === '7' ? null : e.target.value)}>
            {DAYS.map((d) => (
              <option key={d} value={d}>
                {d === 1 ? 'Último dia' : `Últimos ${d} dias`}
              </option>
            ))}
          </select>
        </label>
        <label className="ai-inline-field">
          Conta
          <select value={account} onChange={(e) => change('account', e.target.value || null)}>
            <option value="">Todas</option>
            {(['corporate', 'personal', 'unknown'] as const).map((a) => (
              <option key={a} value={a}>
                {ACCOUNT_LABEL[a]}
              </option>
            ))}
          </select>
        </label>
        <label className="ai-inline-field">
          Efeito
          <select value={effective} onChange={(e) => change('effective', e.target.value || null)}>
            <option value="">Todos</option>
            {EFFECTIVE_FILTER.map((v) => (
              <option key={v} value={v}>
                {BROWSER_EFFECTIVE_LABEL[v]}
              </option>
            ))}
          </select>
        </label>
        <Segmented
          legend="Direção"
          value={(direction || 'all') as 'all' | Direction}
          onChange={(v) => change('direction', v === 'all' ? null : v)}
          options={[
            { value: 'all', label: 'Todas' },
            { value: 'input', label: DIRECTION_LABEL.input },
            { value: 'output', label: DIRECTION_LABEL.output },
          ]}
        />
      </div>
      <Loadable state={page} skeleton="table">
        {(d) =>
          !d.available ? (
            <LakeDown what="o registro das decisões" />
          ) : (
            <>
              <p className="ai-summary" role="status">
                {plural(d.total, 'decisão', 'decisões')} nos últimos {d.days === 1 ? 'dia' : `${d.days} dias`}
                {active.length ? <> · filtros: {active.join(', ')}</> : null}
              </p>
              <p className="muted small">Só metadados: o app, a conta, a ação, o efeito e as contagens por classificador. Nunca o texto, o arquivo ou a resposta.</p>
              {d.truncated ? (
                <p className="state state-warning" role="status">
                  Há mais decisões do que a página lê de uma vez: reduza o período ou filtre.
                </p>
              ) : null}
              {d.items.length === 0 ? (
                <div className="empty-state compact state-empty">
                  <div className="state-body">
                    {active.length ? (
                      <>
                        Nenhuma decisão com estes filtros.{' '}
                        <Button size="sm" onClick={clear}>
                          Limpar os filtros
                        </Button>
                      </>
                    ) : (
                      'Nenhuma decisão relatada. Envios limpos permitidos não geram evento: só entram no contador do batimento.'
                    )}
                  </div>
                </div>
              ) : (
                <>
                  <div className="table-wrap">
                    <CardTable className="table table-dense">
                      <caption className="sr-only">Decisões da extensão, da mais recente</caption>
                      <thead>
                        <tr>
                          <th scope="col">Quando</th>
                          <th scope="col">App</th>
                          <th scope="col">Conta</th>
                          <th scope="col">Ação</th>
                          <th scope="col">Efeito</th>
                          <th scope="col">Detecções</th>
                          <th scope="col">Host</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.items.map((e) => (
                          <DecisionRow key={`${e.install_id}:${e.event_uuid}`} e={e} />
                        ))}
                      </tbody>
                    </CardTable>
                  </div>
                  {d.total > (d.limit ?? 50) ? <OffsetPager total={d.total} limit={d.limit ?? 50} offset={offset} onChange={setOffset} /> : null}
                </>
              )}
            </>
          )
        }
      </Loadable>
    </>
  );
}

function DecisionRow({ e }: { e: BrowserDecisionItem }) {
  return (
    <tr>
      <td>
        <Time value={e.at} />
      </td>
      <td className="cell-stack">
        <Mono>{e.app_id}</Mono>
        <div className="cell-sub">{e.host}</div>
      </td>
      <td className="cell-stack">
        {ACCOUNT_LABEL[e.account_kind] ?? e.account_kind}
        {e.account_domain ? <div className="cell-sub">{e.account_domain}</div> : null}
      </td>
      <td className="cell-stack">
        {ACTION_LABEL[e.action] ?? e.action}
        <div className="cell-sub">
          {DIRECTION_LABEL[e.direction] ?? e.direction}
          {e.file_ext ? ` · .${e.file_ext}, ${bytesText(e.file_bytes)}` : e.bytes ? ` · ${bytesText(e.bytes)}` : ''}
        </div>
      </td>
      <td className="cell-stack">
        <Badge tone={BROWSER_EFFECTIVE_TONE[e.effective] ?? 'neutral'}>{BROWSER_EFFECTIVE_LABEL[e.effective] ?? e.effective}</Badge>
        <div className="cell-sub">
          {e.rule_id && e.reason === 'stream_report_only' ? (
            <>
              regra <Mono>{e.rule_id}</Mono> pedia {BROWSER_DECISION_LABEL[e.decision]?.toLowerCase() ?? e.decision}; a resposta só relata
            </>
          ) : e.rule_id ? (
            <>
              regra <Mono>{e.rule_id}</Mono> ({BROWSER_DECISION_LABEL[e.decision]?.toLowerCase() ?? e.decision})
              {e.unsupported ? ` · ${UNSUPPORTED_LABEL[e.unsupported]}` : ''}
            </>
          ) : (
            <>
              {BROWSER_REASON_LABEL[e.reason] ?? e.reason}
              {e.unsupported ? ` · ${UNSUPPORTED_LABEL[e.unsupported]}` : ''}
            </>
          )}
        </div>
      </td>
      <td>{e.detections.length ? e.detections.map((x) => `${x.classifier} × ${formatNumber(x.count)}`).join(', ') : <span className="muted">nenhuma</span>}</td>
      <td>{e.device_id.startsWith('browser:') ? <span className="muted">sem host associado</span> : <DeviceRef deviceId={e.device_id} hostname={e.hostname} />}</td>
    </tr>
  );
}

// ----------------------------------------------------------------------------- destinos de rede

const NET_DAYS = [1, 7, 30];
const CONFIDENCE = ['high', 'medium', 'low', 'none'] as const;

function NetworkTab() {
  const { params, set, clear } = useFilters('rede');
  const days = NET_DAYS.includes(Number(params.get('days'))) ? Number(params.get('days')) : 1;
  const confidence = CONFIDENCE.find((c) => c === params.get('confidence')) ?? '';
  const [offset, setOffset] = useState(0);
  const page = useAsync(
    (signal) => browserApi.network({ days, confidence: confidence || undefined, limit: 50, offset }, signal),
    [days, confidence, offset],
  );
  const change = (key: string, value: string | null) => {
    setOffset(0);
    set(key, value);
  };
  return (
    <>
      <div className="toolbar ai-toolbar" role="group" aria-label="Filtros dos destinos de rede">
        <label className="ai-inline-field">
          Período
          <select value={days} onChange={(e) => change('days', e.target.value === '1' ? null : e.target.value)}>
            {NET_DAYS.map((d) => (
              <option key={d} value={d}>
                {d === 1 ? 'Último dia' : `Últimos ${d} dias`}
              </option>
            ))}
          </select>
        </label>
        <label className="ai-inline-field">
          Confiança da atribuição
          <select value={confidence} onChange={(e) => change('confidence', e.target.value || null)}>
            <option value="">Todas</option>
            {CONFIDENCE.map((c) => (
              <option key={c} value={c}>
                {CONFIDENCE_LABEL[c]}
              </option>
            ))}
          </select>
        </label>
      </div>
      <Loadable state={page} skeleton="table">
        {(d) =>
          !d.available ? (
            <LakeDown what="a atribuição de rede" />
          ) : (
            <>
              <p className="ai-summary" role="status">
                {plural(d.total, 'linha', 'linhas')} de {plural(d.instances ?? 0, 'instância', 'instâncias')} · {bytesText(d.bytes_sent ?? 0)} enviados ·{' '}
                {bytesText(d.bytes_received ?? 0)} recebidos
                {confidence ? <> · confiança {CONFIDENCE_LABEL[confidence]}</> : null}
              </p>
              <p className="muted small">
                Sem decifrar o tráfego: processo → conexão → destino → nome (SNI do mesmo socket ou DNS do mesmo processo), com a origem e a confiança
                de cada vínculo. Bytes não dizem o que foi enviado. Só hosts Linux.
              </p>
              {d.truncated ? (
                <p className="state state-warning" role="status">
                  Há mais linhas do que a página lê de uma vez: reduza o período ou filtre.
                </p>
              ) : null}
              {d.items.length === 0 ? (
                <div className="empty-state compact state-empty">
                  <div className="state-body">
                    {confidence ? (
                      <>
                        Nenhuma linha com este filtro.{' '}
                        <Button size="sm" onClick={clear}>
                          Limpar o filtro
                        </Button>
                      </>
                    ) : (
                      'Nenhum destino de rede de instância de IA no período. As linhas chegam pelo pacote net_ai_attribution (a cada 5 minutos) dos agentes que anunciam a atribuição de rede.'
                    )}
                  </div>
                </div>
              ) : (
                <>
                  <div className="table-wrap">
                    <CardTable className="table table-dense">
                      <caption className="sr-only">Destinos de rede das instâncias de IA, da janela mais recente</caption>
                      <thead>
                        <tr>
                          <th scope="col">Janela</th>
                          <th scope="col">Instância</th>
                          <th scope="col">Destino</th>
                          <th scope="col">Nome</th>
                          <th scope="col" className="num">Bytes</th>
                          <th scope="col">Limites</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.items.map((n, i) => (
                          <NetworkRow key={`${n.device_id}:${n.window_start}:${n.process_guid}:${n.remote_address}:${n.remote_port}:${n.domain}:${i}`} n={n} />
                        ))}
                      </tbody>
                    </CardTable>
                  </div>
                  {d.total > (d.limit ?? 50) ? <OffsetPager total={d.total} limit={d.limit ?? 50} offset={offset} onChange={setOffset} /> : null}
                </>
              )}
            </>
          )
        }
      </Loadable>
    </>
  );
}

function NetworkRow({ n }: { n: NetworkItem }) {
  const exe = n.executable.split('/').pop() || n.executable;
  return (
    <tr>
      <td className="cell-stack">
        <Time value={n.window_start} />
        <div className="cell-sub">{Math.round(n.window_s / 60)} min</div>
      </td>
      <td className="cell-stack">
        {n.instance ? (
          <>
            <Mono>{n.instance_app || 'instância de IA'}</Mono>
            <div className="cell-sub">
              <Mono title={n.instance}>{n.instance}</Mono>
            </div>
          </>
        ) : (
          <span className="muted">{ATTRIBUTION_LABEL[n.attribution] ?? n.attribution}</span>
        )}
        <div className="cell-sub">
          <span title={n.executable}>{exe}</span> pid {n.pid} · <DeviceRef deviceId={n.device_id} hostname={n.hostname} />
        </div>
        <div className="cell-sub">
          atribuição <Badge tone={CONFIDENCE_TONE[n.attribution_confidence] ?? 'neutral'}>{CONFIDENCE_LABEL[n.attribution_confidence] ?? n.attribution_confidence}</Badge>
        </div>
      </td>
      <td className="cell-stack">
        <Mono>
          {n.remote_address}:{n.remote_port}
        </Mono>
        <div className="cell-sub">
          {n.protocol} · {n.remote_scope}
          {n.destination_app ? ` · app ${n.destination_app}` : ''}
        </div>
      </td>
      <td className="cell-stack">
        {n.domain ? <Mono>{n.domain}</Mono> : n.domain_candidates.length ? <span>um de: {n.domain_candidates.join(', ')}</span> : <span className="muted">só o IP</span>}
        <div className="cell-sub">
          {DOMAIN_SOURCE_LABEL[n.domain_source] ?? n.domain_source} ·{' '}
          <Badge tone={CONFIDENCE_TONE[n.domain_confidence] ?? 'neutral'}>{CONFIDENCE_LABEL[n.domain_confidence] ?? n.domain_confidence}</Badge>
        </div>
      </td>
      <td className="num cell-stack nowrap">
        <span aria-hidden="true">↑ </span>
        <span className="sr-only">enviados: </span>
        {bytesText(n.bytes_sent)}
        <div className="cell-sub">
          <span aria-hidden="true">↓ </span>
          <span className="sr-only">recebidos: </span>
          {bytesText(n.bytes_received)}
        </div>
        <div className="cell-sub">{plural(n.connections, 'conexão', 'conexões')}</div>
      </td>
      <td>{n.limits.length ? n.limits.map(limitText).join('; ') : '—'}</td>
    </tr>
  );
}

// ----------------------------------------------------------------------------- política

/** Ponto de partida quando ainda não há política: auditoria, nada é alterado nem recusado. */
export const BROWSER_STARTER = {
  schema: 'openedr.browser-data-policy/v1',
  rev: 'bdp-rascunho-1',
  mode: 'audit',
  corporateDomains: ['empresa.example'],
  classifiers: { builtin: ['cpf', 'cnpj', 'secret_key', 'private_key'] },
  rules: [{ id: 'pessoal-recusa', account: ['personal'], direction: 'input', actions: ['paste', 'submit', 'attach'], decision: 'block' }],
  defaults: { detected: 'report', clean: 'allow' },
  unsupported: { format: 'report', size: 'report', language: 'report', stream: 'report' },
};

function PolicyTab() {
  const page = useAsync((signal) => browserApi.policy(signal), []);
  return (
    <Loadable state={page} skeleton="page">
      {(d) => <PolicyView page={d} reload={page.reload} />}
    </Loadable>
  );
}

function PolicyView({ page, reload }: { page: BrowserPolicyPage; reload: () => void }) {
  const cur = page.current;
  const s = cur?.summary;
  const [text, setText] = useState(() => JSON.stringify(cur?.document ?? BROWSER_STARTER, null, 2));
  return (
    <div className="stack">
      <div className="ai-order-grid">
        <div className="stack">
          <Card
            title={cur ? <>Revisão vigente <Mono>{cur.rev}</Mono></> : 'Nenhuma política salva'}
            subtitle={
              cur ? (
                <>
                  Salva por {cur.created_by?.name ?? '—'} <Time value={cur.created_at} />
                  {cur.comment ? ` · ${cur.comment}` : ''}
                </>
              ) : (
                'Comece pelo modelo em auditoria no editor abaixo: nada é alterado nem recusado.'
              )
            }
            flush
          >
            {s ? (
              <>
                <div className="ai-card-pad">
                  <KeyValue
                    items={[
                      [
                        'Modo',
                        <span key="m">
                          <Badge tone={s.mode === 'enforce' ? 'warning' : 'neutral'}>{BROWSER_MODE_LABEL[s.mode]}</Badge> <span className="muted small">{BROWSER_MODE_NOTE[s.mode]}</span>
                        </span>,
                      ],
                      ['Domínios corporativos', s.corporate_domains.join(', ') || 'nenhum'],
                      ['Classificadores', s.classifiers.join(', ') || 'nenhum'],
                      ['Apps próprios', s.custom_apps.length ? <CustomApps key="c" apps={s.custom_apps} /> : 'nenhum'],
                      ['Apps bloqueados', s.blocked_apps.join(', ') || 'nenhum'],
                      ['Sem regra', `com detecção: ${BROWSER_DECISION_LABEL[s.defaults.detected].toLowerCase()} · sem detecção: ${BROWSER_DECISION_LABEL[s.defaults.clean].toLowerCase()}`],
                      ['Limites', `texto até ${bytesText(s.limits.maxTextBytes)} · arquivo até ${bytesText(s.limits.maxFileBytes)}`],
                    ]}
                  />
                </div>
                {s.rules.length === 0 ? (
                  <p className="ai-card-pad muted">Sem regras: tudo cai nos padrões.</p>
                ) : (
                  <div className="table-wrap">
                    <CardTable className="table table-dense">
                      <caption className="sr-only">Regras da política do navegador, na ordem do documento</caption>
                      <thead>
                        <tr>
                          <th scope="col">Regra</th>
                          <th scope="col">Decisão</th>
                          <th scope="col" className="num">Especificidade</th>
                        </tr>
                      </thead>
                      <tbody>
                        {s.rules.map((r) => (
                          <tr key={r.id}>
                            <td className="cell-main cell-stack">
                              <Mono>{r.id}</Mono>
                              <div className="cell-sub mono">{JSON.stringify(r.match)}</div>
                            </td>
                            <td>{BROWSER_DECISION_LABEL[r.decision]}</td>
                            <td className="num">{formatNumber(r.specificity)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </CardTable>
                  </div>
                )}
              </>
            ) : cur ? (
              <p className="ai-card-pad state state-warning">A revisão salva não passa mais no esquema: salve uma nova revisão.</p>
            ) : null}
          </Card>
          <EditorCard text={text} setText={setText} onSaved={reload} />
        </div>
        <div className="stack">
          <SimulationCard editorText={text} hasCurrent={!!cur} />
        </div>
      </div>
    </div>
  );
}

const REACH: Record<'all' | 'some' | 'none', string> = {
  all: 'lido pela extensão',
  some: 'lido só em parte dos endereços',
  none: 'não é lido: a extensão não roda nesses endereços; só dá para bloquear',
};

function CustomApps({ apps }: { apps: BrowserPolicySummary['custom_apps'] }) {
  return (
    <ul className="plain-list">
      {apps.map((a) => (
        <li key={a.id}>
          {a.name}{' '}
          <span className="muted small">
            {REACH[a.reads]}
            {a.reads !== 'none' && !a.account ? '; conta desconhecida' : ''}
            {a.reads !== 'none' && !a.response ? '; resposta não lida' : ''}
          </span>
        </li>
      ))}
    </ul>
  );
}

function EditorCard({ text, setText, onSaved }: { text: string; setText: (t: string) => void; onSaved: () => void }) {
  const auth = useAuth();
  const [result, setResult] = useState<BrowserValidation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const parsed = parseJsonObject(text);
  const validate = async () => {
    if ('error' in parsed) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await browserApi.validate(parsed.value));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card
      title="Editor da política"
      subtitle="Um campo desconhecido é recusado aqui, porque o navegador o ignoraria sem avisar."
    >
      <JsonEditor
        label="Documento da política do navegador (JSON)"
        value={text}
        onChange={(t) => {
          setText(t);
          setResult(null);
        }}
        rows={18}
      />
      <InlineError error={error} />
      {result ? (
        result.valid ? (
          <p className="state state-success" role="status">
            Válida: revisão <Mono>{result.summary.rev}</Mono> · {BROWSER_MODE_LABEL[result.summary.mode].toLowerCase()} · {plural(result.summary.rules.length, 'regra', 'regras')} ·{' '}
            {formatNumber(result.bytes)} bytes.
          </p>
        ) : (
          <p className="state state-error" role="alert">
            Recusada em <Mono>{result.error.path}</Mono>: {result.error.message}
          </p>
        )
      ) : null}
      <div className="button-row ai-policy-actions">
        <Button onClick={validate} disabled={busy || 'error' in parsed}>
          {busy ? 'Validando…' : 'Validar'}
        </Button>
        {auth.can('admin') ? (
          <ConfirmButton
            tone="primary"
            label="Salvar como nova revisão…"
            title="Salvar a política do navegador"
            confirmLabel="Salvar"
            disabled={'error' in parsed}
            disabledReason="Corrija o JSON primeiro."
            description={
              <p>
                Cada mudança precisa de uma <strong>rev</strong> nova. A política só chega aos navegadores quando você redistribuir o artefato de gestão
                (aba Distribuição).
              </p>
            }
            reason={{ label: 'O que mudou (opcional)', maxLength: 500 }}
            onConfirm={(comment) => browserApi.savePolicy('error' in parsed ? {} : parsed.value, comment)}
            onDone={onSaved}
          />
        ) : (
          <span className="muted small">{roleHint('admin', 'para salvar')}</span>
        )}
      </div>
    </Card>
  );
}

const SIM_ACTIONS: BrowserAction[] = ['paste', 'submit', 'attach', 'type', 'response_stream', 'navigate'];

function SimulationCard({ editorText, hasCurrent }: { editorText: string; hasCurrent: boolean }) {
  const [source, setSource] = useState<'editor' | 'current'>(hasCurrent ? 'current' : 'editor');
  const [app, setApp] = useState('chat_lab');
  const [account, setAccount] = useState<AccountKind>('personal');
  const [action, setAction] = useState<BrowserAction>('paste');
  const [detections, setDetections] = useState('cpf=1');
  const [fileExt, setFileExt] = useState('');
  const [result, setResult] = useState<BrowserSimulation | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const doc = parseJsonObject(editorText);
  const parsedDetections = (() => {
    const out: Record<string, number> = {};
    for (const part of detections.split(',').map((x) => x.trim()).filter(Boolean)) {
      const [name, n] = part.split('=');
      const count = Number(n ?? '1');
      if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(name ?? '') || !Number.isInteger(count) || count < 0) return null;
      out[name] = count;
    }
    return out;
  })();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!parsedDetections) return;
    setBusy(true);
    setError(null);
    try {
      setResult(
        await browserApi.simulate({
          document: source === 'editor' && 'value' in doc ? doc.value : null,
          action: {
            app: app.trim(),
            account,
            direction: action === 'response_stream' ? 'output' : 'input',
            action,
            detections: parsedDetections,
            file_ext: action === 'attach' && fileExt.trim() ? fileExt.trim().toLowerCase() : null,
          },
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
    <Card title="Simular uma ação" subtitle="Uma ação fictícia, decidida como a extensão decidiria. Nada é enviado.">
      <form className="ai-sim-form" onSubmit={submit}>
        <Segmented
          legend="Política"
          value={source}
          onChange={setSource}
          options={[
            { value: 'current', label: 'Vigente', disabled: hasCurrent ? undefined : 'Nenhuma política salva ainda.' },
            { value: 'editor', label: 'Em edição' },
          ]}
        />
        <div className="ai-sim-grid">
          <Field label="App">
            <input value={app} onChange={(e) => setApp(e.target.value)} className="mono" required />
          </Field>
          <Field label="Conta">
            <select value={account} onChange={(e) => setAccount(e.target.value as AccountKind)}>
              {(['corporate', 'personal', 'unknown'] as const).map((a) => (
                <option key={a} value={a}>
                  {ACCOUNT_LABEL[a]}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Ação">
            <select value={action} onChange={(e) => setAction(e.target.value as BrowserAction)}>
              {SIM_ACTIONS.map((a) => (
                <option key={a} value={a}>
                  {ACTION_LABEL[a]}
                </option>
              ))}
            </select>
          </Field>
          {action === 'attach' ? (
            <Field label="Extensão do arquivo" hint="Ex.: csv, pdf.">
              <input value={fileExt} onChange={(e) => setFileExt(e.target.value)} className="mono" />
            </Field>
          ) : null}
        </div>
        <Field
          label="Detecções"
          hint="Classificador=contagem, separados por vírgula (ex.: cpf=2, secret_key=1). Vazio = conteúdo limpo."
          error={parsedDetections ? undefined : 'Use classificador=número, separados por vírgula.'}
        >
          <input value={detections} onChange={(e) => setDetections(e.target.value)} className="mono" />
        </Field>
        <InlineError error={error} />
        <div className="button-row">
          <button type="submit" className="btn btn-primary" disabled={busy || !parsedDetections || (source === 'editor' && 'error' in doc)}>
            {busy ? 'Simulando…' : 'Simular'}
          </button>
        </div>
      </form>
      {result ? (
        <section className="ai-sim-result" aria-label="Resultado da simulação">
          <p role="status">
            <Badge tone={BROWSER_EFFECTIVE_TONE[result.effective] ?? 'neutral'}>{BROWSER_EFFECTIVE_LABEL[result.effective] ?? result.effective}</Badge> ·{' '}
            {BROWSER_REASON_LABEL[result.reason] ?? result.reason}
          </p>
          <KeyValue
            items={[
              ['Decisão da regra', BROWSER_DECISION_LABEL[result.decision]],
              ['Regra', result.ruleId ? <span key="r"><Mono>{result.ruleId}</Mono> · especificidade {formatNumber(result.specificity)}</span> : 'nenhuma: vale o padrão'],
              ['Caso não suportado', result.unsupported ? UNSUPPORTED_LABEL[result.unsupported] : null],
              ['Revisão', <Mono key="v">{result.policy.rev}</Mono>],
            ]}
          />
        </section>
      ) : null}
    </Card>
  );
}

// ----------------------------------------------------------------------------- distribuição

const FORMATS: ArtifactFormat[] = ['linux_json', 'chrome_reg', 'edge_reg', 'mobileconfig'];

function DistributionTab() {
  const auth = useAuth();
  const policy = useAsync((signal) => browserApi.policy(signal), []);
  if (!auth.can('admin')) {
    return (
      <Card title="Distribuição">
        <p className="muted">{roleHint('admin', 'para emitir o token de ingestão e baixar os artefatos de gestão')}</p>
      </Card>
    );
  }
  return (
    <Loadable state={policy} skeleton="page">
      {(p) => (
        <div className="ai-order-grid">
          <ArtifactsCard page={p} />
          <TokensCard />
        </div>
      )}
    </Loadable>
  );
}

function ArtifactsCard({ page }: { page: BrowserPolicyPage }) {
  const [format, setFormat] = useState<ArtifactFormat>('linux_json');
  const [token, setToken] = useState('');
  const [heartbeat, setHeartbeat] = useState('300');
  const [existing, setExisting] = useState('');
  const [closePrivate, setClosePrivate] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const hb = Number(heartbeat);
  const hbOk = Number.isInteger(hb) && hb >= 60 && hb <= 3600;
  const parsed = existing.trim() ? parseJsonObject(existing) : null;
  const existingError = parsed && 'error' in parsed ? parsed.error : undefined;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const file = await browserApi.artifact({
        format,
        token: token.trim() || null,
        heartbeat_s: hb,
        existing_settings: parsed && 'value' in parsed ? parsed.value : null,
        close_private: closePrivate,
      });
      const name = file.filename ?? `openedr-navegador.${format}`;
      saveBlob(file.blob, name);
      setDone(name);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const cur = page.current;
  return (
    <Card
      title="Artefatos de gestão"
      subtitle="Instalação forçada da extensão (ExtensionSettings) e a política dela, entregues pela gestão do navegador. A plataforma não instala nada nos navegadores."
    >
      {!cur ? (
        <p className="state state-warning" role="status">
          Salve uma política do navegador antes de distribuir.
        </p>
      ) : (
        <form className="ai-sim-form" onSubmit={submit}>
          <p className="small">
            Revisão <Mono>{cur.rev}</Mono> · extensão <Mono>{page.extension.id}</Mono>
          </p>
          <Segmented legend="Formato" value={format} onChange={setFormat} options={FORMATS.map((f) => ({ value: f, label: ARTIFACT_LABEL[f].title }))} />
          <p className="muted small">{ARTIFACT_LABEL[format].where}</p>
          <Field label="Token de ingestão" hint="Opcional: sem ele, o arquivo traz o marcador COLE-AQUI-O-TOKEN-DE-INGESTAO para trocar antes de distribuir.">
            <input value={token} onChange={(e) => setToken(e.target.value)} className="mono" autoComplete="off" spellCheck={false} />
          </Field>
          <Field label="Intervalo do batimento (segundos)" hint="De 60 a 3600. Sem batimento por 3 intervalos, a instalação aparece como extensão inativa." error={hbOk ? undefined : 'De 60 a 3600.'}>
            <input value={heartbeat} onChange={(e) => setHeartbeat(e.target.value)} inputMode="numeric" />
          </Field>
          <Field
            label="ExtensionSettings que a empresa já distribui (JSON)"
            hint={
              format.endsWith('_reg')
                ? 'Opcional: entra no arquivo junto com a extensão. Vazio: o arquivo usa a lista de instalação forçada e não toca no ExtensionSettings.'
                : 'Cole se já existir: o navegador aceita um ExtensionSettings só, e o deste arquivo ficaria no lugar do atual.'
            }
            error={existingError}
          >
            <textarea value={existing} onChange={(e) => setExisting(e.target.value)} className="mono" rows={3} spellCheck={false} />
          </Field>
          <label className="check-inline">
            <input type="checkbox" checked={closePrivate} onChange={(e) => setClosePrivate(e.target.checked)} /> Desligar a janela anônima e o modo convidado, onde a
            extensão não roda
          </label>
          <InlineError error={error} />
          {done ? (
            <p className="state state-success" role="status">
              Arquivo {done} baixado.
            </p>
          ) : null}
          <div className="button-row">
            <button type="submit" className="btn btn-primary" disabled={busy || !hbOk || !!existingError}>
              {busy ? 'Gerando…' : 'Baixar o artefato'}
            </button>
          </div>
        </form>
      )}
    </Card>
  );
}

function TokensCard() {
  const list = useAsync((signal) => browserApi.tokens(signal), []);
  const [issued, setIssued] = useState<string | null>(null);
  return (
    <Card
      title="Token de ingestão"
      subtitle="Um por organização, só para a extensão relatar decisões e batimentos. Emitir um novo dá 7 dias ao anterior para a redistribuição."
      flush
    >
      <div className="ai-card-pad">
        {issued ? (
          <div className="state state-success" role="status">
            <p>Copie agora: o token não aparece de novo.</p>
            <p>
              <Mono>{issued}</Mono> <CopyButton value={issued} label="Copiar o token" className="btn btn-small" />
            </p>
          </div>
        ) : null}
        <div className="button-row">
          <ConfirmButton
            tone="primary"
            label="Emitir token…"
            title="Emitir um token de ingestão"
            confirmLabel="Emitir"
            description={<p>O token vigente passa a vencer em 7 dias. Redistribua o artefato de gestão com o token novo antes disso.</p>}
            onConfirm={async () => {
              const r = await browserApi.issueToken();
              setIssued(r.token);
              return r;
            }}
            onDone={list.reload}
          />
        </div>
      </div>
      <Loadable state={list} skeleton="table">
        {(d) =>
          d.items.length === 0 ? (
            <p className="ai-card-pad muted">Nenhum token emitido.</p>
          ) : (
            <div className="table-wrap">
              <CardTable className="table table-dense">
                <caption className="sr-only">Tokens de ingestão, do mais recente</caption>
                <thead>
                  <tr>
                    <th scope="col">Token</th>
                    <th scope="col">Estado</th>
                    <th scope="col">Último uso</th>
                    <th scope="col">
                      <span className="sr-only">Ações</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((t) => (
                    <tr key={t.id}>
                      <td className="cell-stack">
                        <Mono>{t.prefix}…</Mono>
                        <div className="cell-sub">
                          emitido <Time value={t.created_at} />
                        </div>
                      </td>
                      <td className="cell-stack">
                        <Badge tone={TOKEN_STATE_TONE[t.state]}>{TOKEN_STATE_LABEL[t.state]}</Badge>
                        {t.state === 'expiring' && t.expires_at ? (
                          <div className="cell-sub">
                            vence <Time value={t.expires_at} />
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <Time value={t.last_used_at} fallback="nunca" />
                      </td>
                      <td>
                        {t.state === 'active' || t.state === 'expiring' ? (
                          <ConfirmButton
                            small
                            quietTrigger
                            tone="danger"
                            label="Revogar…"
                            triggerLabel={`Revogar o token ${t.prefix}`}
                            title="Revogar o token de ingestão"
                            confirmLabel="Revogar"
                            description={<p>As extensões com este token deixam de relatar na hora (a cobertura vira extensão inativa depois de 3 batimentos).</p>}
                            onConfirm={() => browserApi.revokeToken(t.id)}
                            onDone={list.reload}
                          />
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
          )
        }
      </Loadable>
    </Card>
  );
}
