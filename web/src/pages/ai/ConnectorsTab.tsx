import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import {
  aiIdentityApi,
  type ConfigField,
  type Connector,
  type ConnectorKind,
  type ConnectorMode,
  type ConnectorSpec,
  type SyncResult,
} from '../../api/aiIdentity';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Icon } from '../../components/icons';
import { PasswordInput } from '../../components/PasswordInput';
import { Button, Card, EmptyState, Field, InlineError, KeyValue, Loadable, Mono, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { HEALTH_LABEL, RESOURCE_STATUS_LABEL, connectorKindLabel } from './aiIdentityLabels';
import { HealthText } from './aiIdentityParts';
import './ai.css';

/**
 * "Conectores" (fase 3B): the provider connectors, their health per resource (the first rule of contract §9.1 that
 * applies), and, for an administrator, creating one from its declaration (`GET /api/ai/connectors/kinds`), storing the
 * read credential (write-only: only when and its last characters come back), enabling it and syncing now.
 */
export function ConnectorsTab() {
  const [params, setParams] = useSearchParams();
  const list = useAsync((signal) => aiIdentityApi.connectors(signal), []);
  const kinds = useAsync((signal) => aiIdentityApi.kinds(signal), []);
  const creating = params.get('novo') === '1';
  const [created, setCreated] = useState<string | null>(null);
  const setCreating = (on: boolean) => {
    const next = new URLSearchParams(params);
    if (on) next.set('novo', '1');
    else next.delete('novo');
    setParams(next, { replace: true });
  };
  const replace = (c: Connector) =>
    list.setData((d) => (d ? { ...d, items: d.items.some((i) => i.id === c.id) ? d.items.map((i) => (i.id === c.id ? c : i)) : [...d.items, c] } : d));
  const specOf = (kind: string) => kinds.data?.items.find((s) => s.kind === kind);
  return (
    <>
      <p className="ai-lead">
        Os conectores só leem os provedores. Uma fonte sem permissão, parcial ou atrasada deixa os estados que dependem dela com
        cobertura insuficiente: nunca vira inativo, órfão ou dormente.
      </p>
      <Loadable state={list} skeleton="card">
        {(d) => (
          <div className="stack">
            {d.can_manage ? (
              creating ? (
                <NewConnector
                  specs={kinds.data?.items ?? []}
                  specsError={kinds.error}
                  onCancel={() => setCreating(false)}
                  onCreated={(c) => {
                    replace(c);
                    setCreated(c.id);
                    setCreating(false);
                  }}
                />
              ) : (
                <div className="button-row">
                  <Button variant="primary" icon="plus" onClick={() => setCreating(true)}>
                    Adicionar conector
                  </Button>
                </div>
              )
            ) : null}
            {d.items.length === 0 ? (
              creating ? null : (
                <EmptyState icon="plug" title="Nenhum conector configurado">
                  {d.can_manage
                    ? 'Adicione um conector do Entra ID ou do Copilot Studio e grave a credencial de leitura: o inventário de agentes e identidades começa na primeira sincronização.'
                    : 'Um administrador configura os conectores do Entra ID e do Copilot Studio; o inventário de agentes e identidades começa na primeira sincronização.'}
                </EmptyState>
              )
            ) : (
              d.items.map((c) => (
                <ConnectorCard key={c.id} connector={c} spec={specOf(c.kind)} canManage={d.can_manage} justCreated={created === c.id} onChange={replace} />
              ))
            )}
          </div>
        )}
      </Loadable>
    </>
  );
}

const minutes = (n: number) =>
  n % 1440 === 0 ? plural(n / 1440, 'dia', 'dias') : n % 60 === 0 ? `${formatNumber(n / 60)} h` : `${formatNumber(n)} min`;

/** The hint of a configuration field: the declared help, and "one per line" for a list. */
function fieldHint(f: ConfigField): string | undefined {
  const help = f.help && f.help !== 'Um por linha.' ? f.help : '';
  return [f.type === 'list' ? 'Um por linha.' : '', help].filter(Boolean).join(' ') || undefined;
}

const CHANGE_LABEL: Record<string, string> = {
  principals: 'Identidades',
  agents: 'Agentes',
  grants: 'Concessões',
  owners: 'Responsáveis',
  usage: 'Uso',
};

// ----------------------------------------------------------------------------- one connector

function ConnectorCard({
  connector: c,
  spec,
  canManage,
  justCreated,
  onChange,
}: {
  connector: Connector;
  spec: ConnectorSpec | undefined;
  canManage: boolean;
  justCreated: boolean;
  onChange: (c: Connector) => void;
}) {
  const [result, setResult] = useState<SyncResult['result'] | null>(null);
  const headRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (justCreated) headRef.current?.focus();
  }, [justCreated]);
  const resourceLabel = (name: string) => c.health.resources.find((r) => r.name === name)?.label ?? spec?.resources.find((r) => r.name === name)?.label ?? name;
  return (
    <Card
      className="aiid-conn-card"
      title={c.name}
      subtitle={
        <>
          {connectorKindLabel(c.kind)} · {c.mode === 'live' ? 'leitura ao vivo' : 'provedor simulado'}
          {c.enabled ? null : <strong> · sincronização desabilitada</strong>}
        </>
      }
      actions={
        canManage ? (
          <>
            <SyncButton connector={c} onDone={(r) => { onChange(r.connector); setResult(r.result); }} />
            <EnableButton connector={c} onChange={onChange} />
          </>
        ) : null
      }
    >
      <div className="aiid-conn">
        {justCreated ? (
          <div className="state state-success" role="status" tabIndex={-1} ref={headRef}>
            Conector criado. Grave a credencial de leitura e sincronize para trazer o inventário.
          </div>
        ) : null}
        <div className="aiid-conn-health">
          <span className="aiid-conn-health-title">Saúde:</span> <HealthText health={c.health} />
          {c.health.reasons.length ? (
            <ul className="aiid-reasons">
              {c.health.reasons.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          ) : null}
        </div>
        {c.last_error ? (
          <p className="aiid-error-line">
            <Icon name="error" size={12} /> Último erro{c.last_error_code ? <> (<Mono>{c.last_error_code}</Mono>)</> : null}: {c.last_error}
          </p>
        ) : null}
        <KeyValue
          items={[
            ['Última tentativa', <Time key="a" value={c.last_attempt_at} fallback="nenhuma ainda" />],
            ['Último sucesso', <Time key="s" value={c.last_success_at} fallback="nenhum ainda" />],
            ['Sincroniza', `a cada ${minutes(c.sync_interval_min)}`],
            ['Atraso máximo', minutes(c.max_lag_min)],
            ['Janela de dormência', plural(c.dormancy_days, 'dia', 'dias')],
            [
              'Inventário',
              `${plural(c.counts.principals, 'identidade', 'identidades')}, ${plural(c.counts.agents, 'agente', 'agentes')}, ${plural(c.counts.grants, 'concessão', 'concessões')}`,
            ],
          ]}
        />
        {result ? <SyncOutcome result={result} label={resourceLabel} /> : null}
        {c.health.resources.length ? (
          <div className="table-wrap">
            <CardTable className="table table-dense">
              <caption className="aiid-caption">Recursos lidos</caption>
              <thead>
                <tr>
                  <th scope="col">Recurso</th>
                  <th scope="col">Situação</th>
                  <th scope="col">Última leitura completa</th>
                  <th scope="col" className="num">
                    Itens
                  </th>
                </tr>
              </thead>
              <tbody>
                {c.health.resources.map((r) => (
                  <tr key={r.name}>
                    <td className="cell-main">
                      {r.label}
                      <div className="cell-sub">{r.core ? 'essencial ao inventário' : 'complementar'}</div>
                    </td>
                    <td>
                      {r.status === 'complete' ? (
                        RESOURCE_STATUS_LABEL.complete
                      ) : (
                        <span className={r.status === 'skipped' || r.status === 'never' ? 'muted' : 'aiid-warn-text'}>
                          {r.status === 'skipped' || r.status === 'never' ? null : <Icon name="warning" size={12} />} {RESOURCE_STATUS_LABEL[r.status] ?? r.status}
                        </span>
                      )}
                      {r.message ? <div className="cell-sub">{r.message}</div> : null}
                    </td>
                    <td className="cell-stack">
                      <Time value={r.at} fallback="nunca" />
                    </td>
                    <td className="num">{r.count === null ? <span className="muted">—</span> : formatNumber(r.count)}</td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        ) : null}
        {canManage ? <CredentialSection connector={c} onChange={onChange} /> : null}
        {canManage && c.config && Object.keys(c.config).length ? (
          <Disclosure summary="Configuração">
            <KeyValue
              items={Object.entries(c.config).map(([k, v]) => [
                spec?.config_fields.find((f) => f.key === k)?.label ?? k,
                Array.isArray(v) ? v.join(', ') : typeof v === 'boolean' ? (v ? 'sim' : 'não') : String(v ?? ''),
              ])}
            />
          </Disclosure>
        ) : null}
        {spec ? (
          <Disclosure summary="O que este conector lê e com que permissão">
            <SpecView spec={spec} />
          </Disclosure>
        ) : null}
      </div>
    </Card>
  );
}

/** A native disclosure whose content is only rendered while open (nothing hidden keeps running or being read). */
function Disclosure({ summary, children }: { summary: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <details className="aiid-details" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>{summary}</summary>
      {open ? children : null}
    </details>
  );
}

function SyncButton({ connector: c, onDone }: { connector: Connector; onDone: (r: SyncResult) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      onDone(await aiIdentityApi.sync(c.id));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <span className="aiid-sync">
      <Button size="sm" icon="refresh" onClick={run} loading={busy} disabled={!c.enabled} title={c.enabled ? undefined : 'Habilite a sincronização antes.'}>
        {busy ? 'Sincronizando…' : 'Sincronizar agora'}
      </Button>
      <span className="sr-only" role="status">
        {busy ? `Sincronizando ${c.name}: aguarde o resultado.` : ''}
      </span>
      {error ? <InlineError error={error} /> : null}
    </span>
  );
}

function EnableButton({ connector: c, onChange }: { connector: Connector; onChange: (c: Connector) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  if (c.enabled) {
    return (
      <ConfirmButton
        small
        label="Desabilitar a sincronização"
        title={`Desabilitar a sincronização de ${c.name}`}
        description="O conector para de ler o provedor. O inventário fica, mas a saúde passa a atrasar e os estados que dependem dele ficam com cobertura insuficiente."
        confirmLabel="Desabilitar"
        onConfirm={() => aiIdentityApi.update(c.id, { enabled: false })}
        onDone={(r) => onChange(r as Connector)}
      />
    );
  }
  return (
    <>
      <Button
        size="sm"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            onChange(await aiIdentityApi.update(c.id, { enabled: true }));
          } catch (err) {
            setError(err);
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? 'Aguarde…' : 'Habilitar a sincronização'}
      </Button>
      {error ? <InlineError error={error} /> : null}
    </>
  );
}

function SyncOutcome({ result, label }: { result: SyncResult['result']; label: (name: string) => string }) {
  const status = HEALTH_LABEL[result.status as keyof typeof HEALTH_LABEL] ?? RESOURCE_STATUS_LABEL[result.status as keyof typeof RESOURCE_STATUS_LABEL] ?? result.status;
  const ok = result.status === 'ok' || result.status === 'complete';
  const changes = Object.entries(result.changes);
  const bad = Object.entries(result.resources).filter(([, r]) => r.status !== 'complete');
  return (
    <div className={`state ${ok ? 'state-success' : 'state-warning'} aiid-outcome`} role="status">
      <p>
        <strong>Sincronização concluída: {status.toLowerCase()}.</strong>
      </p>
      {changes.length ? (
        <ul>
          {changes.map(([k, v]) => (
            <li key={k}>
              {CHANGE_LABEL[k] ?? label(k)}: {plural(v.added, 'novo', 'novos')}, {plural(v.updated, 'atualizado', 'atualizados')},{' '}
              {plural(v.removed, 'removido', 'removidos')}
            </li>
          ))}
        </ul>
      ) : (
        <p>Nada mudou no inventário.</p>
      )}
      {bad.length ? (
        <ul>
          {bad.map(([k, r]) => (
            <li key={k}>
              {label(k)}: {RESOURCE_STATUS_LABEL[r.status as keyof typeof RESOURCE_STATUS_LABEL] ?? r.status}
              {r.message ? ` · ${r.message}` : ''}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function CredentialSection({ connector: c, onChange }: { connector: Connector; onChange: (c: Connector) => void }) {
  const id = useId();
  const [secret, setSecret] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);
  const read = c.credential?.read ?? null;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!secret) return;
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      const next = await aiIdentityApi.setCredential(c.id, secret);
      setSecret('');
      setSaved(true);
      onChange(next);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  if (c.mode === 'simulated') {
    return (
      <section className="aiid-cred" aria-labelledby={`${id}-t`}>
        <h3 id={`${id}-t`} className="aiid-h3">
          Credencial de leitura
        </h3>
        <p className="muted">Provedor simulado com dados fictícios: não usa credencial, e nenhuma chamada sai da plataforma.</p>
      </section>
    );
  }
  return (
    <section className="aiid-cred" aria-labelledby={`${id}-t`}>
      <h3 id={`${id}-t`} className="aiid-h3">
        Credencial de leitura
      </h3>
      <p>
        {read ? (
          <>
            Guardada em <Time value={read.set_at} />
            {read.hint ? (
              <>
                , termina em <Mono>…{read.hint}</Mono>
              </>
            ) : null}
            {read.expires_at ? (
              <>
                ; vence em <Time value={read.expires_at} />
              </>
            ) : null}
            .
          </>
        ) : (
          <span className="aiid-warn-text">
            <Icon name="warning" size={12} /> Nenhuma credencial de leitura guardada.
          </span>
        )}{' '}
        <span className="muted">O segredo não é mostrado de novo, nem aqui nem em nenhum registro.</span>
      </p>
      <form className="inline-form" onSubmit={submit}>
        <Field label={read ? 'Novo segredo (substitui o guardado)' : 'Segredo do aplicativo de leitura'}>
          <PasswordInput id={`${id}-secret`} value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" spellCheck={false} />
        </Field>
        <Button type="submit" disabled={busy || !secret}>
          {busy ? 'Gravando…' : read ? 'Trocar a credencial de leitura' : 'Gravar a credencial de leitura'}
        </Button>
      </form>
      {saved ? (
        <p className="aiid-ok" role="status">
          <Icon name="success" size={12} /> Credencial gravada e cifrada.
        </p>
      ) : null}
      <InlineError error={error} />
      <p className="muted small">Credencial de resposta: não usada nesta fase. O conector não pede nem guarda permissão de escrita.</p>
    </section>
  );
}

// ----------------------------------------------------------------------------- the declaration

export function SpecView({ spec, headingLevel = 3 }: { spec: ConnectorSpec; headingLevel?: 3 | 4 }) {
  const H = `h${headingLevel}` as 'h3' | 'h4';
  const label = (name: string) => spec.resources.find((r) => r.name === name)?.label ?? name;
  return (
    <div className="aiid-spec">
      <KeyValue
        items={[
          ['Escopo nativo', spec.native_scope],
          ['Responsáveis', spec.owners],
          ['Identidade de execução', spec.execution_identity],
          ['Conectores vinculados', spec.linked_connectors],
          ['Eventos de uso', spec.usage_events],
          ['Paginação e cursor', `${spec.pagination} ${spec.cursor}`],
          ['Limites do provedor', spec.rate_limits],
          ['Exclusões', spec.exclusions.length ? spec.exclusions.join(' ') : null],
          ['Falhas', spec.failures],
          ['Atraso máximo padrão', minutes(spec.max_lag_default_min)],
        ].filter(([, v]) => v) as [string, string][]}
      />
      <H className="aiid-h3">Privilégio mínimo de leitura</H>
      <div className="table-wrap">
        <CardTable className="table table-dense">
          <caption className="sr-only">Permissões de leitura de {spec.title}</caption>
          <thead>
            <tr>
              <th scope="col">Recurso</th>
              <th scope="col">Permissão</th>
              <th scope="col">Exigida</th>
            </tr>
          </thead>
          <tbody>
            {spec.read_permissions.map((p) => (
              <tr key={`${p.resource}:${p.permission}`}>
                <td>{label(p.resource)}</td>
                <td>
                  <Mono>{p.permission}</Mono>
                  {p.note ? <div className="cell-sub">{p.note}</div> : null}
                </td>
                <td>{p.optional ? 'Opcional' : 'Sim'}</td>
              </tr>
            ))}
          </tbody>
        </CardTable>
      </div>
      <H className="aiid-h3">Permissões de resposta (fase futura)</H>
      <p className="muted small">Separadas e não solicitadas agora: o conector não pede nem usa estas permissões.</p>
      {spec.response_permissions.length ? (
        <ul className="aiid-reasons">
          {spec.response_permissions.map((p) => (
            <li key={`${p.action}:${p.permission}`}>
              {p.action}: <Mono>{p.permission}</Mono>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted small">Nenhuma declarada para este tipo.</p>
      )}
    </div>
  );
}

// ----------------------------------------------------------------------------- create

function NewConnector({
  specs,
  specsError,
  onCancel,
  onCreated,
}: {
  specs: ConnectorSpec[];
  specsError: unknown;
  onCancel: () => void;
  onCreated: (c: Connector) => void;
}) {
  const id = useId();
  const titleRef = useRef<HTMLHeadingElement>(null);
  const [kind, setKind] = useState<ConnectorKind | ''>(specs[0]?.kind ?? '');
  const [name, setName] = useState('');
  const [mode, setMode] = useState<ConnectorMode>('live');
  const [config, setConfig] = useState<Record<string, string | boolean>>({});
  const [every, setEvery] = useState('60');
  const [lag, setLag] = useState('');
  const [dormancy, setDormancy] = useState('30');
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => titleRef.current?.focus(), []);
  useEffect(() => {
    if (!kind && specs[0]) setKind(specs[0].kind);
  }, [kind, specs]);
  const spec = specs.find((s) => s.kind === kind);
  const missing = (key: string) => {
    const v = config[key];
    return typeof v === 'string' ? v.trim() === '' : v === undefined;
  };
  const errors: Record<string, string> = {};
  if (!name.trim()) errors.name = 'Dê um nome ao conector.';
  for (const f of spec?.config_fields ?? []) if (f.required && f.type !== 'bool' && missing(f.key)) errors[f.key] = `Preencha ${f.label.toLowerCase()}.`;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (!spec || Object.keys(errors).length) return;
    const out: Record<string, unknown> = {};
    for (const f of spec.config_fields) {
      const v = config[f.key];
      if (v === undefined || v === '') continue;
      if (f.type === 'list') out[f.key] = String(v).split('\n').map((s) => s.trim()).filter(Boolean);
      else if (f.type === 'number') out[f.key] = Number(v);
      else out[f.key] = typeof v === 'string' ? v.trim() : v;
    }
    setBusy(true);
    setError(null);
    try {
      onCreated(
        await aiIdentityApi.create({
          kind: spec.kind,
          name: name.trim(),
          mode,
          config: out,
          ...(every ? { sync_interval_min: Number(every) } : {}),
          ...(lag ? { max_lag_min: Number(lag) } : {}),
          ...(dormancy ? { dormancy_days: Number(dormancy) } : {}),
        }),
      );
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  const err = (key: string) => (tried ? errors[key] : undefined);
  return (
    <section className="card aiid-new" aria-labelledby={`${id}-t`}>
      <div className="card-head">
        <h2 id={`${id}-t`} ref={titleRef} tabIndex={-1}>
          Novo conector
        </h2>
      </div>
      {specsError ? <InlineError error={specsError} /> : null}
      <form className="stack" onSubmit={submit} noValidate>
        <div className="aiid-form-grid">
          <Field label="Provedor" required>
            <select value={kind} onChange={(e) => { setKind(e.target.value as ConnectorKind); setConfig({}); setLag(''); }} required>
              {specs.map((s) => (
                <option key={s.kind} value={s.kind}>
                  {s.title}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Nome" required error={err('name')} hint="Único no tenant; aparece nas listas e no detalhe.">
            <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={120} />
          </Field>
        </div>
        <Segmented
          legend="Modo"
          value={mode}
          onChange={setMode}
          options={[
            { value: 'live', label: 'Ao vivo: lê o provedor' },
            { value: 'simulated', label: 'Simulado: provedor fictício (fora de produção)' },
          ]}
        />
        {spec ? (
          <>
            <fieldset className="aiid-fieldset">
              <legend>Configuração do {connectorKindLabel(spec.kind)}</legend>
              <div className="aiid-form-grid">
                {spec.config_fields.map((f) =>
                  f.type === 'bool' ? (
                    <label key={f.key} className="check">
                      <input type="checkbox" checked={config[f.key] === true} onChange={(e) => setConfig({ ...config, [f.key]: e.target.checked })} /> {f.label}
                    </label>
                  ) : (
                    <Field key={f.key} label={f.label} required={f.required} error={err(f.key)} hint={fieldHint(f)}>
                      {f.type === 'list' ? (
                        <textarea rows={3} value={String(config[f.key] ?? '')} onChange={(e) => setConfig({ ...config, [f.key]: e.target.value })} />
                      ) : (
                        <input
                          type={f.type === 'date' ? 'date' : f.type === 'number' ? 'number' : 'text'}
                          inputMode={f.type === 'number' ? 'numeric' : undefined}
                          value={String(config[f.key] ?? '')}
                          onChange={(e) => setConfig({ ...config, [f.key]: e.target.value })}
                          required={f.required}
                          spellCheck={false}
                        />
                      )}
                    </Field>
                  ),
                )}
              </div>
            </fieldset>
            <fieldset className="aiid-fieldset">
              <legend>Leitura</legend>
              <div className="aiid-form-grid aiid-form-grid-3">
                <Field label="Sincronizar a cada (min)">
                  <input type="number" inputMode="numeric" min={5} value={every} onChange={(e) => setEvery(e.target.value)} />
                </Field>
                <Field label="Atraso máximo (min)" hint={`Padrão do provedor: ${minutes(spec.max_lag_default_min)}.`}>
                  <input type="number" inputMode="numeric" min={1} value={lag} placeholder={String(spec.max_lag_default_min)} onChange={(e) => setLag(e.target.value)} />
                </Field>
                <Field label="Janela de dormência (dias)">
                  <input type="number" inputMode="numeric" min={1} value={dormancy} onChange={(e) => setDormancy(e.target.value)} />
                </Field>
              </div>
            </fieldset>
            <section className="aiid-spec-box" aria-labelledby={`${id}-spec`}>
              <h3 id={`${id}-spec`} className="aiid-h3">
                Declaração do conector: {spec.title}
              </h3>
              <SpecView spec={spec} headingLevel={4} />
            </section>
          </>
        ) : null}
        <InlineError error={error} />
        {tried && Object.keys(errors).length ? (
          <p className="field-error" role="alert">
            Corrija {plural(Object.keys(errors).length, 'campo destacado', 'campos destacados')} para criar o conector.
          </p>
        ) : null}
        <div className="button-row">
          <Button type="submit" variant="primary" disabled={busy || !spec}>
            {busy ? 'Criando…' : 'Criar o conector'}
          </Button>
          <Button type="button" onClick={onCancel} disabled={busy}>
            Cancelar
          </Button>
        </div>
      </form>
    </section>
  );
}
