/**
 * Integrações: the service accounts of the SIEM collector and of the API v1 (docs/features/api-v1.md), with their
 * scopes, role, device groups, hourly cap, last use, rotation and the organization's automation pause.
 */
import { useState, type FormEvent } from 'react';
import { integrationsApi, type ServiceAccount, type ServiceRole, type ServiceScope } from '../../api/integrations';
import { groupsApi, policiesApi } from '../../api/policies';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { SecretReveal } from '../../components/SecretReveal';
import { Badge, Button, Card, Field, InlineError, Loadable, Mono, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { CardTable } from '../../components/CardTable';

type ScopeGroup = { title: string; items: { id: ServiceScope; label: string }[] };

export const SCOPE_GROUPS: ScopeGroup[] = [
  {
    title: 'Leitura',
    items: [
      { id: 'alerts:read', label: 'Detecções' },
      { id: 'cases:read', label: 'Casos' },
      { id: 'devices:read', label: 'Dispositivos' },
      { id: 'actions:read', label: 'Ações de resposta e resultados' },
      { id: 'events:read', label: 'Eventos das fontes escolhidas (coletor SIEM)' },
    ],
  },
  {
    title: 'Escrita',
    items: [
      { id: 'alerts:write', label: 'Tratar detecções (status, responsável, notas)' },
      { id: 'cases:write', label: 'Tratar casos' },
    ],
  },
  {
    title: 'Resposta',
    items: [
      { id: 'response:contain', label: 'Conter: isolar host ou contêiner' },
      { id: 'response:remediate', label: 'Remediar: encerrar processo, apagar arquivo, varredura, quarentena' },
      { id: 'response:collect', label: 'Coletar: arquivos, diagnóstico, consulta ao vivo' },
    ],
  },
];

const SCOPE_LABEL = Object.fromEntries(SCOPE_GROUPS.flatMap((g) => g.items.map((i) => [i.id, i.label]))) as Record<
  ServiceScope,
  string
>;
const ROLE_LABEL: Record<ServiceRole, string> = { viewer: 'Leitor', analyst: 'Analista', responder: 'Respondente' };

/** The least role every chosen scope needs (the API refuses a lower one). */
export function neededRole(scopes: ServiceScope[]): ServiceRole {
  if (scopes.some((s) => s.startsWith('response:'))) return 'responder';
  if (scopes.some((s) => s === 'alerts:write' || s === 'cases:write' || s === 'cases:read')) return 'analyst';
  return 'viewer';
}

const split = (value: string) => value.split(/[\s,]+/).filter(Boolean);

function GroupPicker({ value, onChange }: { value: string[] | null; onChange: (next: string[] | null) => void }) {
  const groups = useAsync((signal) => groupsApi.list(signal), []);
  const all = value === null;
  return (
    <fieldset className="stack-tight">
      <legend>Dispositivos em que pode agir</legend>
      <label className="check">
        <input type="checkbox" checked={all} onChange={(e) => onChange(e.target.checked ? null : [])} /> Todos os
        dispositivos
      </label>
      {!all ? (
        <Loadable state={groups} loadingText="Carregando os grupos…">
          {(data) => (
            <div className="stack-tight">
              {data.items.map((g) => (
                <label className="check" key={g.id}>
                  <input
                    type="checkbox"
                    checked={value.includes(g.id)}
                    onChange={(e) => onChange(e.target.checked ? [...value, g.id] : value.filter((id) => id !== g.id))}
                  />{' '}
                  {g.name}
                </label>
              ))}
            </div>
          )}
        </Loadable>
      ) : null}
    </fieldset>
  );
}

function CreateAccount({ onClose, onCreated }: { onClose: () => void; onCreated: (token: string) => void }) {
  const [name, setName] = useState('');
  const [scopes, setScopes] = useState<ServiceScope[]>([]);
  const [feeds, setFeeds] = useState('');
  const [networks, setNetworks] = useState('');
  const [days, setDays] = useState(90);
  const [groups, setGroups] = useState<string[] | null>(null);
  const [cap, setCap] = useState(20);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  const withEvents = scopes.includes('events:read');
  const responds = scopes.some((s) => s.startsWith('response:'));
  const role = neededRole(scopes);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || !scopes.length) return;
    setBusy(true);
    setError(undefined);
    try {
      const { token } = await integrationsApi.create({
        name: name.trim(),
        scopes,
        feeds: withEvents ? split(feeds) : [],
        ip_allowlist: split(networks),
        expires_in_days: days,
        max_role: role,
        device_group_ids: responds ? groups : null,
        action_cap_per_hour: cap,
      });
      onCreated(token);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="Nova conta de serviço" onClose={() => { if (!busy) onClose(); }}>
      <form className="stack" onSubmit={(event) => void submit(event)}>
        <Field label="Nome"><input required maxLength={100} value={name} onChange={(event) => setName(event.target.value)} /></Field>
        {SCOPE_GROUPS.map((group) => (
          <fieldset className="stack-tight" key={group.title}>
            <legend>{group.title}</legend>
            {group.items.map(({ id, label }) => (
              <label className="check" key={id}>
                <input type="checkbox" checked={scopes.includes(id)} onChange={(event) =>
                  setScopes((old) => event.target.checked ? [...old, id] : old.filter((scope) => scope !== id))
                } /> {label}
              </label>
            ))}
          </fieldset>
        ))}
        {scopes.length ? (
          <p className="muted small">
            A conta age com o papel <strong>{ROLE_LABEL[role]}</strong>, o menor que as permissões escolhidas exigem.
          </p>
        ) : null}
        {withEvents ? <Field label="Fontes de eventos" hint="Use os nomes do Data Lake, separados por vírgula. Por exemplo, priv_authentication_events, process_events.">
          <input required value={feeds} onChange={(event) => setFeeds(event.target.value)} />
        </Field> : null}
        {responds ? (
          <>
            <GroupPicker value={groups} onChange={setGroups} />
            <Field label="Limite de contenções e remediações por hora" hint="Protege contra um playbook com defeito. 0 bloqueia essas ações.">
              <input type="number" required min={0} max={1000} value={cap} onChange={(event) => setCap(Number(event.target.value))} />
            </Field>
          </>
        ) : null}
        <Field label="Redes de origem (opcional)" hint="Endereços IP ou redes CIDR, separados por vírgula. Em branco, aceita qualquer origem.">
          <input value={networks} onChange={(event) => setNetworks(event.target.value)} />
        </Field>
        <Field label="Validade em dias">
          <input type="number" required min={1} max={365} value={days} onChange={(event) => setDays(Number(event.target.value))} />
        </Field>
        <InlineError error={error} />
        <div className="modal-actions">
          <Button disabled={busy} onClick={onClose}>Cancelar</Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!scopes.length || !name.trim() || (responds && groups !== null && !groups.length)}>Criar conta</Button>
        </div>
      </form>
    </Modal>
  );
}

function EditAccount({ account, onClose, onSaved }: { account: ServiceAccount; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(account.name);
  const [networks, setNetworks] = useState(account.ip_allowlist.join(', '));
  const [groups, setGroups] = useState<string[] | null>(account.device_group_ids);
  const [cap, setCap] = useState(account.action_cap_per_hour);
  const [days, setDays] = useState<number | ''>('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  const responds = account.scopes.some((s) => s.startsWith('response:'));
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await integrationsApi.update(account.id, {
        name: name.trim(),
        ip_allowlist: split(networks),
        ...(responds ? { device_group_ids: groups, action_cap_per_hour: cap } : {}),
        ...(days ? { expires_in_days: days } : {}),
      });
      onSaved();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title={`Editar ${account.name}`} onClose={() => { if (!busy) onClose(); }}>
      <form className="stack" onSubmit={(event) => void submit(event)}>
        <p className="muted small">Permissões e papel não mudam: para outro poder, crie outra conta e revogue esta.</p>
        <Field label="Nome"><input required maxLength={100} value={name} onChange={(event) => setName(event.target.value)} /></Field>
        {responds ? (
          <>
            <GroupPicker value={groups} onChange={setGroups} />
            <Field label="Limite de contenções e remediações por hora">
              <input type="number" required min={0} max={1000} value={cap} onChange={(event) => setCap(Number(event.target.value))} />
            </Field>
          </>
        ) : null}
        <Field label="Redes de origem (opcional)" hint="Em branco, aceita qualquer origem.">
          <input value={networks} onChange={(event) => setNetworks(event.target.value)} />
        </Field>
        <Field label="Nova validade em dias (opcional)" hint="Contada a partir de agora, até 365 dias.">
          <input type="number" min={1} max={365} value={days} onChange={(event) => setDays(event.target.value ? Number(event.target.value) : '')} />
        </Field>
        <InlineError error={error} />
        <div className="modal-actions">
          <Button disabled={busy} onClick={onClose}>Cancelar</Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!name.trim() || (responds && groups !== null && !groups.length)}>Salvar</Button>
        </div>
      </form>
    </Modal>
  );
}

function AutomationPause() {
  const notify = useNotify();
  const settings = useAsync((signal) => policiesApi.settings(signal), []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const toggle = async (next: boolean) => {
    setBusy(true);
    setError(null);
    try {
      await policiesApi.saveSettings({ automation_paused: next });
      notify('success', next ? 'Automação pausada: as contas de serviço só leem.' : 'Automação retomada.');
      settings.reload();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Pausar a automação">
      <Loadable state={settings} loadingText="Carregando…">
        {(s) => (
          <div className="stack-tight">
            <label className="check">
              <input type="checkbox" role="switch" checked={!!s.automation_paused} disabled={busy}
                onChange={(e) => void toggle(e.target.checked)} />{' '}
              Pausar todas as escritas das contas de serviço
            </label>
            <p className="field-hint">
              Use durante um incidente com a própria automação. Ligado, a API v1 recusa qualquer alteração e ação de
              resposta das contas de serviço (423); a leitura continua.
            </p>
            <InlineError error={error} />
          </div>
        )}
      </Loadable>
    </Card>
  );
}

function access(account: ServiceAccount) {
  return (
    <>
      <div className="badge-row">{account.scopes.map((s) => <Badge key={s} tone="neutral">{SCOPE_LABEL[s] ?? s}</Badge>)}</div>
      {account.feeds.length ? <div className="badge-row">{account.feeds.map((feed) => <Mono key={feed}>{feed}</Mono>)}</div> : null}
      <div className="muted small">
        Papel {ROLE_LABEL[account.max_role] ?? account.max_role}
        {account.scopes.some((s) => s.startsWith('response:'))
          ? ` · ${account.device_group_ids === null ? 'todos os dispositivos' : `${account.device_group_ids.length} grupo(s)`} · até ${account.action_cap_per_hour} ações/h`
          : null}
      </div>
      {account.ip_allowlist.length ? <span className="muted small">{account.ip_allowlist.join(', ')}</span> : null}
    </>
  );
}

export function IntegrationsPage() {
  usePageTitle('Integrações');
  const accounts = useAsync((signal) => integrationsApi.list(signal), []);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<ServiceAccount>();
  const [token, setToken] = useState<string>();
  return (
    <>
      <PageHeader title="Integrações" subtitle="Contas de serviço para SIEM, SOAR e scripts: o que cada uma lê, trata e pode responder."
        actions={<Button icon="plus" variant="primary" onClick={() => setCreating(true)}>Nova conta de serviço</Button>} />
      <Card title="Contas de serviço">
        <Loadable state={accounts} isEmpty={(data) => !data.items.length} empty="Crie uma conta para conectar um SIEM, um SOAR ou um script.">
          {(data) => (
            <div className="table-wrap" role="region" aria-label="Contas de serviço" tabIndex={0}>
              <CardTable className="table table-dense">
                <thead><tr><th scope="col">Nome</th><th scope="col">Acesso</th><th scope="col">Estado</th><th scope="col">Último uso</th><th scope="col">Expira em</th><th scope="col">Ações</th></tr></thead>
                <tbody>{data.items.map((account) => {
                  const active = !account.revoked_at && Date.parse(account.expires_at) > Date.now();
                  return <tr key={account.id}>
                    <td><strong>{account.name}</strong></td>
                    <td>{access(account)}</td>
                    <td>
                      <Badge tone={active ? 'success' : 'neutral'}>{active ? 'Ativa' : account.revoked_at ? 'Revogada' : 'Expirada'}</Badge>
                      {active && account.previous_expires_at ? <div className="muted small">Token anterior vale até <Time value={account.previous_expires_at} /></div> : null}
                    </td>
                    <td>{account.last_used_at ? <><Time value={account.last_used_at} />{account.last_used_ip ? <div className="muted small">{account.last_used_ip}</div> : null}</> : <span className="muted">Nunca</span>}</td>
                    <td><Time value={account.expires_at} /></td>
                    <td>{active ? <span className="button-row">
                      <Button size="sm" onClick={() => setEditing(account)}>Editar</Button>
                      <ConfirmButton small label="Trocar token" title={`Trocar o token de ${account.name}?`}
                        description="Um token novo é exibido uma vez. O atual continua valendo por 24 horas, para você atualizar a integração sem interrupção."
                        confirmLabel="Gerar token novo" onConfirm={() => integrationsApi.rotate(account.id, 24)}
                        onDone={(result) => { setToken((result as { token: string }).token); accounts.reload(); }} />
                      <ConfirmButton small label="Revogar" title={`Revogar ${account.name}?`}
                        description="A integração perde acesso assim que a revogação for registrada."
                        confirmLabel="Revogar acesso" tone="danger" onConfirm={() => integrationsApi.revoke(account.id)}
                        onDone={accounts.reload} />
                    </span> : null}</td>
                  </tr>;
                })}</tbody>
              </CardTable>
            </div>
          )}
        </Loadable>
      </Card>
      <AutomationPause />
      <Card title="Como usar">
        <div className="stack-tight">
          <p>Envie o token como <Mono>Authorization: Bearer</Mono>. O contrato completo está em <Mono>GET /api/v1/openapi.json</Mono>.</p>
          <div><Mono>/api/v1/alerts</Mono>, <Mono>/api/v1/cases</Mono>, <Mono>/api/v1/devices</Mono>, <Mono>/api/v1/actions</Mono> · SOAR e scripts</div>
          <div><Mono>POST /api/v1/devices/&#123;id&#125;/actions</Mono> · exige o cabeçalho <Mono>Idempotency-Key</Mono></div>
          <div><Mono>GET /api/integrations/v1/alerts</Mono> e <Mono>/events</Mono> · coletor SIEM, com janela UTC <Mono>from</Mono> e <Mono>to</Mono></div>
          <p className="muted">Dispositivos com a tag <Mono>segark.protected=true</Mono> nunca são contidos nem remediados por automação.</p>
        </div>
      </Card>
      {creating ? <CreateAccount onClose={() => setCreating(false)} onCreated={(value) => {
        setCreating(false); setToken(value); accounts.reload();
      }} /> : null}
      {editing ? <EditAccount account={editing} onClose={() => setEditing(undefined)} onSaved={() => {
        setEditing(undefined); accounts.reload();
      }} /> : null}
      {token ? <Modal title="Credencial da integração" explicitCloseOnly onClose={() => setToken(undefined)}>
        <SecretReveal title="Token de serviço" value={token} onDismiss={() => setToken(undefined)} />
      </Modal> : null}
    </>
  );
}
