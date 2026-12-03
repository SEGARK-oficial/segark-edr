/**
 * "Grupos de dispositivos": what policies target. Static groups hold
 * the hosts an administrator adds (a host is in one static group; removing it puts it back in "default");
 * dynamic groups take their members from a rule (system, device type, hostname, tag).
 */
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import {
  groupsApi,
  type DeviceGroup,
  type DeviceGroupDetail,
  type GroupKind,
  type GroupRule,
} from '../../api/policies';
import type { Device } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import {
  DEVICE_TYPE_SINGULAR,
  DeviceTypeBadge,
  HostCounts,
  LinuxMark,
  WindowsMark,
} from '../../components/policy/PolicyBadges';
import { SidePanel } from '../../components/SidePanel';
import { Badge, Card, Field, InlineError, Loadable, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { POLICY_TYPE_LABEL } from '../policies/policyLabels';
import './groups.css';
import { plural } from '../../lib/format';

const KIND_LABEL: Record<GroupKind, string> = { static: 'Estático', dynamic: 'Dinâmico' };

/** "Linux · Servidor · nome web-* · tag env:prod". */
export function ruleText(rule: GroupRule | null | undefined): string {
  if (!rule) return '—';
  const parts: string[] = [];
  if (rule.os) parts.push(rule.os === 'linux' ? 'Linux' : 'Windows');
  if (rule.device_type) parts.push(DEVICE_TYPE_SINGULAR[rule.device_type]);
  if (rule.hostname) parts.push(`nome ${rule.hostname}`);
  if (rule.tag) parts.push(`tag ${rule.tag}`);
  return parts.join(' · ') || '—';
}

export function DeviceGroupsPanel() {
  const auth = useAuth();
  const isAdmin = auth.can('admin');
  const list = useAsync((signal) => groupsApi.list(signal), []);
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<string | null>(null);

  return (
    <div className="stack">
      <div className="grp-intro">
        <p className="field-hint">
          Grupos reúnem hosts para receber as mesmas políticas. <strong>Estático</strong>: você escolhe os hosts (cada
          host fica em um grupo estático; ao sair, volta para “default”). <strong>Dinâmico</strong>: os hosts entram
          sozinhos por uma regra (sistema, servidor ou estação, nome, tag). Na política, a aba “Aplica-se a” escolhe os
          grupos.
        </p>
        {isAdmin && !creating ? (
          <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>
            Novo grupo
          </button>
        ) : null}
      </div>
      {creating ? (
        <CreateGroup
          onCancel={() => setCreating(false)}
          onCreated={(g) => {
            setCreating(false);
            list.reload();
            setOpen(g.id);
          }}
        />
      ) : null}
      <Loadable state={list} isEmpty={(d) => d.items.length === 0} empty="Nenhum grupo de dispositivos.">
        {(d) => (
          <div className="table-wrap">
            <table className="table grp-table">
              <caption className="sr-only">Grupos de dispositivos</caption>
              <thead>
                <tr>
                  <th scope="col">Grupo</th>
                  <th scope="col">Tipo</th>
                  <th scope="col">Hosts</th>
                  <th scope="col">Servidores / estações</th>
                  <th scope="col">Políticas que usam</th>
                  <th scope="col">Última alteração</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((g) => (
                  <tr key={g.id} className={open === g.id ? 'grp-row-open' : undefined}>
                    <td>
                      <button type="button" className="link-button grp-name" onClick={() => setOpen(g.id)}>
                        {g.name}
                      </button>
                      {g.is_default ? (
                        <span className="muted small"> (padrão de novos hosts)</span>
                      ) : null}
                      {g.description ? <div className="muted small">{g.description}</div> : null}
                    </td>
                    <td>
                      <Badge tone={g.kind === 'dynamic' ? 'info' : 'neutral'}>{KIND_LABEL[g.kind]}</Badge>
                      {g.kind === 'dynamic' ? <div className="muted small">{ruleText(g.rule)}</div> : null}
                    </td>
                    <td>
                      <HostCounts counts={g.devices} />
                    </td>
                    <td className="small">
                      {g.devices.servers} / {g.devices.workstations}
                    </td>
                    <td>
                      {g.policies.length ? (
                        <span className="grp-policies">
                          {g.policies.slice(0, 3).map((p) => (
                            <Link key={p.id} to={`/policies/${p.id}`} className="grp-policy-chip">
                              {p.name}
                            </Link>
                          ))}
                          {g.policies.length > 3 ? (
                            <span className="muted small">e mais {g.policies.length - 3}</span>
                          ) : null}
                        </span>
                      ) : (
                        <span className="muted">nenhuma</span>
                      )}
                    </td>
                    <td className="small">
                      <Time value={g.updated_at} />
                      <div className="muted">{g.updated_by?.username ? `por ${g.updated_by.username}` : ''}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Loadable>
      {open ? (
        <GroupPanel
          key={open}
          groupId={open}
          isAdmin={isAdmin}
          onClose={() => setOpen(null)}
          onChanged={list.reload}
          onDeleted={() => {
            setOpen(null);
            list.reload();
          }}
        />
      ) : null}
    </div>
  );
}

function RuleFields({ rule, onChange }: { rule: GroupRule; onChange: (r: GroupRule) => void }) {
  const set = (key: keyof GroupRule, value: string) => {
    const next = { ...rule } as Record<string, string>;
    if (value.trim()) next[key] = value.trim();
    else delete next[key];
    onChange(next as GroupRule);
  };
  return (
    <div className="grid grid-2 grp-rule">
      <Field label="Sistema">
        <select value={rule.os ?? ''} onChange={(e) => set('os', e.target.value)}>
          <option value="">Qualquer</option>
          <option value="linux">Linux</option>
          <option value="windows">Windows</option>
        </select>
      </Field>
      <Field label="Tipo de dispositivo">
        <select value={rule.device_type ?? ''} onChange={(e) => set('device_type', e.target.value)}>
          <option value="">Qualquer</option>
          <option value="server">Servidor</option>
          <option value="workstation">Estação de trabalho</option>
        </select>
      </Field>
      <Field label="Nome do host (padrão)" hint="Curingas * e ?, sem diferenciar maiúsculas: web-*, *.corp, db-??">
        <input value={rule.hostname ?? ''} onChange={(e) => set('hostname', e.target.value)} maxLength={128} />
      </Field>
      <Field label="Tag" hint="chave ou chave:valor, por exemplo env:prod">
        <input value={rule.tag ?? ''} onChange={(e) => set('tag', e.target.value)} maxLength={200} />
      </Field>
    </div>
  );
}

function ruleIsEmpty(rule: GroupRule): boolean {
  return !rule.os && !rule.device_type && !rule.hostname && !rule.tag;
}

function CreateGroup({ onCancel, onCreated }: { onCancel: () => void; onCreated: (g: DeviceGroupDetail) => void }) {
  const notify = useNotify();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [kind, setKind] = useState<GroupKind>('static');
  const [rule, setRule] = useState<GroupRule>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const invalid = !name.trim() || (kind === 'dynamic' && ruleIsEmpty(rule));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (invalid) return;
    setBusy(true);
    setError(null);
    try {
      const g = await groupsApi.create({
        name: name.trim(),
        kind,
        ...(description.trim() ? { description: description.trim() } : {}),
        ...(kind === 'dynamic' ? { rule } : {}),
      });
      notify('success', kind === 'static' ? `Grupo ${g.name} criado. Adicione os hosts.` : `Grupo ${g.name} criado.`);
      onCreated(g);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  return (
    <Card title="Novo grupo de dispositivos">
      <form className="stack" onSubmit={submit} aria-label="Novo grupo">
        <div className="grid grid-2">
          <Field label="Nome do grupo">
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={128} required />
          </Field>
          <Field label="Descrição (opcional)">
            <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} />
          </Field>
        </div>
        <fieldset className="grp-kind">
          <legend>Como os hosts entram</legend>
          {(['static', 'dynamic'] as GroupKind[]).map((k) => (
            <label key={k} className={`grp-kind-option ${kind === k ? 'grp-kind-on' : ''}`}>
              <input type="radio" name="grp-kind" value={k} checked={kind === k} onChange={() => setKind(k)} />
              <span>
                <strong>{KIND_LABEL[k]}</strong>
                <span className="muted small">
                  {k === 'static' ? 'Você adiciona e remove os hosts.' : 'Os hosts entram e saem por uma regra.'}
                </span>
              </span>
            </label>
          ))}
        </fieldset>
        {kind === 'dynamic' ? (
          <>
            <RuleFields rule={rule} onChange={setRule} />
            {ruleIsEmpty(rule) ? <p className="field-hint">Escolha pelo menos uma condição.</p> : null}
          </>
        ) : null}
        <InlineError error={error} />
        <div className="button-row">
          <button type="submit" className="btn btn-primary" disabled={busy || invalid}>
            {busy ? 'Criando…' : 'Criar grupo'}
          </button>
          <button type="button" className="btn" onClick={onCancel}>
            Cancelar
          </button>
        </div>
      </form>
    </Card>
  );
}

function GroupPanel({
  groupId,
  isAdmin,
  onClose,
  onChanged,
  onDeleted,
}: {
  groupId: string;
  isAdmin: boolean;
  onClose: () => void;
  onChanged: () => void;
  onDeleted: () => void;
}) {
  const state = useAsync((signal) => groupsApi.get(groupId, signal), [groupId]);
  const g = state.data;
  return (
    <SidePanel
      title={g ? `Grupo ${g.name}` : 'Grupo'}
      label="Detalhes do grupo"
      focusKey={groupId}
      onClose={onClose}
      actions={
        g && isAdmin && !g.is_default ? (
          <ConfirmButton
            small
            tone="danger"
            label="Excluir grupo"
            title={`Excluir o grupo ${g.name}?`}
            description={
              g.kind === 'static'
                ? 'Os hosts do grupo voltam para “default”. Um grupo usado por políticas não pode ser excluído: tire-o delas antes.'
                : 'Um grupo usado por políticas não pode ser excluído: tire-o delas antes.'
            }
            confirmLabel="Excluir"
            onConfirm={() => groupsApi.remove(g.id)}
            onDone={onDeleted}
          />
        ) : null
      }
    >
      <Loadable state={state} loadingText="Carregando o grupo…">
        {(detail) => (
          <GroupDetailView
            group={detail}
            isAdmin={isAdmin}
            onChanged={(next) => {
              if (next) state.setData(() => next);
              else state.reload();
              onChanged();
            }}
          />
        )}
      </Loadable>
    </SidePanel>
  );
}

function GroupDetailView({
  group: g,
  isAdmin,
  onChanged,
}: {
  group: DeviceGroupDetail;
  isAdmin: boolean;
  onChanged: (next?: DeviceGroupDetail) => void;
}) {
  const notify = useNotify();
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const removeMember = async (id: string, hostname: string) => {
    setError(null);
    try {
      const next = await groupsApi.members(g.id, { remove: [id] });
      notify('success', `${hostname} saiu do grupo e voltou para “default”.`);
      onChanged(next);
    } catch (err) {
      setError(err);
    }
  };

  return (
    <div className="stack">
      <div className="grp-facts">
        <Badge tone={g.kind === 'dynamic' ? 'info' : 'neutral'}>{KIND_LABEL[g.kind]}</Badge>
        <HostCounts counts={g.devices} />
        <span className="muted small">
          {plural(g.devices.servers, 'servidor', 'servidores')}, {plural(g.devices.workstations, 'estação', 'estações')}
        </span>
      </div>
      {g.description ? <p>{g.description}</p> : null}
      {g.kind === 'dynamic' ? (
        <p>
          <strong>Regra:</strong> {ruleText(g.rule)}
        </p>
      ) : null}
      {isAdmin ? (
        editing ? (
          <EditGroup
            group={g}
            onCancel={() => setEditing(false)}
            onSaved={(next) => {
              setEditing(false);
              onChanged(next);
            }}
          />
        ) : (
          <div>
            <button type="button" className="btn btn-small" onClick={() => setEditing(true)}>
              {g.kind === 'dynamic' ? 'Editar nome e regra' : 'Editar nome e descrição'}
            </button>
          </div>
        )
      ) : null}
      <section aria-label="Políticas que usam o grupo" className="stack-tight">
        <h3 className="grp-h3">Políticas que usam este grupo</h3>
        {g.policies.length ? (
          <ul className="grp-list">
            {g.policies.map((p) => (
              <li key={p.id}>
                <Link to={`/policies/${p.id}`}>{p.name}</Link>{' '}
                <span className="muted small">
                  {POLICY_TYPE_LABEL[p.type] ?? p.type} · posição {p.priority}
                  {p.enabled ? '' : ' · desativada'}
                </span>{' '}
                <DeviceTypeBadge deviceType={p.device_type} />
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">Nenhuma política tem este grupo como alvo.</p>
        )}
      </section>
      <section aria-label="Hosts do grupo" className="stack-tight">
        <h3 className="grp-h3">Hosts ({g.devices.total})</h3>
        {g.kind === 'static' && isAdmin ? (
          <AddDevices group={g} onAdded={onChanged} />
        ) : null}
        {g.members.length === 0 ? (
          <p className="muted">
            {g.kind === 'static' ? 'Nenhum host neste grupo.' : 'Nenhum host ativo atende à regra agora.'}
          </p>
        ) : (
          <ul className="grp-members" aria-label={`Hosts do grupo ${g.name}`}>
            {g.members.map((m) => (
              <li key={m.id}>
                {m.os === 'windows' ? <WindowsMark title="Windows" /> : <LinuxMark title="Linux" />}
                <Link to={`/devices/${m.id}`}>{m.hostname}</Link>
                <span className="muted small">{DEVICE_TYPE_SINGULAR[m.device_type]}</span>
                {m.online ? <Badge tone="success">online</Badge> : <Badge>offline</Badge>}
                {g.kind === 'static' && isAdmin && !g.is_default ? (
                  <button
                    type="button"
                    className="btn btn-small"
                    aria-label={`Remover ${m.hostname} do grupo`}
                    onClick={() => removeMember(m.id, m.hostname)}
                  >
                    Remover
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
        {g.members_truncated ? <p className="muted small">Mostrando os primeiros 2000 hosts.</p> : null}
      </section>
      <InlineError error={error} />
    </div>
  );
}

function EditGroup({
  group,
  onCancel,
  onSaved,
}: {
  group: DeviceGroup;
  onCancel: () => void;
  onSaved: (g: DeviceGroupDetail) => void;
}) {
  const notify = useNotify();
  const [name, setName] = useState(group.name);
  const [description, setDescription] = useState(group.description ?? '');
  const [rule, setRule] = useState<GroupRule>(group.rule ?? {});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const next = await groupsApi.update(group.id, {
        ...(name.trim() !== group.name && !group.is_default ? { name: name.trim() } : {}),
        description: description.trim() || null,
        ...(group.kind === 'dynamic' ? { rule } : {}),
      });
      notify('success', 'Grupo atualizado.');
      onSaved(next);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  return (
    <form className="stack card grp-edit" onSubmit={submit} aria-label="Editar grupo">
      <Field label="Nome do grupo" hint={group.is_default ? 'O grupo default não pode ser renomeado.' : undefined}>
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={128}
          required
          disabled={group.is_default}
        />
      </Field>
      <Field label="Descrição">
        <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} />
      </Field>
      {group.kind === 'dynamic' ? <RuleFields rule={rule} onChange={setRule} /> : null}
      <InlineError error={error} />
      <div className="button-row">
        <button
          type="submit"
          className="btn btn-primary"
          disabled={busy || !name.trim() || (group.kind === 'dynamic' && ruleIsEmpty(rule))}
        >
          Salvar
        </button>
        <button type="button" className="btn" onClick={onCancel}>
          Cancelar
        </button>
      </div>
    </form>
  );
}

function AddDevices({ group, onAdded }: { group: DeviceGroupDetail; onAdded: (g: DeviceGroupDetail) => void }) {
  const notify = useNotify();
  const [q, setQ] = useState('');
  const [submitted, setSubmitted] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const results = useAsync(
    (signal) => devicesApi.list({ q: submitted ?? '', limit: 20, offset: 0 }, signal),
    [submitted],
    { enabled: submitted !== null },
  );
  const members = new Set(group.members.map((m) => m.id));
  const add = async (d: Device) => {
    setError(null);
    try {
      const next = await groupsApi.members(group.id, { add: [d.id] });
      notify(
        'success',
        `${d.hostname} entrou no grupo ${group.name}; ${plural(next.devices_changed, 'dispositivo', 'dispositivos')} com política alterada.`,
      );
      onAdded(next);
    } catch (err) {
      setError(err);
    }
  };
  return (
    <div className="stack-tight grp-add">
      <form
        className="inline-form"
        aria-label="Buscar hosts para adicionar"
        onSubmit={(e) => {
          e.preventDefault();
          setSubmitted(q.trim());
        }}
      >
        <Field label="Adicionar hosts">
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="nome do host" />
        </Field>
        <button type="submit" className="btn btn-small">
          Buscar
        </button>
      </form>
      {submitted !== null ? (
        <Loadable state={results} isEmpty={(d) => d.items.length === 0} empty="Nenhum host encontrado.">
          {(d) => (
            <ul className="grp-results">
              {d.items.map((dev) => (
                <li key={dev.id}>
                  {dev.os === 'windows' ? <WindowsMark title="Windows" /> : <LinuxMark title="Linux" />}
                  <span>
                    {dev.hostname} <span className="muted small">grupo atual: {dev.group ?? '—'}</span>
                  </span>
                  {members.has(dev.id) ? (
                    <span className="muted small">já está no grupo</span>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-small"
                      aria-label={`Adicionar ${dev.hostname} ao grupo`}
                      onClick={() => add(dev)}
                    >
                      Adicionar
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Loadable>
      ) : null}
      <InlineError error={error} />
    </div>
  );
}
