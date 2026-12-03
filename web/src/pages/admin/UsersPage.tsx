import { useState, type FormEvent } from 'react';
import { usersApi } from '../../api/endpoints';
import type { Role, User } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { hasRole } from '../../auth/roles';
import { Modal } from '../../components/Modal';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { SecretReveal } from '../../components/SecretReveal';
import { ScopeBadge } from '../../components/ScopeBadge';
import { Badge, Button, Card, Field, InlineError, Loadable, OffsetPager, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { ROLES, ROLE_LABEL } from '../../lib/labels';
import { CardTable } from '../../components/CardTable';

const LIMIT = 50;

function CreateUser({ grantable, onCreated }: { grantable: Role[]; onCreated: (user: User, password: string) => void }) {
  const [username, setUsername] = useState('');
  const [role, setRole] = useState<Role>('viewer');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await usersApi.create({
        username: username.trim().toLowerCase(),
        role,
        full_name: fullName.trim() || undefined,
        email: email.trim() || undefined,
      });
      setUsername('');
      setFullName('');
      setEmail('');
      setRole('viewer');
      onCreated(res.user, res.temporary_password);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="stack" aria-label="Novo usuário">
      <div className="grid grid-2">
        <Field label="Usuário" hint="Letras, dígitos e . _ - (2 a 64). O servidor acrescenta @tenant ao nome de login.">
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
            minLength={2}
            maxLength={128}
            pattern="[A-Za-z0-9][A-Za-z0-9._\-]{1,63}(@[A-Za-z0-9\-]+)?"
            autoComplete="off"
          />
        </Field>
        <Field label="Papel">
          <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {grantable.map((r) => (
              <option key={r} value={r}>
                {ROLE_LABEL[r]}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Nome completo (opcional)">
          <input value={fullName} onChange={(e) => setFullName(e.target.value)} maxLength={200} />
        </Field>
        <Field label="E-mail (opcional)">
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} maxLength={254} />
        </Field>
      </div>
      <InlineError error={error} />
      <div>
        <button type="submit" className="btn btn-primary" disabled={busy || username.trim().length < 2}>
          {busy ? 'Criando…' : 'Criar usuário'}
        </button>
      </div>
    </form>
  );
}

function RoleSelect({ user, grantable, disabled, onSaved }: { user: User; grantable: Role[]; disabled: boolean; onSaved: (u: User) => void }) {
  const notify = useNotify();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [pending, setPending] = useState<Role | null>(null);
  const change = async (role: Role) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await usersApi.patch(user.id, { role });
      notify('success', `Papel de ${user.username} alterado para ${ROLE_LABEL[role]}.`);
      setPending(null);
      onSaved(updated);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const options = grantable.includes(user.role) ? grantable : [...grantable, user.role];
  return (
    <>
      <select
        aria-label={`Papel de ${user.username}`}
        value={pending ?? user.role}
        disabled={disabled || busy}
        title={disabled ? 'Você não pode alterar o próprio papel.' : undefined}
        onChange={(e) => {
          // A role is a grant of access: choosing it in the list only proposes the change.
          const role = e.target.value as Role;
          setError(null);
          setPending(role === user.role ? null : role);
        }}
      >
        {options.map((r) => (
          <option key={r} value={r} disabled={!grantable.includes(r)}>
            {ROLE_LABEL[r]}
          </option>
        ))}
      </select>
      {pending ? (
        <Modal title={`Alterar o papel de ${user.username}?`} onClose={() => { if (!busy) setPending(null); }}>
          <div className="stack">
            <p>
              De <strong>{ROLE_LABEL[user.role]}</strong> para <strong>{ROLE_LABEL[pending]}</strong>. O que a pessoa pode
              ver e fazer no console muda no próximo pedido dela, sem novo login.
            </p>
            <InlineError error={error} />
            <div className="modal-actions">
              <Button onClick={() => setPending(null)} disabled={busy}>
                Voltar
              </Button>
              <Button variant="primary" loading={busy} onClick={() => void change(pending)}>
                Alterar papel
              </Button>
            </div>
          </div>
        </Modal>
      ) : (
        <InlineError error={error} />
      )}
    </>
  );
}

export function UsersPage() {
  usePageTitle('Usuários');
  const auth = useAuth();
  const notify = useNotify();
  const [offset, setOffset] = useState(0);
  const [text, setText] = useState('');
  const [query, setQuery] = useState('');
  const [role, setRole] = useState<Role | ''>('');
  const [creating, setCreating] = useState(false);
  const list = useAsync((signal) => usersApi.list({ limit: LIMIT, offset, q: query || undefined, role: role || undefined }, signal), [offset, query, role]);
  // Temporary passwords are kept only in this state until the operator hides them.
  const [secret, setSecret] = useState<{ title: string; value: string } | null>(null);
  const grantable = ROLES.filter((r) => hasRole(auth.user, r));

  const replace = (u: User) =>
    list.setData((d) => (d ? { ...d, items: d.items.map((x) => (x.id === u.id ? u : x)) } : d));

  return (
    <>
      <PageHeader
        title="Usuários"
        icon="users"
        subtitle="Contas do console nesta organização. Novas contas recebem uma senha temporária e cadastram o MFA quando a política exigir."
        breadcrumbs={[{ label: 'Administração' }, { label: 'Usuários' }]}
        meta={<ScopeBadge scope="console" />}
        actions={<Button icon="plus" variant="primary" onClick={() => setCreating(true)}>Novo usuário</Button>}
      />
      <Card title="Contas">
        <form className="accounts-toolbar" onSubmit={(e) => { e.preventDefault(); setQuery(text.trim()); setOffset(0); }}>
          <Field label="Buscar usuários"><input type="search" placeholder="Nome, login ou e-mail" value={text} maxLength={128} onChange={(e) => setText(e.target.value)} /></Field>
          <Field label="Papel">
            <select value={role} onChange={(e) => { setRole(e.target.value as Role | ''); setOffset(0); }}>
              <option value="">Todos</option>
              {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
            </select>
          </Field>
          <Button type="submit">Buscar</Button>
        </form>
        <Loadable skeleton="table" state={list} isEmpty={(d) => d.items.length === 0} empty={query || role ? "Nenhum usuário com estes filtros." : "Nenhum usuário."}>
          {(d) => (
            <>
              <div className="table-wrap" tabIndex={0} role="region" aria-label="Contas da organização">
                <CardTable className="table">
                  <caption className="sr-only">Usuários do tenant</caption>
                  <thead>
                    <tr>
                      <th scope="col">Usuário</th>
                      <th scope="col">Papel</th>
                      <th scope="col">Situação</th>
                      <th scope="col">MFA</th>
                      <th scope="col">Último login</th>
                      <th scope="col">Criado em</th>
                      <th scope="col">
                        <span className="sr-only">Ações</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((u) => {
                      const self = u.id === auth.user?.id;
                      return (
                        <tr key={u.id}>
                          <td>
                            <strong>{u.username}</strong>
                            {self ? <span className="muted"> (você)</span> : null}
                            {u.full_name || u.email ? (
                              <div className="muted small">{[u.full_name, u.email].filter(Boolean).join(' · ')}</div>
                            ) : null}
                          </td>
                          <td>
                            <RoleSelect user={u} grantable={grantable} disabled={self} onSaved={replace} />
                          </td>
                          <td>
                            <span className="badge-row">
                              {u.disabled ? <Badge tone="danger">Desativado</Badge> : <Badge tone="success">Ativo</Badge>}
                              {u.must_change_password ? <Badge tone="pending">troca de senha pendente</Badge> : null}
                              {u.is_platform_admin ? <Badge tone="info">admin da plataforma</Badge> : null}
                            </span>
                          </td>
                          <td>
                            {u.mfa_enabled ? (
                              <Badge tone="success">Sim</Badge>
                            ) : (
                              <Badge tone="warning" title="Sem segundo fator: cadastra no próximo login quando a política da organização exigir">
                                Não
                              </Badge>
                            )}
                          </td>
                          <td>
                            <Time value={u.last_login_at} fallback="nunca" />
                          </td>
                          <td>
                            <Time value={u.created_at} />
                          </td>
                          <td>
                            <div className="button-row">
                              <ConfirmButton
                                small
                                tone={u.disabled ? 'default' : 'danger'}
                                quietTrigger
                                label={u.disabled ? 'Reativar' : 'Desativar'}
                                title={u.disabled ? `Reativar ${u.username}?` : `Desativar ${u.username}?`}
                                description={
                                  u.disabled
                                    ? 'O usuário volta a poder entrar no console.'
                                    : 'As sessões ativas do usuário são encerradas imediatamente.'
                                }
                                confirmLabel={u.disabled ? 'Reativar' : 'Desativar'}
                                disabled={self}
                                disabledReason="Você não pode desativar a própria conta."
                                onConfirm={() => usersApi.patch(u.id, { disabled: !u.disabled })}
                                onDone={(updated) => {
                                  notify('success', u.disabled ? 'Usuário reativado.' : 'Usuário desativado.');
                                  replace(updated as User);
                                }}
                              />
                              <ConfirmButton
                                small
                                label="Redefinir MFA"
                                title={`Redefinir o MFA de ${u.username}?`}
                                description={
                                  <>
                                    <p>
                                      O autenticador atual e os códigos de recuperação de {u.username} deixam de valer e as
                                      sessões dele são encerradas. No próximo login ele entra só com a senha e, se o tenant
                                      exigir MFA para o papel dele, terá de cadastrar um novo autenticador antes de usar o
                                      console.
                                    </p>
                                    <p>
                                      <strong>Quatro olhos:</strong> isto conta como emissão de credencial por você. A partir
                                      de agora {u.username} não poderá aprovar ações nem versões de política pedidas por você.
                                    </p>
                                  </>
                                }
                                confirmLabel="Redefinir MFA"
                                tone="danger"
                                quietTrigger
                                disabled={self || !u.mfa_enabled}
                                disabledReason={
                                  self ? 'Para o seu próprio MFA use Minha conta.' : 'Este usuário não tem MFA ativo.'
                                }
                                onConfirm={() => usersApi.resetMfa(u.id)}
                                onDone={() => {
                                  notify('success', `MFA de ${u.username} redefinido.`);
                                  list.reload();
                                }}
                              />
                              <ConfirmButton
                                small
                                label="Redefinir senha"
                                title={`Redefinir a senha de ${u.username}?`}
                                description="Uma nova senha temporária é gerada, as sessões do usuário são encerradas e ele terá de trocá-la no próximo acesso."
                                confirmLabel="Redefinir"
                                onConfirm={() => usersApi.resetPassword(u.id)}
                                onDone={(res) => {
                                  const pw = (res as { temporary_password?: string } | undefined)?.temporary_password;
                                  if (pw) setSecret({ title: `Nova senha temporária de ${u.username}`, value: pw });
                                  list.reload();
                                }}
                              />
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </CardTable>
              </div>
              <OffsetPager total={d.total} limit={LIMIT} offset={offset} onChange={setOffset} />
            </>
          )}
        </Loadable>
      </Card>
      {creating ? (
        <Modal title="Novo usuário" onClose={() => setCreating(false)}>
          <CreateUser grantable={grantable} onCreated={(user, password) => {
            setCreating(false);
            setSecret({ title: `Senha temporária de ${user.username}`, value: password });
            list.reload();
          }} />
        </Modal>
      ) : null}
      {secret ? (
        <Modal title="Credencial temporária" explicitCloseOnly onClose={() => setSecret(null)}>
          <SecretReveal title={secret.title} value={secret.value} onDismiss={() => setSecret(null)}>
            <p className="muted">Entregue por um canal seguro. A pessoa troca a senha no primeiro acesso.</p>
          </SecretReveal>
        </Modal>
      ) : null}
    </>
  );
}
