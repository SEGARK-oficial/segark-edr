import { useRef, useState, type FormEvent } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router';
import { AdminSections, type AdminSection } from '../../components/AdminSections';
import { tenantsApi, updatesApi } from '../../api/endpoints';
import type { Role, Tenant } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { SecretReveal } from '../../components/SecretReveal';
import { Badge, Card, Field, InlineError, KeyValue, Loadable, Mono, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatBytes, plural } from '../../lib/format';
import { ROLES, ROLE_LABEL } from '../../lib/labels';
import { agentUpdatesApi } from '../../api/updates';
import { AgentCatalogsCard } from './AgentCatalogs';
import { ContentRingsCard } from './ContentRings';
import { KeyBackupBanner, PlatformKeysCard } from './PlatformKeys';
import { ReleaseRingsCard } from './ReleaseRings';
import { CardTable } from '../../components/CardTable';

const NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;

export function mfaPolicyLabel(role: Role | null | undefined): string {
  return role ? `obrigatório a partir de ${ROLE_LABEL[role] ?? role}` : 'opcional para todos';
}

/** MFA policy of a tenant: the lowest role that must use a second factor (or none). */
function MfaPolicy({ tenant, own, onSaved }: { tenant: Tenant; own: boolean; onSaved: (t: Tenant) => void }) {
  const notify = useNotify();
  const current = tenant.mfa_min_role ?? '';
  const [value, setValue] = useState<string>(current);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const changed = value !== current;

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const updated = await tenantsApi.setMfaPolicy(tenant.id, (value || null) as Role | null);
      notify('success', `Política de MFA de ${tenant.name}: ${mfaPolicyLabel(updated.mfa_min_role ?? null)}.`);
      onSaved(updated);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack-tight">
      <div className="inline-form">
        <select
          aria-label={`MFA obrigatório a partir de (tenant ${tenant.name})`}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          disabled={busy || tenant.purged}
        >
          <option value="" disabled={own} title={own ? 'O tenant da plataforma mantém o MFA obrigatório.' : undefined}>
            Opcional para todos{own ? ' (não permitido aqui)' : ''}
          </option>
          {ROLES.map((r) => (
            <option key={r} value={r}>
              A partir de {ROLE_LABEL[r]}
            </option>
          ))}
        </select>
        <button type="button" className="btn btn-small" onClick={save} disabled={!changed || busy}>
          Aplicar
        </button>
      </div>
      {own ? <span className="field-hint">O tenant da plataforma não pode tornar o MFA opcional.</span> : null}
      <InlineError error={error} />
    </div>
  );
}

function Tenants() {
  const auth = useAuth();
  const notify = useNotify();
  const list = useAsync((signal) => tenantsApi.list(signal), []);
  const [slug, setSlug] = useState('');
  const [name, setName] = useState('');
  const [admin, setAdmin] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [secret, setSecret] = useState<{ tenant: string; admin: string; password: string } | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await tenantsApi.create({ slug: slug.trim(), name: name.trim(), admin_username: admin.trim().toLowerCase() });
      setSecret({ tenant: res.tenant.name, admin: res.admin.username, password: res.temporary_password });
      setSlug('');
      setName('');
      setAdmin('');
      list.reload();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Organizações">
      {secret ? (
        <SecretReveal title={`Senha temporária de ${secret.admin}`} value={secret.password} onDismiss={() => setSecret(null)}>
          <p className="muted">
            Tenant <strong>{secret.tenant}</strong> criado. O administrador <Mono>{secret.admin}</Mono> deve trocar a senha no
            primeiro acesso e, pela política padrão (MFA obrigatório para administradores), cadastrar o MFA em seguida.
          </p>
        </SecretReveal>
      ) : (
        <form onSubmit={submit} className="filters filters-plain" aria-label="Novo tenant">
          <Field label="Slug" hint="Minúsculas, dígitos e hífen (2 a 63).">
            <input value={slug} onChange={(e) => setSlug(e.target.value)} required pattern="[a-z0-9][a-z0-9\-]{1,62}" maxLength={63} />
          </Field>
          <Field label="Nome">
            <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} />
          </Field>
          <Field label="Usuário administrador" hint="O login será usuario@slug.">
            <input value={admin} onChange={(e) => setAdmin(e.target.value)} required minLength={2} maxLength={128} autoComplete="off" />
          </Field>
          <div className="filters-actions">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Criando…' : 'Criar tenant'}
            </button>
          </div>
          <InlineError error={error} />
        </form>
      )}
      <Loadable skeleton="table" state={list} isEmpty={(d) => d.items.length === 0} empty="Nenhum tenant.">
        {(d) => (
          <div className="table-wrap" role="region" aria-label="Organizações cadastradas" tabIndex={0}>
            <CardTable className="table">
              <caption className="sr-only">Organizações</caption>
              <thead>
                <tr>
                  <th scope="col">Nome</th>
                  <th scope="col">Slug</th>
                  <th scope="col">Situação</th>
                  <th scope="col">MFA</th>
                  <th scope="col">Criado em</th>
                  <th scope="col">
                    <span className="sr-only">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((t) => {
                  const own = t.id === auth.user?.tenant_id;
                  return (
                    <tr key={t.id}>
                      <td>
                        {t.name}
                        {own ? <span className="muted"> (tenant da plataforma)</span> : null}
                      </td>
                      <td className="mono">{t.slug}</td>
                      <td>
                        {t.purged ? (
                          <Badge tone="neutral">Expurgado</Badge>
                        ) : t.disabled ? (
                          <Badge tone="danger" title={t.disabled_reason ?? undefined}>
                            Desativado
                          </Badge>
                        ) : (
                          <Badge tone="success">Ativo</Badge>
                        )}
                        {t.disabled && t.disabled_reason ? <div className="muted small">Motivo: {t.disabled_reason}</div> : null}
                        {t.disabled_at ? (
                          <div className="muted small">
                            desde <Time value={t.disabled_at} />
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <MfaPolicy
                          key={`${t.id}-${t.mfa_min_role ?? ''}`}
                          tenant={t}
                          own={own}
                          onSaved={(updated) =>
                            list.setData((d) => (d ? { ...d, items: d.items.map((x) => (x.id === updated.id ? updated : x)) } : d))
                          }
                        />
                      </td>
                      <td>
                        <Time value={t.created_at} />
                      </td>
                      <td>
                        {!own && !t.purged ? (
                          t.disabled ? (
                            <ConfirmButton
                              small
                              label="Reativar"
                              title={`Reativar o tenant ${t.name}?`}
                              description="Logins, sessões de agente e registros voltam a ser aceitos."
                              confirmLabel="Reativar"
                              onConfirm={() => tenantsApi.enable(t.id)}
                              onDone={() => {
                                notify('success', 'Tenant reativado.');
                                list.reload();
                              }}
                            />
                          ) : (
                            <ConfirmButton
                              small
                              tone="danger"
                              label="Desativar"
                              title={`Desativar o tenant ${t.name}?`}
                              description="Logins, sessões do console e dos agentes e novos registros são recusados imediatamente. Os dados são mantidos."
                              confirmLabel="Desativar"
                              reason={{ label: 'Motivo (obrigatório)', minLength: 3, maxLength: 256 }}
                              typeToConfirm={t.slug}
                              onConfirm={(reason) => tenantsApi.disable(t.id, reason)}
                              onDone={() => {
                                notify('success', 'Tenant desativado.');
                                list.reload();
                              }}
                            />
                          )
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
    </Card>
  );
}

function Updates() {
  const notify = useNotify();
  const packages = useAsync((signal) => updatesApi.packages(signal), []);
  const catalog = useAsync((signal) => updatesApi.catalog(signal), []);
  const fileRef = useRef<HTMLInputElement>(null);
  const [form, setForm] = useState({ name: '', version: '', sequence: '', kind: 'product' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const highest = (packages.data?.items ?? [])
    .filter((p) => p.name === form.name.trim())
    .reduce((m, p) => Math.max(m, p.sequence), 0);

  const upload = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setError(null);
    const file = fileRef.current?.files?.[0];
    if (!file) {
      setLocalError('Escolha o arquivo do pacote.');
      return;
    }
    if (!NAME_RE.test(form.name.trim()) || !NAME_RE.test(form.version.trim())) {
      setLocalError('Nome e versão: letras, dígitos e _ . - (até 64 caracteres).');
      return;
    }
    const sequence = Number(form.sequence);
    if (!Number.isInteger(sequence) || sequence < 1) {
      setLocalError('A sequência precisa ser um inteiro ≥ 1.');
      return;
    }
    if (highest && sequence <= highest) {
      setLocalError(`A sequência precisa ser maior que ${highest} (proteção anti-rollback do agente).`);
      return;
    }
    const body = new FormData();
    body.append('name', form.name.trim());
    body.append('version', form.version.trim());
    body.append('sequence', String(sequence));
    body.append('kind', form.kind);
    body.append('file', file, file.name);
    setBusy(true);
    try {
      const pkg = await updatesApi.upload(body);
      notify('success', `Pacote ${pkg.name} ${pkg.version} enviado (sha256 ${pkg.sha256.slice(0, 12)}…).`);
      setForm({ name: '', version: '', sequence: '', kind: 'product' });
      if (fileRef.current) fileRef.current.value = '';
      packages.reload();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Canal SDD3 (pacotes enviados)">
      <h3 className="h3">Catálogo atual</h3>
      <Loadable state={catalog}>
        {(c) =>
          c.catalog ? (
            <KeyValue
              items={[
                [
                  'Status',
                  <Badge key="s" tone={c.catalog.error ? 'danger' : c.catalog.status === 'signed' ? 'success' : 'pending'}>
                    {c.catalog.status}
                  </Badge>,
                ],
                ['SHA-256', <Mono key="h">{c.catalog.sha256}</Mono>],
                ['Assinado em', <Time key="t" value={c.catalog.signed_at} />],
                ['Emitido (iat)', <Time key="iat" value={c.catalog.iat} />],
                ['Expira (exp)', <Time key="exp" value={c.catalog.exp} />],
                ['Chave (kid)', c.catalog.kid ? <Mono>{c.catalog.kid}</Mono> : null],
                ['Erro', c.catalog.error ? <span className="text-danger">{c.catalog.error}</span> : null],
              ]}
            />
          ) : (
            <p className="muted">Nenhum catálogo publicado.</p>
          )
        }
      </Loadable>
      <button type="button" className="btn btn-small" onClick={catalog.reload}>
        Atualizar status
      </button>
      <hr />
      <h3 className="h3">Enviar pacote</h3>
      <form onSubmit={upload} className="filters filters-plain" aria-label="Enviar pacote de atualização">
        <Field label="Arquivo do pacote">
          <input type="file" ref={fileRef} aria-required="true" />
        </Field>
        <Field label="Nome do componente">
          <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required maxLength={64} />
        </Field>
        <Field label="Versão">
          <input value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} required maxLength={64} />
        </Field>
        <Field label="Sequência" hint={highest ? `Maior que ${highest}.` : 'Inteiro crescente por componente.'}>
          <input type="number" min={1} value={form.sequence} onChange={(e) => setForm({ ...form, sequence: e.target.value })} required />
        </Field>
        <Field label="Tipo">
          <select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
            <option value="product">product</option>
            <option value="supplement">supplement</option>
          </select>
        </Field>
        <div className="filters-actions">
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Enviando…' : 'Enviar pacote'}
          </button>
        </div>
        {localError ? (
          <div className="inline-error" role="alert">
            {localError}
          </div>
        ) : null}
        <InlineError error={error} />
      </form>
      <hr />
      <h3 className="h3">Pacotes</h3>
      <Loadable skeleton="table" state={packages} isEmpty={(d) => d.items.length === 0} empty="Nenhum pacote enviado.">
        {(d) => (
          <>
            <div className="table-wrap" role="region" aria-label="Pacotes enviados" tabIndex={0}>
              <CardTable className="table table-compact">
                <caption className="sr-only">Pacotes de atualização</caption>
                <thead>
                  <tr>
                    <th scope="col" className="col-check">
                      <span className="sr-only">Selecionar</span>
                    </th>
                    <th scope="col">Componente</th>
                    <th scope="col">Versão</th>
                    <th scope="col">Sequência</th>
                    <th scope="col">Tipo</th>
                    <th scope="col">Tamanho</th>
                    <th scope="col">SHA-256</th>
                    <th scope="col">Enviado em</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((p) => (
                    <tr key={p.id}>
                      <td className="col-check">
                        <input
                          type="checkbox"
                          aria-label={`Incluir ${p.name} ${p.version} no catálogo`}
                          checked={selected.has(p.id)}
                          onChange={(e) =>
                            setSelected((s) => {
                              const next = new Set(s);
                              if (e.target.checked) next.add(p.id);
                              else next.delete(p.id);
                              return next;
                            })
                          }
                        />
                      </td>
                      <td>{p.name}</td>
                      <td className="mono">{p.version}</td>
                      <td>{p.sequence}</td>
                      <td>{p.kind}</td>
                      <td>{formatBytes(p.size)}</td>
                      <td>
                        <Mono title={p.sha256}>{p.sha256.slice(0, 16)}…</Mono>
                      </td>
                      <td>
                        <Time value={p.uploaded_at} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
            <ConfirmButton
              tone="primary"
              label={`Publicar catálogo com ${plural(selected.size, 'pacote', 'pacotes')}`}
              title="Publicar novo catálogo de atualizações?"
              description="O catálogo ativo é substituído e enviado ao assinador; os agentes passam a vê-lo depois de assinado."
              confirmLabel="Publicar catálogo"
              disabled={selected.size === 0}
              disabledReason="Selecione ao menos um pacote."
              onConfirm={() => updatesApi.publishCatalog(Array.from(selected))}
              onDone={(res) => {
                const r = res as { status?: string } | undefined;
                notify('success', `Catálogo publicado (status: ${r?.status ?? 'pendente'}).`);
                setSelected(new Set());
                catalog.reload();
              }}
            />
          </>
        )}
      </Loadable>
    </Card>
  );
}

export function PlatformPage() {
  usePageTitle('Plataforma');
  const [params] = useSearchParams();
  const { hash } = useLocation();
  const keys = useAsync((signal) => agentUpdatesApi.keys(signal), []);
  const sections: AdminSection[] = [
    { id: 'catalogs', label: 'Catálogos', icon: 'install' },
    { id: 'versions', label: 'Versões do agente', icon: 'devices' },
    { id: 'content', label: 'Conteúdo antimalware', icon: 'shieldCheck' },
    { id: 'organizations', label: 'Organizações', icon: 'users' },
    { id: 'keys', label: 'Chaves', icon: 'lock', attention: !!keys.data?.keys.length && !keys.data.backup_confirmed },
    { id: 'packages', label: 'Pacotes manuais', icon: 'datalake' },
  ];
  // `#chaves`: the link of earlier versions (old addresses keep their hash verbatim)
  const requested = hash === '#keys' || hash === '#chaves' ? 'keys' : params.get('section');
  const current = sections.find((item) => item.id === requested) ?? sections[0];
  const section = current.id;
  return (
    <>
      <PageHeader
        title="Plataforma"
        icon="platform"
        breadcrumbs={[{ label: 'Plataforma', to: '/platform' }, { label: current.label }]}
        backTo={current === sections[0] ? false : '/platform'}
      />
      {
        section !== 'keys' && keys.data?.keys.length && !keys.data.backup_confirmed ? (
          <div className="state state-warning" role="status">
            Backup offline das chaves pendente.{' '}
            <Link to="/platform?section=keys">Revisar chaves</Link>
          </div>
        ) : null
      }
      <AdminSections label="Seções da plataforma" path="/platform" sections={sections} active={section}>
        {section === 'catalogs' ? <AgentCatalogsCard /> : null}
        {section === 'versions' ? <ReleaseRingsCard /> : null}
        {section === 'content' ? <ContentRingsCard /> : null}
        {section === 'organizations' ? <Tenants /> : null}
        {section === 'keys' ? <div id="keys">
          {keys.data ? <KeyBackupBanner keys={keys.data} onDone={(next) => keys.setData(() => next)} /> : null}
          <PlatformKeysCard state={keys} />
        </div> : null}
        {section === 'packages' ? <Updates /> : null}
      </AdminSections>
    </>
  );
}
