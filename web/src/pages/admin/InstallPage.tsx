import { Link } from 'react-router';
import { useState, type FormEvent } from 'react';
import { useAuth } from '../../auth/AuthContext';
import { saveBlob } from '../../api/client';
import { tokensApi } from '../../api/endpoints';
import { installApi, type AgentOs } from '../../api/install';
import type { EnrollmentTokenCreated } from '../../api/types';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { SecretReveal } from '../../components/SecretReveal';
import { ScopeBadge } from '../../components/ScopeBadge';
import { Badge, Card, Field, InlineError, Loadable, Mono, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { parseTags } from '../../lib/format';
import { ExpireCommands, QuickInstall } from './QuickInstall';
import {
  AgentReleases,
  GenerateCommand,
  InstallLinks,
  InstallReadiness,
  ReleaseSelectionCard,
  ReleaseSync,
  ScriptPreview,
  UninstallHelp,
  WindowsInstall,
} from './InstallerSections';
import { GroupRingsCard } from '../platform/ReleaseRings';
import { VendorRevocationsCard } from './VendorRevocations';
import { CardTable } from '../../components/CardTable';

function CreateToken({ onCreated }: { onCreated: (t: EnrollmentTokenCreated) => void }) {
  const [name, setName] = useState('');
  const [group, setGroup] = useState('');
  const [tags, setTags] = useState('');
  const [maxUses, setMaxUses] = useState('');
  const [days, setDays] = useState(30);
  const [reauth, setReauth] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setError(null);
    const parsed = parseTags(tags);
    if ('error' in parsed) {
      setLocalError(parsed.error);
      return;
    }
    const uses = maxUses.trim() ? Number(maxUses) : undefined;
    if (uses !== undefined && (!Number.isInteger(uses) || uses < 1 || uses > 1_000_000)) {
      setLocalError('Máximo de usos deve ser um inteiro entre 1 e 1.000.000 (ou vazio para o padrão, 100).');
      return;
    }
    setBusy(true);
    try {
      const created = await tokensApi.create({
        name: name.trim(),
        group: group.trim() || undefined,
        tags: Object.keys(parsed.tags).length ? parsed.tags : undefined,
        max_uses: uses,
        expires_in_days: days,
        allow_session_reauth: reauth,
      });
      setName('');
      setGroup('');
      setTags('');
      setMaxUses('');
      setReauth(false);
      onCreated(created);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="stack" aria-label="Novo token de registro">
      <div className="grid grid-3">
        <Field label="Nome">
          <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={128} placeholder="ex.: servidores-web" />
        </Field>
        <Field label="Grupo inicial (opcional)">
          <input value={group} onChange={(e) => setGroup(e.target.value)} maxLength={128} />
        </Field>
        <Field label="Máximo de usos (vazio = 100, o padrão)">
          <input type="number" min={1} max={1000000} value={maxUses} onChange={(e) => setMaxUses(e.target.value)} />
        </Field>
        <Field label="Validade (dias, 1–365)">
          <input
            type="number"
            min={1}
            max={365}
            value={days}
            onChange={(e) => setDays(Math.max(1, Math.min(365, Number(e.target.value) || 1)))}
            required
          />
        </Field>
        <Field label="Tags iniciais (chave=valor, uma por linha)" className="span-2">
          <textarea className="mono" rows={3} value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
      </div>
      <label className="check">
        <input type="checkbox" checked={reauth} onChange={(e) => setReauth(e.target.checked)} />
        Permitir que um dispositivo registrado com este token refaça a sessão com ele (reautenticação). Deixe desmarcado
        se não precisar.
      </label>
      {localError ? (
        <div className="inline-error" role="alert">
          {localError}
        </div>
      ) : null}
      <InlineError error={error} />
      <div>
        <button type="submit" className="btn btn-primary" disabled={busy || !name.trim()}>
          {busy ? 'Criando…' : 'Criar token'}
        </button>
      </div>
    </form>
  );
}

function SiteBundle() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      const { blob, filename } = await tokensApi.siteBundle();
      saveBlob(blob, filename ?? 'openedr-site.tar.gz');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Pacote do site (instalação manual)">
      <p>
        O pacote do site (<Mono>openedr-site.tar.gz</Mono>) traz o endereço público do gateway, os pins SPKI, a CA do site e
        os chaveiros de assinatura. Ele é aplicado no host junto com o token de registro e o download fica registrado na
        auditoria. Para a instalação com um comando, use “Gerar comando de instalação”.
      </p>
      <button type="button" className="btn btn-primary" onClick={download} disabled={busy}>
        {busy ? 'Gerando…' : 'Baixar pacote do site'}
      </button>
      <InlineError error={error} />
    </Card>
  );
}

export function InstallPage() {
  usePageTitle('Implantação');
  const notify = useNotify();
  const auth = useAuth();
  const tokens = useAsync((signal) => tokensApi.list(signal), []);
  const status = useAsync((signal) => installApi.status(signal), []);
  const links = useAsync((signal) => installApi.links(signal), []);
  const releases = useAsync((signal) => installApi.releases(signal), []);
  const selection = useAsync((signal) => installApi.selection(signal), []);
  const sync = useAsync((signal) => installApi.syncStatus(signal), []);
  const releasesChanged = () => {
    releases.reload();
    selection.reload();
    status.reload();
    sync.reload();
  };
  // The secret is kept only in this state until the operator hides it.
  const [revealed, setRevealed] = useState<EnrollmentTokenCreated | null>(null);
  const [os, setOs] = useState<AgentOs>('linux');
  const linux = os === 'linux';

  return (
    <>
      <PageHeader
        title="Implantação"
        subtitle="Prepare o agente e verifique a primeira comunicação do dispositivo."
        icon="install"
        breadcrumbs={[{ label: 'Endpoints' }, { label: 'Implantação' }]}
        meta={<ScopeBadge scope="agents" />}
        actions={<Link className="btn" to="/license">Ver licença</Link>}
      />
      <div className="install-os" role="radiogroup" aria-label="Sistema operacional">
        {(
          [
            ['linux', 'Linux'],
            ['windows', 'Windows'],
          ] as const
        ).map(([value, label]) => (
          <label key={value} className={`btn${os === value ? ' btn-primary' : ''}`}>
            <input
              type="radio"
              className="sr-only"
              name="install-os"
              value={value}
              checked={os === value}
              onChange={() => setOs(value)}
            />
            {label}
          </label>
        ))}
      </div>
      {/* One click: the console handles the token and the link (QuickInstall.tsx). */}
      <QuickInstall
        key={`quick-${os}`}
        os={os}
        tokens={tokens}
        status={status}
        onCreated={() => {
          links.reload();
          tokens.reload();
        }}
      />
      {linux ? (
        <InstallReadiness status={status} />
      ) : (
        <WindowsInstall status={status} isAdmin={auth.can('admin')} />
      )}
      <details className="install-advanced">
        <summary>Versões, links e opções avançadas de implantação</summary>
      <Card title={linux ? 'Comando personalizado (token, validade e limite)' : 'Linha msiexec personalizada (token, validade e limite)'}>
        <GenerateCommand key={os} tokens={tokens} status={status} onCreated={links.reload} os={os} />
      </Card>
      {!linux && auth.can('admin') ? <VendorRevocationsCard /> : null}
      <InstallLinks links={links} onChange={links.reload} os={os} />
      <ExpireCommands
        tokens={tokens.data?.items}
        links={links.data?.items}
        onDone={() => {
          links.reload();
          tokens.reload();
        }}
      />
      <ReleaseSelectionCard
        selection={selection}
        releases={releases}
        platformAdmin={auth.isPlatformAdmin}
        onChange={releasesChanged}
      />
      <AgentReleases releases={releases} platformAdmin={auth.isPlatformAdmin} onChange={releasesChanged} />
      <ReleaseSync sync={sync} platformAdmin={auth.isPlatformAdmin} onChange={releasesChanged} />
      {linux ? (
        <>
          <GroupRingsCard />
          <ScriptPreview />
          <UninstallHelp />
          <SiteBundle />
        </>
      ) : null}
      </details>
      {/* Tokens are an advanced setting: the one-click command keeps a default token by itself. */}
      <details className="install-advanced">
        <summary>Tokens de registro (avançado): grupo e tags por lote de hosts, revogação</summary>
        <Card title="Novo token de registro">
          {revealed ? (
            <SecretReveal title={`Token “${revealed.name}”`} value={revealed.token} onDismiss={() => setRevealed(null)}>
              <p className="muted">
                Prefixo <Mono>{revealed.prefix}</Mono> · expira <Time value={revealed.expires_at} />
              </p>
            </SecretReveal>
          ) : (
            <CreateToken
              onCreated={(t) => {
                setRevealed(t);
                tokens.reload();
              }}
            />
          )}
        </Card>
        <Card title="Tokens de registro">
          <Loadable skeleton="table" state={tokens} isEmpty={(d) => d.items.length === 0} empty="Nenhum token criado.">
            {(d) => (
              <div className="table-wrap">
                <CardTable className="table">
                  <caption className="sr-only">Tokens de registro</caption>
                  <thead>
                    <tr>
                      <th scope="col">Nome</th>
                      <th scope="col">Prefixo</th>
                      <th scope="col">Grupo / tags</th>
                      <th scope="col">Usos</th>
                      <th scope="col">Expira em</th>
                      <th scope="col">Situação</th>
                      <th scope="col">
                        <span className="sr-only">Ações</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((t) => {
                      const expired = !!t.expires_at && new Date(t.expires_at).getTime() < Date.now();
                      const exhausted = t.max_uses !== null && t.uses >= t.max_uses;
                      return (
                        <tr key={t.id}>
                          <td>
                            {t.name}
                            {t.allow_session_reauth ? <div className="muted small">permite reautenticação</div> : null}
                          </td>
                          <td>
                            <Mono>{t.prefix}…</Mono>
                          </td>
                          <td>
                            {t.group ?? <span className="muted">—</span>}
                            {t.tags && Object.keys(t.tags).length ? (
                              <div className="tag-list">
                                {Object.entries(t.tags).map(([k, v]) => (
                                  <span key={k} className="tag">
                                    {k}={v}
                                  </span>
                                ))}
                              </div>
                            ) : null}
                          </td>
                          <td>
                            {t.uses}
                            {t.max_uses !== null ? ` / ${t.max_uses}` : ' / ∞'}
                          </td>
                          <td>
                            <Time value={t.expires_at} />
                          </td>
                          <td>
                            {t.revoked ? (
                              <Badge tone="neutral">Revogado</Badge>
                            ) : expired ? (
                              <Badge tone="neutral">Expirado</Badge>
                            ) : exhausted ? (
                              <Badge tone="neutral">Esgotado</Badge>
                            ) : (
                              <Badge tone="success">Válido</Badge>
                            )}
                          </td>
                          <td>
                            {!t.revoked ? (
                              <ConfirmButton
                                small
                                tone="danger"
                                label="Revogar"
                                title={`Revogar o token ${t.name}?`}
                                description="Novos registros com este token passam a ser recusados. Dispositivos já registrados não são afetados."
                                confirmLabel="Revogar"
                                onConfirm={() => tokensApi.revoke(t.id)}
                                onDone={() => {
                                  notify('success', 'Token revogado.');
                                  tokens.reload();
                                }}
                              />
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
      </details>
    </>
  );
}
