import { useId, useRef, useState, type FormEvent } from 'react';
import { saveBlob } from '../../api/client';
import {
  CHANNEL_LABEL,
  LINK_STATUS_LABEL,
  MODE_LABEL,
  PLAN_REASON_LABEL,
  SELECTION_NOTE_LABEL,
  SOURCE_LABEL,
  SYNC_OUTCOME,
  gapLabel,
  installApi,
  type AgentOs,
  type AgentRelease,
  type AgentReleaseList,
  type InstallLink,
  type InstallLinkCreated,
  type InstallPlan,
  type InstallStatus,
  type ReleaseChannel,
  type ReleaseSelection,
  type ReleaseSyncStatus,
  type SelectionMode,
  type SyncRejection,
  type WindowsInstallStatus,
  WINDOWS_TARGET,
} from '../../api/install';
import type { EnrollmentToken, ItemsList } from '../../api/types';
import { ConfirmButton } from '../../components/ConfirmButton';
import { CopyButton } from '../../components/CopyButton';
import { useNotify } from '../../components/Notices';
import { Badge, Card, Field, InlineError, Loadable, Mono, Time, type Tone } from '../../components/ui';
import type { AsyncState } from '../../hooks/useAsync';
import { formatBytes, formatNumber, plural } from '../../lib/format';
import './install.css';
import { CardTable } from '../../components/CardTable';

const SEVERITY: Record<string, { tone: Tone; label: string }> = {
  blocking: { tone: 'danger', label: 'Bloqueia' },
  warning: { tone: 'warning', label: 'Atenção' },
  info: { tone: 'info', label: 'Informação' },
};

export function tokenUsable(t: EnrollmentToken): boolean {
  const expired = !!t.expires_at && new Date(t.expires_at).getTime() <= Date.now();
  const exhausted = t.max_uses !== null && t.uses >= t.max_uses;
  return !t.revoked && !expired && !exhausted;
}

// ------------------------------------------------------------------ the install plan

const PLAN_SOURCE: Record<string, string> = {
  device: 'anel do próprio dispositivo',
  group: 'anel do grupo',
  default: 'anel padrão',
};

const TARGET_LABEL: Record<string, string> = {
  x86_64: 'Linux x86_64',
  aarch64: 'Linux aarch64',
  [WINDOWS_TARGET]: 'Windows x86_64',
};

function planHeadline(plan: InstallPlan): string {
  const versions = [...new Set(plan.targets.flatMap((t) => (t.release ? [t.release.version] : [])))];
  return versions.length ? versions.join(', ') : 'nenhuma versão';
}

/**
 * What an install resolves to (backend `release_rings.install_plan`): the ring and, per platform, the version and
 * digest that ring's catalog offers, or why there is none. The same answer the script, the MSI and the updater get,
 * so support and MDM can check an installed host against it.
 */
export function PlanSummary({ plan, group, open = false }: { plan?: InstallPlan; group?: string | null; open?: boolean }) {
  if (!plan) return null;
  const targets = plan.targets.filter((t) => t.release || t.reason !== 'no_release' || t.target !== WINDOWS_TARGET);
  return (
    <details className="details install-plan" open={open}>
      <summary>
        Instala <strong>{planHeadline(plan)}</strong> pelo anel <span className="release-ring">{plan.ring}</span>
      </summary>
      <dl className="install-plan-list">
        <div>
          <dt>Anel</dt>
          <dd>
            <span className="release-ring">{plan.ring}</span>{' '}
            <span className="muted small">
              {PLAN_SOURCE[plan.source] ?? plan.source}
              {plan.source === 'group' && group ? ` ${group}` : ''}
              {plan.is_default && plan.source !== 'default' ? ' (é o padrão)' : ''}
            </span>
          </dd>
        </div>
        {targets.map((t) => (
          <div key={t.target}>
            <dt>{TARGET_LABEL[t.target] ?? t.target}</dt>
            <dd>
              {t.release ? (
                <>
                  <strong>{t.release.version}</strong> <ChannelBadge channel={t.release.channel} />{' '}
                  {t.pinned ? (
                    <Badge tone="info" title="O anel está fixado nesta versão: a progressão não o move">
                      fixada no anel
                    </Badge>
                  ) : null}{' '}
                  <Mono title={`SHA-256 ${t.release.sha256}`}>{`${t.release.sha256.slice(0, 16)}…`}</Mono>
                </>
              ) : (
                <span className="install-plan-missing">
                  <Badge tone="warning">sem versão</Badge> {PLAN_REASON_LABEL[t.reason ?? 'no_release'] ?? t.reason}
                </span>
              )}
            </dd>
          </div>
        ))}
      </dl>
      <p className="muted small">
        É a mesma versão que o catálogo de atualização desse anel oferece: o host instala e continua nela até o anel
        avançar. O plano é resolvido de novo a cada uso do link.
      </p>
    </details>
  );
}

// ------------------------------------------------------------------ readiness

export function InstallReadiness({ status }: { status: AsyncState<InstallStatus> }) {
  return (
    <Card title="Prontidão do instalador">
      <Loadable state={status}>
        {(s) => (
          <div className="stack">
            <p>
              {s.ready ? (
                <Badge tone="success">Pronto para gerar comandos</Badge>
              ) : (
                <Badge tone="danger">Não está pronto</Badge>
              )}{' '}
              {s.ready
                ? 'Os comandos gerados instalam a versão do anel de cada host.'
                : `${plural(s.gaps.filter((g) => g.severity === 'blocking').length || s.gaps.length, 'pendência impede', 'pendências impedem')} gerar comandos.`}
            </p>
            <PlanSummary plan={s.plan} />
            {s.gaps.length ? (
              <ul className="install-gaps" aria-label="Pendências do instalador">
                {s.gaps.map((g) => (
                  <li key={`${g.code}:${g.arch ?? ''}`}>
                    <Badge tone={SEVERITY[g.severity]?.tone ?? 'neutral'}>{SEVERITY[g.severity]?.label ?? g.severity}</Badge>{' '}
                    {gapLabel(g)}
                  </li>
                ))}
              </ul>
            ) : null}
            {/* the technical facts behind "ready", for whoever diagnoses the deployment */}
            <details className="details">
              <summary>Detalhes técnicos da implantação</summary>
              <p className="small">
                Gateway <Mono>{s.gateway_url ?? '—'}</Mono> · {plural(s.pins, 'pin', 'pins')} SPKI ·{' '}
                {s.releases.length ? s.releases.map((r) => `${r.version} (${r.arch})`).join(', ') : 'nenhuma versão do agente'}
              </p>
            </details>
          </div>
        )}
      </Loadable>
    </Card>
  );
}

// ------------------------------------------------------------------ command (shown once)

const WINDOWS_TOOLS = { msiexec: 'msiexec (cmd, GPO, Intune)', powershell: 'PowerShell' } as const;

export function WindowsCommandReveal({ link, onDismiss }: { link: InstallLinkCreated; onDismiss: () => void }) {
  const [tool, setTool] = useState<keyof typeof WINDOWS_TOOLS>('msiexec');
  const titleId = useId();
  const w = link.windows;
  if (!w) return null;
  const command = w[tool];
  return (
    <section className="secret install-command" role="region" aria-labelledby={titleId}>
      <h3 id={titleId}>Instalação Windows “{link.name}”</h3>
      <p className="secret-warning">
        <strong>Exibido uma única vez.</strong> O <Mono>OPENEDR_TOKEN</Mono> é o segredo do link: quem tiver a linha
        consegue instalar um agente neste tenant até <Time value={link.expires_at} />
        {link.max_uses !== null ? ` ou até ${plural(link.max_uses, 'instalação', 'instalações')}` : ''}.
      </p>
      {!w.msi_available ? (
        <div className="state state-warning" role="note">
          O anel deste link ainda não oferece uma versão Windows com MSI: troque <Mono>{w.msi}</Mono> pelo nome do
          MSI baixado em “Baixar MSI”.
        </div>
      ) : null}
      <div className="install-tools" role="radiogroup" aria-label="Forma de execução">
        {(Object.keys(WINDOWS_TOOLS) as (keyof typeof WINDOWS_TOOLS)[]).map((t) => (
          <label key={t} className="check-inline">
            <input type="radio" name={`${titleId}-tool`} checked={tool === t} onChange={() => setTool(t)} />
            {WINDOWS_TOOLS[t]}
          </label>
        ))}
      </div>
      <textarea
        className="mono install-command-text"
        readOnly
        rows={5}
        value={command}
        aria-label={`Comando de instalação Windows (${tool})`}
        spellCheck={false}
        onFocus={(e) => e.currentTarget.select()}
      />
      <div className="secret-row">
        <CopyButton value={command} label="Copiar comando" className="btn btn-primary" />
        <button type="button" className="btn" onClick={onDismiss}>
          Já copiei, ocultar
        </button>
      </div>
      <PlanSummary plan={link.plan} group={link.group} />
      <ul className="small muted install-notes">
        <li>
          Rode num prompt elevado (Administrador), na pasta do MSI. O MSI é o mesmo para todos os tenants; o tenant, o
          grupo e as tags vêm do link (<Mono>OPENEDR_TOKEN</Mono>), e o <Mono>OPENEDR_PIN</Mono> fixa o certificado do
          gateway (o instalador não usa as CAs do sistema).
        </li>
        <li>
          O instalador busca o documento de instalação assinado (<Mono>POST /install/windows/claim</Mono>, conta um uso
          do link) e cada host recebe uma credencial de registro de uso único. Se algo falhar, o MSI desfaz a instalação;
          o motivo fica em <Mono>openedr-install.log</Mono> (o token não é gravado no log).
        </li>
        <li>
          GPO / Intune: distribua o MSI e use a mesma linha (em Intune, “Aplicativo de linha de negócios” ou Win32 com
          este comando de instalação; em GPO, um script de inicialização). Ao revogar o link, novas instalações com ele
          param de funcionar; os agentes já instalados continuam.
        </li>
      </ul>
    </section>
  );
}

export function CommandReveal({ link, onDismiss }: { link: InstallLinkCreated; onDismiss: () => void }) {
  const [tool, setTool] = useState<'curl' | 'wget'>('curl');
  const titleId = useId();
  const command = link.commands[tool];
  return (
    <section className="secret install-command" role="region" aria-labelledby={titleId}>
      <h3 id={titleId}>Comando de instalação “{link.name}”</h3>
      <p className="secret-warning">
        <strong>Exibido uma única vez.</strong> O link é secreto: quem tiver o comando consegue instalar um agente neste
        tenant até <Time value={link.expires_at} />
        {link.max_uses !== null ? ` ou até ${plural(link.max_uses, 'download', 'downloads')}` : ''}.
      </p>
      <div className="install-tools" role="radiogroup" aria-label="Ferramenta de download">
        {(['curl', 'wget'] as const).map((t) => (
          <label key={t} className="check-inline">
            <input type="radio" name={`${titleId}-tool`} checked={tool === t} onChange={() => setTool(t)} />
            {t === 'curl' ? 'curl' : 'wget (GNU)'}
          </label>
        ))}
      </div>
      <textarea
        className="mono install-command-text"
        readOnly
        rows={7}
        value={command}
        aria-label={`Comando de instalação (${tool})`}
        spellCheck={false}
        onFocus={(e) => e.currentTarget.select()}
      />
      <div className="secret-row">
        <CopyButton value={command} label="Copiar comando" className="btn btn-primary" />
        <button type="button" className="btn" onClick={onDismiss}>
          Já copiei, ocultar
        </button>
      </div>
      <PlanSummary plan={link.plan} group={link.group} />
      <ul className="small muted install-notes">
        <li>
          Cole o comando em um shell <Mono>sh</Mono>/<Mono>bash</Mono> do host Linux. Ele grava a CA do site em um arquivo
          temporário, baixa o script com TLS verificado pela CA <strong>e</strong> fixado no pin SPKI do gateway (nunca{' '}
          <Mono>-k</Mono>) e o executa com <Mono>sudo</Mono>. Já como root, troque <Mono>sudo sh</Mono> por <Mono>sh</Mono>.
        </li>
        <li>
          Cada download gera uma credencial de registro de uso único: rode o comando em cada host (o mesmo arquivo baixado
          registra um host só).
        </li>
        <li>
          Para só verificar (download, SHA-256, assinatura e pré-requisitos, sem instalar), acrescente{' '}
          <Mono>--dry-run</Mono> depois de <Mono>sudo sh &quot;$F&quot;</Mono>.
        </li>
      </ul>
    </section>
  );
}

export function GenerateCommand({
  tokens,
  status,
  onCreated,
  os = 'linux',
}: {
  tokens: AsyncState<ItemsList<EnrollmentToken>>;
  status: AsyncState<InstallStatus>;
  onCreated: () => void;
  os?: AgentOs;
}) {
  const [tokenId, setTokenId] = useState('');
  const [name, setName] = useState('');
  const [hours, setHours] = useState(72);
  const [maxUses, setMaxUses] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  // The command lives only in this state until the operator hides it.
  const [created, setCreated] = useState<InstallLinkCreated | null>(null);

  const usable = (tokens.data?.items ?? []).filter(tokenUsable);
  const ready = (os === 'windows' ? status.data?.windows?.ready : status.data?.ready) ?? false;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLocalError(null);
    const uses = maxUses.trim() ? Number(maxUses) : undefined;
    if (uses !== undefined && (!Number.isInteger(uses) || uses < 1 || uses > 100_000)) {
      setLocalError('Máximo de downloads deve ser um inteiro entre 1 e 100.000 (ou vazio para o padrão, 1).');
      return;
    }
    if (!tokenId) {
      setLocalError('Escolha o token de registro.');
      return;
    }
    setBusy(true);
    try {
      const link = await installApi.createLink({
        enrollment_token_id: tokenId,
        name: name.trim(),
        expires_in_hours: hours,
        max_uses: uses,
      });
      setCreated(link);
      setName('');
      setMaxUses('');
      onCreated();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  if (created) {
    return os === 'windows' ? (
      <WindowsCommandReveal link={created} onDismiss={() => setCreated(null)} />
    ) : (
      <CommandReveal link={created} onDismiss={() => setCreated(null)} />
    );
  }

  return (
    <form onSubmit={submit} className="stack" aria-label="Gerar comando de instalação">
      {os === 'windows' ? (
        <p className="muted">
          Uma linha <Mono>msiexec</Mono> com o MSI genérico do agente Windows: o instalador busca no gateway o documento
          de instalação assinado e registra o host com o grupo e as tags do token escolhido.
        </p>
      ) : (
        <p className="muted">
          Escolha o token de registro (grupo e tags dos hosts), a validade e o limite de downloads. O host baixa um
          script do gateway (porta dos agentes) que verifica o pacote assinado do agente e o registra com o grupo e as
          tags do token escolhido.
        </p>
      )}
      <div className="grid grid-3">
        <Field label="Token de registro" hint="Grupo, tags, validade e limite de usos do token valem para os hosts.">
          <select value={tokenId} onChange={(e) => setTokenId(e.target.value)} required>
            <option value="">{usable.length ? 'Escolha…' : 'Crie um token de registro primeiro'}</option>
            {usable.map((t) => (
              <option key={t.id} value={t.id}>
                {`${t.name} (${t.prefix}…)${t.group ? ` · grupo ${t.group}` : ''}`}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Nome do link">
          <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={128} placeholder="ex.: servidores web – lote 1" />
        </Field>
        <Field label="Validade (horas, 1–720)">
          <input
            type="number"
            min={1}
            max={720}
            value={hours}
            onChange={(e) => setHours(Math.max(1, Math.min(720, Number(e.target.value) || 1)))}
            required
          />
        </Field>
        <Field label="Máximo de downloads (vazio = 1, o padrão)">
          <input type="number" min={1} max={100000} value={maxUses} onChange={(e) => setMaxUses(e.target.value)} />
        </Field>
      </div>
      {localError ? (
        <div className="inline-error" role="alert">
          {localError}
        </div>
      ) : null}
      <InlineError error={error} />
      <div>
        <button type="submit" className="btn btn-primary" disabled={busy || !ready || !name.trim() || !tokenId}>
          {busy ? 'Gerando…' : 'Gerar comando de instalação'}
        </button>
        {!ready && status.data ? <span className="muted small"> Resolva as pendências bloqueantes acima.</span> : null}
      </div>
    </form>
  );
}

// ------------------------------------------------------------------ script preview

export function ScriptPreview() {
  const [text, setText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const load = async () => {
    setBusy(true);
    setError(null);
    try {
      setText(await installApi.preview());
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card
      title="Script de instalação"
      actions={
        text === null ? (
          <button type="button" className="btn btn-small" onClick={load} disabled={busy}>
            {busy ? 'Carregando…' : 'Pré-visualizar o script'}
          </button>
        ) : (
          <button type="button" className="btn btn-small" onClick={() => setText(null)}>
            Fechar
          </button>
        )
      }
    >
      <p className="muted">
        O script que cada host recebe (POSIX <Mono>sh</Mono>, legível): pré-requisitos, download com TLS fixado,
        SHA-256 e assinatura Ed25519 conferidos antes de executar qualquer coisa do pacote, configuração do site e{' '}
        <Mono>sensor-installer install</Mono> do próprio pacote. Na pré-visualização a credencial de uso único é
        substituída por um marcador.
      </p>
      <InlineError error={error} />
      {text !== null ? (
        <pre className="install-preview" tabIndex={0} aria-label="Conteúdo do script de instalação">
          {text}
        </pre>
      ) : null}
    </Card>
  );
}

// ------------------------------------------------------------------ links

export function InstallLinks({
  links,
  onChange,
  os = 'linux',
}: {
  links: AsyncState<ItemsList<InstallLink>>;
  onChange: () => void;
  os?: AgentOs;
}) {
  const notify = useNotify();
  return (
    <Card title="Links de instalação">
      <Loadable skeleton="table" state={links} isEmpty={(d) => d.items.length === 0} empty="Nenhum link de instalação gerado.">
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table">
              <caption className="sr-only">Links de instalação</caption>
              <thead>
                <tr>
                  <th scope="col">Nome</th>
                  <th scope="col">Token</th>
                  <th scope="col">Downloads</th>
                  <th scope="col">Último uso</th>
                  <th scope="col">Expira em</th>
                  <th scope="col">Situação</th>
                  <th scope="col">
                    <span className="sr-only">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((l) => (
                  <tr key={l.id}>
                    <td>
                      {l.name}
                      <div className="muted small">
                        criado <Time value={l.created_at} />
                      </div>
                    </td>
                    <td>
                      {l.enrollment_token_name ?? '—'}{' '}
                      {l.enrollment_token_prefix ? <Mono>{`${l.enrollment_token_prefix}…`}</Mono> : null}
                    </td>
                    <td>
                      {l.uses}
                      {l.max_uses !== null ? ` / ${l.max_uses}` : ' / ∞'}
                    </td>
                    <td>
                      <Time value={l.last_used_at} />
                      {l.last_used_ip ? <div className="muted small">{l.last_used_ip}</div> : null}
                    </td>
                    <td>
                      <Time value={l.expires_at} />
                    </td>
                    <td>
                      <Badge tone={l.status === 'active' ? 'success' : 'neutral'}>{LINK_STATUS_LABEL[l.status] ?? l.status}</Badge>
                    </td>
                    <td className="install-actions">
                      {l.status === 'active' && os === 'linux' ? <FullInstallerButton link={l} onDone={onChange} /> : null}
                      {l.status !== 'revoked' ? (
                        <ConfirmButton
                          small
                          tone="danger"
                          label="Revogar"
                          title={`Revogar o link ${l.name}?`}
                          description="Novos downloads do script passam a receber 404 e as credenciais dos scripts já baixados e ainda não usados deixam de registrar. Agentes já instalados não são afetados."
                          confirmLabel="Revogar"
                          onConfirm={() => installApi.revokeLink(l.id)}
                          onDone={() => {
                            notify('success', 'Link revogado.');
                            onChange();
                          }}
                        />
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
    </Card>
  );
}

function FullInstallerButton({ link, onDone }: { link: InstallLink; onDone: () => void }) {
  const notify = useNotify();
  return (
    <ConfirmButton
      small
      label="Baixar instalador completo"
      title={`Baixar o instalador completo do link ${link.name}?`}
      description={
        <>
          <p>
            Um arquivo <Mono>.sh</Mono> com o agente assinado para x86_64 e aarch64 dentro, para hosts que não devem
            baixar o agente na hora da instalação (links lentos, imagens douradas). A verificação é a mesma do comando de
            instalação: SHA-256, assinatura Ed25519 e o <Mono>sensor-installer</Mono> do pacote.
          </p>
          <p>
            Conta um download do link e leva uma credencial de registro de <strong>uso único</strong>, válida até a
            validade do link: um arquivo instala um host. O host ainda precisa alcançar a plataforma para se registrar
            (se não alcançar na hora, o agente se registra depois). Guarde o arquivo como um segredo.
          </p>
        </>
      }
      confirmLabel="Baixar"
      onConfirm={async () => {
        const { blob, filename } = await installApi.fullInstaller(link.id);
        saveBlob(blob, filename ?? 'openedr-install-full.sh');
      }}
      onDone={() => {
        notify('success', 'Instalador completo baixado. Execute no host com: sudo sh openedr-install-full-….sh');
        onDone();
      }}
    />
  );
}

// ------------------------------------------------------------------ releases

/**
 * The state of a release says where it stands in the catalog, never that hosts run it: "em uso" used to be the
 * selection, which is neither what a pinned ring offers nor a count of endpoints. Offered (to which rings) and
 * installed (on how many hosts, of how many) are shown apart, each from its own source.
 */
export function releaseState(r: AgentRelease): { tone: Tone; label: string; title?: string } {
  if (r.withdrawn_at) return { tone: 'neutral', label: 'Retirada' };
  if (!r.promoted) return { tone: 'warning', label: 'Aguardando promoção' };
  const rings = r.rings ?? [];
  if (rings.length > 0 || (r.rings === undefined && r.active)) {
    return { tone: 'success', label: 'Oferecida', title: 'O catálogo de atualização de algum anel lista esta versão' };
  }
  if (r.selected) {
    return {
      tone: 'info',
      label: 'Selecionada',
      title: 'A seleção desta arquitetura resolve para esta versão, mas nenhum anel a oferece (anel fixado em outra)',
    };
  }
  return { tone: 'neutral', label: 'Disponível', title: 'Promovida e verificada; nenhum anel a oferece agora' };
}

function ReleaseOffer({ r }: { r: AgentRelease }) {
  const state = releaseState(r);
  const rings = r.rings ?? [];
  return (
    <div className="release-offer">
      <Badge tone={state.tone} title={state.title}>
        {state.label}
      </Badge>
      {rings.length > 0 ? (
        <div className="release-rings" aria-label={`Anéis que oferecem a versão ${r.version}`}>
          <span className="muted small">{rings.length === 1 ? 'ao anel' : 'aos anéis'}</span>
          {rings.map((ring) => (
            <span key={ring} className="release-ring">
              {ring}
            </span>
          ))}
        </div>
      ) : null}
      {r.selected && rings.length > 0 ? (
        <div className="muted small" title="É a versão para a qual a seleção desta arquitetura resolve">
          selecionada
        </div>
      ) : null}
    </div>
  );
}

/** Adoption from the endpoints' own status: N of M hosts, with the denominator and the newest report. */
function ReleaseInstalledCell({ r }: { r: AgentRelease }) {
  const i = r.installed;
  if (!i) return <span className="muted">—</span>;
  if (i.of === 0) return <span className="muted small">sem hosts desta arquitetura</span>;
  const pct = Math.round((100 * i.hosts) / i.of);
  const silent = i.of - i.reporting;
  return (
    <div className="release-installed">
      <div className="release-installed-count">
        <strong>{formatNumber(i.hosts)}</strong>
        <span
          className="muted"
          title={
            silent > 0
              ? `${formatNumber(i.of)} hosts ativos desta arquitetura; ${formatNumber(silent)} ainda não informaram a versão`
              : `${formatNumber(i.of)} hosts ativos desta arquitetura, todos informando a versão`
          }
        >
          {' '}
          de {formatNumber(i.of)} {i.of === 1 ? 'host' : 'hosts'}
        </span>
        {i.hosts > 0 ? <span className="muted small"> · {pct}%</span> : null}
      </div>
      <div
        className="release-meter"
        role="img"
        aria-label={`Instalada em ${i.hosts} de ${i.of} hosts (${pct}%)`}
      >
        <span style={{ width: `${i.hosts > 0 ? Math.max(pct, 2) : 0}%` }} />
      </div>
      <div className="muted small">
        {i.hosts > 0 ? (
          <>
            último status <Time value={i.last_reported_at} />
          </>
        ) : (
          'nenhum host informa esta versão'
        )}
      </div>
    </div>
  );
}

function ChannelBadge({ channel }: { channel: string }) {
  return <Badge tone={channel === 'beta' ? 'info' : 'neutral'}>{CHANNEL_LABEL[channel] ?? channel}</Badge>;
}

/** What withdrawing changes, from the same facts the row shows: the rings that offer it and the hosts that run it. */
function WithdrawImpact({ r }: { r: AgentRelease }) {
  const rings = r.rings ?? [];
  const hosts = r.installed?.hosts ?? 0;
  return (
    <ul className="release-impact">
      <li>
        {rings.length > 0 ? (
          <>
            {rings.length === 1 ? 'O anel ' : 'Os anéis '}
            <strong>{rings.join(', ')}</strong> {rings.length === 1 ? 'deixa' : 'deixam'} de oferecê-la na hora e{' '}
            {rings.length === 1 ? 'passa' : 'passam'} à versão anterior desta arquitetura (nunca uma mais nova que uma
            versão fixada). Instalações novas desses anéis usam a anterior.
          </>
        ) : (
          'Nenhum anel a oferece agora: nenhuma instalação ou atualização em curso muda.'
        )}
      </li>
      <li>
        {hosts > 0 ? (
          <>
            <strong>{plural(hosts, 'host a tem instalada', 'hosts a têm instalada')}</strong> e{' '}
            {hosts === 1 ? 'continua' : 'continuam'} com ela: retirar não desinstala nem faz downgrade (para isso, fixe o
            anel na versão anterior com autorização de downgrade).
          </>
        ) : (
          'Nenhum host informa estar nesta versão.'
        )}
      </li>
      <li>A retirada é definitiva para esta versão e fica registrada na auditoria.</li>
    </ul>
  );
}

function ReleaseActions({ r, onChange }: { r: AgentRelease; onChange: () => void }) {
  const notify = useNotify();
  if (r.withdrawn_at) return null;
  return (
    <div className="install-actions">
      {r.arch === WINDOWS_TARGET && !r.msi_sha256 ? <MsiUpload r={r} onChange={onChange} /> : null}
      {!r.promoted ? (
        <ConfirmButton
          small
          tone="primary"
          label="Promover"
          title={`Promover a versão ${r.version} (${r.arch})?`}
          description={`Ela passa a ser candidata do canal ${CHANNEL_LABEL[r.channel] ?? r.channel}. Com o modo “Mais recente”, os novos instaladores de ${r.arch} passam a usá-la se ela for a mais nova. Agentes já instalados não mudam.`}
          confirmLabel="Promover"
          onConfirm={() => installApi.promoteRelease(r.id)}
          onDone={() => {
            notify('success', `Versão ${r.version} (${r.arch}) promovida.`);
            onChange();
          }}
        />
      ) : null}
      {r.channel === 'beta' ? (
        <ConfirmButton
          small
          label="Promover a estável"
          title={`Promover a versão beta ${r.version} (${r.arch}) ao canal estável?`}
          description="Ela passa a ser candidata do canal estável (e continua para quem usa o beta). A seleção de cada arquitetura decide se ela entra em uso."
          confirmLabel="Promover a estável"
          onConfirm={() => installApi.promoteRelease(r.id, 'stable')}
          onDone={() => {
            notify('success', `Versão ${r.version} (${r.arch}) agora é estável.`);
            onChange();
          }}
        />
      ) : null}
      <ConfirmButton
        small
        quietTrigger
        tone="danger"
        label="Retirar"
        title={`Retirar a versão ${r.version} (${r.arch})?`}
        description={<WithdrawImpact r={r} />}
        confirmLabel="Retirar"
        onConfirm={() => installApi.withdrawRelease(r.id)}
        onDone={() => {
          notify('success', 'Versão retirada.');
          onChange();
        }}
      />
    </div>
  );
}

function MsiUpload({ r, onChange }: { r: AgentRelease; onChange: () => void }) {
  const notify = useNotify();
  const fileRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const upload = async () => {
    const file = fileRef.current?.files?.[0];
    if (!file) return;
    const form = new FormData();
    form.append('file', file, file.name);
    setBusy(true);
    setError(null);
    try {
      await installApi.uploadMsi(r.id, form);
      notify('success', `MSI da versão ${r.version} enviado.`);
      onChange();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="install-msi">
      <label className="small">
        MSI desta versão
        <input type="file" accept=".msi,application/x-msi" ref={fileRef} aria-label={`MSI da versão ${r.version}`} />
      </label>
      <button type="button" className="btn btn-small" onClick={upload} disabled={busy}>
        {busy ? 'Enviando…' : 'Enviar MSI'}
      </button>
      <InlineError error={error} />
    </div>
  );
}

export function AgentReleases({
  releases,
  platformAdmin,
  onChange,
}: {
  releases: AsyncState<AgentReleaseList>;
  platformAdmin: boolean;
  onChange: () => void;
}) {
  const notify = useNotify();
  const fileRef = useRef<HTMLInputElement>(null);
  const [showWithdrawn, setShowWithdrawn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);

  const upload = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLocalError(null);
    const file = fileRef.current?.files?.[0];
    if (!file) {
      setLocalError('Escolha o pacote assinado (payload-<versão>-<arch>.tar.gz).');
      return;
    }
    const form = new FormData();
    form.append('file', file, file.name);
    setBusy(true);
    try {
      const r = await installApi.uploadRelease(form);
      notify('success', `Versão ${r.version} (${r.arch}) verificada e publicada (sha256 ${r.sha256.slice(0, 12)}…).`);
      if (fileRef.current) fileRef.current.value = '';
      onChange();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Versões do agente">
      <p className="muted">
        Pacotes gerados pelo <Mono>release/sign.sh</Mono> do agente (<Mono>manifest.json</Mono> +{' '}
        <Mono>manifest.sig</Mono> Ed25519), enviados aqui ou importados do CI do agente. A plataforma confere a
        assinatura com a chave de release configurada e cada arquivo antes de aceitar; o host confere de novo.
      </p>
      <p className="muted small">
        <strong>Oferecida</strong>: o catálogo do anel indicado lista a versão (é a que os hosts daquele anel instalam e
        para a qual se atualizam). <strong>Instalada</strong>: quantos hosts ativos informam estar nela, do total desta
        arquitetura. A seleção (canal, mais recente, N-1 ou fixada) decide apenas o que entra no primeiro anel.
      </p>
      <Loadable skeleton="table" state={releases} isEmpty={(d) => d.items.length === 0} empty="Nenhuma versão do agente enviada.">
        {(d) => {
          // Withdrawn releases (pruned by the importer or by an administrator) stay as history: a host can still
          // report one. Folded by default, unless hosts still run it.
          const kept = (r: AgentRelease) => !r.withdrawn_at || (r.installed?.hosts ?? 0) > 0;
          const folded = d.items.filter((r) => !kept(r));
          const rows = showWithdrawn ? d.items : d.items.filter(kept);
          return (
          <>
          <div className="table-wrap">
            <CardTable className="table">
              <caption className="sr-only">Versões do agente</caption>
              <thead>
                <tr>
                  <th scope="col">Versão</th>
                  <th scope="col">Arquitetura</th>
                  <th scope="col">Canal</th>
                  <th scope="col">Pacote</th>
                  <th scope="col">Origem</th>
                  <th scope="col">Situação</th>
                  <th scope="col">Instalada</th>
                  {platformAdmin ? (
                    <th scope="col">
                      <span className="sr-only">Ações</span>
                    </th>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => {
                  return (
                    <tr key={r.id}>
                      <td>
                        <strong className="release-version">{r.version}</strong>
                      </td>
                      <td>{r.arch}</td>
                      <td>
                        <ChannelBadge channel={r.channel} />
                      </td>
                      <td>
                        <div className="release-package">
                          <span>{formatBytes(r.size)}</span>
                          <span className="muted small">
                            {' '}
                            · {r.mode} · {r.files} arquivos
                          </span>
                        </div>
                        {r.arch === WINDOWS_TARGET ? (
                          <div className="muted small">{r.msi_name ? `MSI ${formatBytes(r.msi_size ?? 0)}` : 'sem MSI'}</div>
                        ) : null}
                        <div className="small">
                          <Mono title={`SHA-256 ${r.sha256}`}>{`${r.sha256.slice(0, 16)}…`}</Mono>
                        </div>
                      </td>
                      <td>
                        <div>{SOURCE_LABEL[r.source] ?? r.source}</div>
                        {r.source_ref ? <div className="muted small install-ref">{r.source_ref}</div> : null}
                        <div className="muted small release-dates">
                          <span>{r.source === 'upload' ? 'enviada' : 'publicada no CI'}</span>{' '}
                          <Time value={r.published_at ?? r.uploaded_at} />
                        </div>
                        {r.promoted_at && r.source !== 'upload' ? (
                          <div className="muted small">
                            promovida <Time value={r.promoted_at} />
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <ReleaseOffer r={r} />
                      </td>
                      <td>
                        <ReleaseInstalledCell r={r} />
                      </td>
                      {platformAdmin ? (
                        <td>
                          <ReleaseActions r={r} onChange={onChange} />
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </CardTable>
          </div>
          <p className="muted small release-retention">
            {d.keep
              ? `A importação automática guarda as ${formatNumber(d.keep)} versões mais recentes de cada arquitetura, canal e origem. `
              : ''}
            As mais antigas são retiradas: o pacote é apagado e a versão deixa de ser oferecida, mas continua listada
            como histórico, porque um host ainda pode informar que roda nela. Versões enviadas à mão nunca são retiradas
            sozinhas.{' '}
            {folded.length > 0 ? (
              <button type="button" className="btn btn-link btn-small" aria-expanded={showWithdrawn} onClick={() => setShowWithdrawn((v) => !v)}>
                {showWithdrawn
                  ? 'Ocultar as versões retiradas'
                  : `Mostrar ${plural(folded.length, 'versão retirada', 'versões retiradas')} sem hosts`}
              </button>
            ) : null}
          </p>
          </>
          );
        }}
      </Loadable>
      {platformAdmin ? (
        <form onSubmit={upload} className="filters filters-plain" aria-label="Enviar versão do agente">
          <Field label="Pacote assinado (.tar.gz)">
            <input type="file" accept=".tar.gz,.tgz,application/gzip" ref={fileRef} aria-required="true" />
          </Field>
          <div className="filters-actions">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Verificando…' : 'Enviar e verificar'}
            </button>
          </div>
          {localError ? (
            <div className="inline-error" role="alert">
              {localError}
            </div>
          ) : null}
          <InlineError error={error} />
        </form>
      ) : (
        <p className="muted small">Somente administradores da plataforma enviam ou retiram versões.</p>
      )}
    </Card>
  );
}

// ------------------------------------------------------------------ selection per architecture

function selectionSummary(channel: ReleaseChannel, mode: SelectionMode, pinned: AgentRelease | undefined, auto: boolean) {
  const what = mode === 'pinned' ? `versão fixada ${pinned ? pinned.version : '—'}` : MODE_LABEL[mode].toLowerCase();
  return `Canal ${CHANNEL_LABEL[channel]}, ${what}, promoção automática ${auto ? 'ligada' : 'desligada'}.`;
}

function SelectionRow({
  sel,
  releases,
  platformAdmin,
  onChange,
}: {
  sel: ReleaseSelection;
  releases: AgentRelease[];
  platformAdmin: boolean;
  onChange: () => void;
}) {
  const notify = useNotify();
  const [channel, setChannel] = useState<ReleaseChannel>(sel.channel);
  const [mode, setMode] = useState<SelectionMode>(sel.mode);
  const [pinnedId, setPinnedId] = useState(sel.release_id ?? '');
  const [auto, setAuto] = useState(sel.auto_promote);
  const pinnable = releases.filter((r) => r.arch === sel.arch && !r.withdrawn_at);
  const pinned = pinnable.find((r) => r.id === pinnedId);
  const dirty =
    channel !== sel.channel ||
    mode !== sel.mode ||
    auto !== sel.auto_promote ||
    (mode === 'pinned' && pinnedId !== (sel.release_id ?? ''));
  const current = sel.active_release;
  return (
    <section className="install-selection" aria-label={`Seleção ${sel.arch}`}>
      <h3>{sel.arch}</h3>
      <p>
        <span title="A versão para a qual esta seleção resolve. O primeiro anel a segue (salvo se fixado); os demais a recebem pelos portões.">
          A seleção resolve para:
        </span>{' '}
        {current ? (
          <>
            <strong>{current.version}</strong> <ChannelBadge channel={current.channel} />{' '}
            <span className="muted small">{SOURCE_LABEL[current.source] ?? current.source}</span>
          </>
        ) : (
          <Badge tone="danger">nenhuma versão</Badge>
        )}
        {sel.notes.length ? (
          <span className="muted small"> · {sel.notes.map((n) => SELECTION_NOTE_LABEL[n] ?? n).join('; ')}</span>
        ) : null}
      </p>
      {platformAdmin ? (
        <div className="grid grid-3">
          <Field label="Canal">
            <select value={channel} onChange={(e) => setChannel(e.target.value as ReleaseChannel)}>
              <option value="stable">Estável</option>
              <option value="beta">Beta (a mais nova entre beta e estável)</option>
            </select>
          </Field>
          <Field label="Modo">
            <select value={mode} onChange={(e) => setMode(e.target.value as SelectionMode)}>
              {(Object.keys(MODE_LABEL) as SelectionMode[]).map((m) => (
                <option key={m} value={m}>
                  {MODE_LABEL[m]}
                </option>
              ))}
            </select>
          </Field>
          {mode === 'pinned' ? (
            <Field label="Versão fixada">
              <select value={pinnedId} onChange={(e) => setPinnedId(e.target.value)}>
                <option value="">Escolha…</option>
                {pinnable.map((r) => (
                  <option key={r.id} value={r.id}>
                    {`${r.version} (${CHANNEL_LABEL[r.channel] ?? r.channel})`}
                  </option>
                ))}
              </select>
            </Field>
          ) : (
            <span />
          )}
          <label className="check span-3">
            <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
            Promover automaticamente as versões importadas do CI (sem isso, cada importação espera “Promover”)
          </label>
          <div className="span-3">
            <ConfirmButton
              tone="primary"
              label="Salvar seleção"
              disabled={!dirty || (mode === 'pinned' && !pinned)}
              disabledReason={!dirty ? 'Nada mudou.' : 'Escolha a versão fixada.'}
              title={`Alterar a seleção de ${sel.arch}?`}
              description={`${selectionSummary(channel, mode, pinned, auto)} Novos comandos de instalação e instaladores completos de ${sel.arch} passam a usar a versão resultante; agentes já instalados não mudam.`}
              confirmLabel="Salvar"
              onConfirm={() =>
                installApi.putSelection({
                  arch: sel.arch,
                  channel,
                  mode,
                  release_id: mode === 'pinned' ? pinnedId : null,
                  auto_promote: auto,
                })
              }
              onDone={(result) => {
                const saved = result as ReleaseSelection;
                notify(
                  'success',
                  `Seleção de ${sel.arch} salva${saved.active_release ? `: em uso ${saved.active_release.version}` : ''}.`,
                );
                onChange();
              }}
            />
          </div>
        </div>
      ) : (
        <p className="muted small">
          {selectionSummary(sel.channel, sel.mode, releases.find((r) => r.id === sel.release_id), sel.auto_promote)}
        </p>
      )}
    </section>
  );
}

export function ReleaseSelectionCard({
  selection,
  releases,
  platformAdmin,
  onChange,
}: {
  selection: AsyncState<ItemsList<ReleaseSelection>>;
  releases: AsyncState<ItemsList<AgentRelease>>;
  platformAdmin: boolean;
  onChange: () => void;
}) {
  return (
    <Card title="Versão usada pelos instaladores">
      <p className="muted">
        Por arquitetura: o canal (estável, ou beta = a mais nova entre beta e estável), o modo (a mais recente, a anterior
        N-1, ou uma versão fixada) e se as versões importadas do CI entram em uso sozinhas. A ordem é a da versão assinada
        no manifesto, nunca a data de envio. Uma versão retirada nunca é usada.
      </p>
      <Loadable state={selection}>
        {(d) => (
          <div className="stack">
            {d.items.map((sel) => (
              <SelectionRow
                key={`${sel.arch}-${sel.updated_at ?? 'default'}-${sel.release_id ?? ''}`}
                sel={sel}
                releases={releases.data?.items ?? []}
                platformAdmin={platformAdmin}
                onChange={onChange}
              />
            ))}
          </div>
        )}
      </Loadable>
      {!platformAdmin ? <p className="muted small">A seleção só é alterada por administradores da plataforma.</p> : null}
    </Card>
  );
}

// ------------------------------------------------------------------ automatic import (release-sync)

const COUNT_LABEL: [keyof NonNullable<ReleaseSyncStatus['counts']>, string][] = [
  ['imported', 'importadas'],
  ['skipped', 'já presentes'],
  ['rejected', 'recusadas'],
  ['failed', 'falhas'],
  ['pruned', 'removidas (retenção)'],
];

/** How each line of the importer's list reads: a refusal (verification said no) or a transient failure. */
function rejectionBadge(r: SyncRejection): { tone: Tone; label: string; title: string } {
  if (r.kind === 'failed') {
    return r.reason.includes('(yet)')
      ? { tone: 'info', label: 'Aguardando assinatura', title: 'Publicada depois do último carimbo assinado da trilha: entra na próxima execução depois que o CI do agente reassinar (todo dia).' }
      : { tone: 'warning', label: 'Falha temporária', title: 'Tentada de novo na próxima execução.' };
  }
  return { tone: 'danger', label: 'Recusada', title: 'A verificação recusou esta versão: ela nunca é usada.' };
}

export function ReleaseSync({
  sync,
  platformAdmin,
  onChange,
}: {
  sync: AsyncState<ReleaseSyncStatus>;
  platformAdmin: boolean;
  onChange: () => void;
}) {
  const notify = useNotify();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const runNow = async () => {
    setBusy(true);
    setError(null);
    try {
      const s = await installApi.syncNow();
      notify(
        'success',
        s.service_running
          ? 'Sincronização pedida: o serviço release-sync começa em alguns segundos.'
          : 'Sincronização pedida, mas o serviço release-sync não deu sinal recentemente: confira se ele está em execução.',
      );
      onChange();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card
      title="Importação automática de versões"
      actions={
        <>
          <button type="button" className="btn btn-small" onClick={sync.reload}>
            Atualizar
          </button>
          {platformAdmin ? (
            <button type="button" className="btn btn-small btn-primary" onClick={runNow} disabled={busy}>
              {busy ? 'Pedindo…' : 'Sincronizar agora'}
            </button>
          ) : null}
        </>
      }
    >
      <InlineError error={error} />
      <Loadable state={sync}>
        {(s) => {
          const outcome = s.last_outcome ? SYNC_OUTCOME[s.last_outcome] : undefined;
          return (
            <div className="stack">
              <p>
                {s.service_running ? (
                  <Badge tone="success">Serviço ativo</Badge>
                ) : (
                  <Badge tone="warning">Serviço release-sync sem sinal</Badge>
                )}{' '}
                {s.configured ? (
                  <>
                    Origem: {s.source === 'github' ? 'GitHub Releases' : 'índice HTTPS'} <Mono>{s.source_name ?? '—'}</Mono>
                    {s.interval_s ? ` · a cada ${Math.round(s.interval_s / 60)} min` : ''}
                  </>
                ) : (
                  <>
                    Nenhuma origem configurada: defina <Mono>OPENEDR_AGENT_RELEASE_GITHUB_REPO</Mono> e o token (ou{' '}
                    <Mono>OPENEDR_AGENT_RELEASE_INDEX_URL</Mono>) no serviço <Mono>release-sync</Mono>.
                  </>
                )}
              </p>
              {s.service_seen_at && !s.service_running ? (
                <p className="muted small">
                  Último sinal do serviço: <Time value={s.service_seen_at} />
                </p>
              ) : null}
              {s.running ? <p>Sincronização em andamento…</p> : null}
              {s.requested_at && !s.running ? (
                <p className="muted small">
                  Sincronização pedida em <Time value={s.requested_at} />, aguardando o serviço.
                </p>
              ) : null}
              {s.last_finished_at ? (
                <div>
                  Última execução: <Time value={s.last_finished_at} />{' '}
                  {outcome ? <Badge tone={outcome.tone}>{outcome.label}</Badge> : s.last_outcome}
                  <ul className="install-counts" aria-label="Resultado da última sincronização">
                    {COUNT_LABEL.map(([key, label]) => (
                      <li key={key}>
                        <strong>{s.counts?.[key] ?? 0}</strong> {label}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p className="muted">Nenhuma sincronização concluída ainda.</p>
              )}
              {s.warnings?.length ? (
                <ul className="install-gaps" aria-label="Avisos de configuração do release-sync">
                  {s.warnings.map((w) => (
                    <li key={w}>
                      <Badge tone="warning">Configuração</Badge> {w}
                    </li>
                  ))}
                </ul>
              ) : null}
              {s.last_error ? (
                <div className="inline-error" role="alert">
                  {s.last_error}
                </div>
              ) : null}
              {s.rejections?.length ? (
                <ul className="install-gaps" aria-label="Versões recusadas ou com falha">
                  {s.rejections.map((r, i) => (
                    <li key={`${r.release}-${r.asset}-${i}`}>
                      <Badge tone={rejectionBadge(r).tone} title={rejectionBadge(r).title}>
                        {rejectionBadge(r).label}
                      </Badge>{' '}
                      <Mono>{r.release}</Mono> · {r.asset}: {r.reason}
                      {r.known ? <span className="muted small"> (já recusada antes, com as regras desta versão da plataforma)</span> : null}
                    </li>
                  ))}
                </ul>
              ) : null}
              {s.counts?.outside_window ? (
                <p className="muted small">
                  {plural(s.counts.outside_window, 'versão antiga do índice está', 'versões antigas do índice estão')} fora da
                  janela assinada pelo CI do agente e {s.counts.outside_window === 1 ? 'foi ignorada' : 'foram ignoradas'}: o
                  carimbo diário só cobre as releases recentes. Não é erro, e a plataforma retiraria essas versões pela
                  retenção de qualquer forma.
                </p>
              ) : null}
              {s.next_run_at ? (
                <p className="muted small">
                  Próxima execução: <Time value={s.next_run_at} />
                </p>
              ) : null}
              <p className="muted small">
                O serviço confere a assinatura do <Mono>release.json</Mono> e de cada pacote com a chave de release
                configurada antes de guardar qualquer coisa; uma versão recusada nunca é usada.
              </p>
            </div>
          );
        }}
      </Loadable>
    </Card>
  );
}

// ------------------------------------------------------------------ uninstall

const UNINSTALL = 'sudo /opt/sensor-spl/bin/sensor-installer uninstall';

// ------------------------------------------------------------------ Windows (contracts C1/C2)

export function WindowsInstall({ status, isAdmin }: { status: AsyncState<InstallStatus>; isAdmin: boolean }) {
  const notify = useNotify();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const download = async (w: WindowsInstallStatus) => {
    setBusy(true);
    setError(null);
    try {
      const { blob, filename } = await installApi.windowsMsi();
      saveBlob(blob, filename ?? w.release?.msi_name ?? 'OpenEDRAgent.msi');
      notify('success', 'MSI baixado. Distribua-o com a linha msiexec gerada para um link.');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Agente Windows">
      <Loadable state={status}>
        {(s) => {
          const w = s.windows;
          if (!w) return <p className="muted">Esta plataforma ainda não oferece o agente Windows.</p>;
          const key = w.install_provision_key;
          return (
            <div className="stack">
              <p>
                {w.ready ? <Badge tone="success">Pronto</Badge> : <Badge tone="warning">Pendente</Badge>}{' '}
                {w.release ? (
                  <>
                    Versão <strong>{w.release.version}</strong> ({CHANNEL_LABEL[w.release.channel] ?? w.release.channel})
                    {w.release.msi && w.release.msi_name ? (
                      <>
                        {' '}
                        · <Mono>{w.release.msi_name}</Mono> ({formatBytes(w.release.msi_size ?? 0)})
                      </>
                    ) : (
                      ' · sem MSI'
                    )}
                  </>
                ) : (
                  'o anel padrão não oferece nenhuma versão Windows'
                )}
              </p>
              {w.gaps.length ? (
                <ul className="install-gaps" aria-label="Pendências do agente Windows">
                  {w.gaps.map((g) => (
                    <li key={g.code}>
                      <Badge tone={SEVERITY[g.severity]?.tone ?? 'neutral'}>{SEVERITY[g.severity]?.label ?? g.severity}</Badge>{' '}
                      {gapLabel(g)}
                    </li>
                  ))}
                </ul>
              ) : null}
              {isAdmin ? (
                <div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => void download(w)}
                    disabled={busy || !w.release?.msi}
                  >
                    {busy ? 'Baixando…' : 'Baixar MSI'}
                  </button>
                  {w.release?.msi_sha256 ? (
                    <span className="muted small">
                      {' '}
                      SHA-256 <Mono title={w.release.msi_sha256}>{`${w.release.msi_sha256.slice(0, 16)}…`}</Mono>
                    </span>
                  ) : null}
                  <InlineError error={error} />
                </div>
              ) : null}
              <section aria-label="Chave de provisionamento">
                <h3 className="small">Chave de provisionamento (install-provision)</h3>
                {key.current ? (
                  <>
                    <p className="small muted">
                      Assina o documento de instalação que cada host Windows recebe. Chave pública atual (id{' '}
                      <Mono>{key.current.key_id}</Mono>):
                    </p>
                    <p>
                      <Mono>{key.current.public_key_hex}</Mono>
                    </p>
                    {key.ci_value ? (
                      <div className="secret-row">
                        <CopyButton value={key.ci_value} label="Copiar chaves públicas" />
                        <span className="muted small">
                          para a variável <Mono>OPENEDR_INSTALL_PROVISION_PUBLIC_KEYS</Mono> do CI do agente (opcional:
                          fixa estas chaves no instalador).
                        </span>
                      </div>
                    ) : null}
                    {key.reserve.length ? (
                      <p className="small muted">
                        Reserva: {key.reserve.map((k) => k.key_id).join(', ')} (a semente fica offline; backup em
                        Plataforma › Chaves).
                      </p>
                    ) : null}
                  </>
                ) : (
                  <p className="small muted">
                    Não configurada: gere com <Mono>openedr-signer gen-keys</Mono> (linhas{' '}
                    <Mono>OPENEDR_SIGNER_INSTALL_PROVISION_KEY</Mono>), reinicie o assinador e exporte os chaveiros.
                  </p>
                )}
              </section>
            </div>
          );
        }}
      </Loadable>
    </Card>
  );
}

export function UninstallHelp() {
  return (
    <Card title="Desinstalar o agente">
      <p>No host, como root:</p>
      <pre className="install-snippet" tabIndex={0} aria-label="Comando de desinstalação">
        {UNINSTALL}
      </pre>
      <CopyButton value={UNINSTALL} label="Copiar" className="btn btn-small" />
      <ul className="small install-notes">
        <li>
          Para as units, devolve a rede ao host se ele estiver isolado e desregistra o dispositivo na plataforma (ele passa
          a constar como desregistrado). Configuração e estado em <Mono>/etc/sensor-spl</Mono> e{' '}
          <Mono>/var/lib/sensor-spl</Mono> são mantidos.
        </li>
        <li>
          <Mono>--purge</Mono> apaga também configuração, estado e logs; <Mono>--keep-isolation</Mono> mantém o isolamento
          de rede; <Mono>--no-deregister</Mono> não avisa a plataforma (o dispositivo continua na lista até ser revogado).
        </li>
        <li>
          Conferir uma instalação: <Mono>sudo /opt/sensor-spl/bin/sensor-installer verify</Mono>.
        </li>
      </ul>
    </Card>
  );
}
