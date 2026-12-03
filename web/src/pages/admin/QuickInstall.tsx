import { useRef, useState } from 'react';
import { Link } from 'react-router';
import { tokensApi } from '../../api/endpoints';
import { installApi, type AgentOs, type InstallLink, type InstallLinkCreated, type InstallStatus } from '../../api/install';
import type { EnrollmentToken, ItemsList } from '../../api/types';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Button, Card, InlineError, Time } from '../../components/ui';
import type { AsyncState } from '../../hooks/useAsync';
import { plural } from '../../lib/format';
import { CommandReveal, tokenUsable, WindowsCommandReveal } from './InstallerSections';

/**
 * One-click install command: the operator does
 * not create tokens or links. The console keeps one default enrollment token per tenant (no group
 * or tags, the longest validity the API allows, renewed before it runs out) and asks a fresh
 * install link from it with the longest link validity. The link keeps every property of the
 * manual flow: secret shown once, expiry, revocation in "Links de instalação", audit, and a
 * single-use registration credential per host. The link is SINGLE-USE (one download, one host): the
 * platform default since the security review of 11/2026, asked for explicitly here so the card's text
 * cannot drift from what the API does. Custom group/tags, validity and download limits stay in the
 * advanced generator below.
 */

export const DEFAULT_TOKEN_NAME = 'Instalação padrão (console)';
const TOKEN_DAYS = 365;
const LINK_HOURS = 720;
/** Downloads per one-click command: one host each (the API default, sent explicitly). */
export const QUICK_LINK_MAX_USES = 1;
/** A default token with less time than this left is replaced by a new one. */
const RENEW_BEFORE_MS = 30 * 86_400_000;

function msLeft(t: EnrollmentToken, now: number): number {
  return t.expires_at ? new Date(t.expires_at).getTime() - now : Number.POSITIVE_INFINITY;
}

/** A token with the default name AND the default shape: one created by hand with that name but a group,
 * tags, a use limit or session re-authentication is never reused (hosts would join with the wrong ones). */
function plainDefault(t: EnrollmentToken): boolean {
  return (
    t.name === DEFAULT_TOKEN_NAME &&
    !t.group &&
    (!t.tags || Object.keys(t.tags).length === 0) &&
    t.max_uses === null &&
    !t.allow_session_reauth
  );
}

/** The default token to use, or null when a new one must be created. */
export function pickDefaultToken(tokens: EnrollmentToken[], now: number = Date.now()): EnrollmentToken | null {
  const candidates = tokens
    .filter((t) => plainDefault(t) && tokenUsable(t) && msLeft(t, now) >= RENEW_BEFORE_MS)
    .sort((a, b) => msLeft(b, now) - msLeft(a, now));
  return candidates[0] ?? null;
}

/** Hours for the link: the API maximum, never past the token's own expiry. */
export function linkHours(token: EnrollmentToken, now: number = Date.now()): number {
  const left = Math.floor(msLeft(token, now) / 3_600_000);
  return Math.max(1, Math.min(LINK_HOURS, left));
}

/** `onToken` hears about a default token created here, so a retry after a failed link reuses it. */
export async function obtainInstallLink(
  tokens: EnrollmentToken[],
  os: AgentOs,
  onToken?: (token: EnrollmentToken) => void,
): Promise<InstallLinkCreated> {
  let token = pickDefaultToken(tokens);
  if (!token) {
    // The secret of the enrollment token is never shown nor kept: the link refers to it on the server. It has
    // no use limit (an explicit choice: the API bounds a token to 100 by default) so it stays the reusable
    // default shape below; what reaches a host is the single-use link.
    const created = await tokensApi.create({ name: DEFAULT_TOKEN_NAME, expires_in_days: TOKEN_DAYS, max_uses: null });
    token = {
      id: created.id,
      name: created.name,
      prefix: created.prefix,
      group: created.group,
      tags: created.tags,
      max_uses: created.max_uses,
      uses: created.uses,
      allow_session_reauth: created.allow_session_reauth,
      expires_at: created.expires_at,
      revoked: created.revoked,
      created_at: created.created_at,
    };
    onToken?.(token);
  }
  const when = new Date().toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' });
  return installApi.createLink({
    enrollment_token_id: token.id,
    name: `Comando ${os === 'windows' ? 'Windows' : 'Linux'} · ${when}`,
    expires_in_hours: linkHours(token),
    max_uses: QUICK_LINK_MAX_USES,
  });
}

/** What the link the API returned allows, in the words of the command reveal above it. */
function usesText(maxUses: number | null, windows: boolean): string {
  if (maxUses === null) return 'sem limite de instalações';
  return `para até ${windows ? plural(maxUses, 'instalação', 'instalações') : plural(maxUses, 'download', 'downloads')}`;
}

export function QuickInstall({
  os,
  tokens,
  status,
  onCreated,
}: {
  os: AgentOs;
  tokens: AsyncState<ItemsList<EnrollmentToken>>;
  status: AsyncState<InstallStatus>;
  onCreated: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  // The command lives only in this state until the operator hides it.
  const [created, setCreated] = useState<InstallLinkCreated | null>(null);
  // A default token this card created: reused by a retry even before the token list reloads, so a
  // refused link (409, 429, 5xx) never leaves a trail of unlimited tokens behind.
  const createdToken = useRef<EnrollmentToken | null>(null);
  const windows = os === 'windows';
  const ready = (windows ? status.data?.windows?.ready : status.data?.ready) ?? false;

  const obtain = async () => {
    setBusy(true);
    setError(null);
    const known = tokens.data?.items ?? [];
    const own = createdToken.current;
    try {
      const link = await obtainInstallLink(own ? [own, ...known] : known, os, (t) => {
        createdToken.current = t;
      });
      setCreated(link);
      onCreated();
    } catch (err) {
      setError(err);
      // The token may exist even though the link failed: show it in the list.
      if (createdToken.current) onCreated();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title={windows ? 'Instalar o agente no Windows' : 'Instalar o agente no Linux'}
      subtitle="Gere o comando e execute-o nos dispositivos que deseja registrar."
      className="quick-install"
    >
      {created ? (
        windows ? (
          <WindowsCommandReveal link={created} onDismiss={() => setCreated(null)} />
        ) : (
          <CommandReveal link={created} onDismiss={() => setCreated(null)} />
        )
      ) : (
        <div className="stack">
          <ol className="quick-install-steps">
            <li>Clique em “Obter o comando de instalação”.</li>
            <li>
              {windows
                ? 'Rode a linha msiexec como administrador no host.'
                : 'Cole o comando no host Linux, num shell com sudo.'}
            </li>
            <li>
              O host aparece em <Link to="/devices?sort=-last_seen">Dispositivos</Link> assim que o agente se registra.
            </li>
          </ol>
          <div className="button-row">
            <Button variant="primary" size="lg" icon="install" loading={busy} disabled={!ready || tokens.data === undefined} onClick={() => void obtain()}>
              Obter o comando de instalação
            </Button>
            {!ready && status.data ? (
              <span className="muted small">Resolva as pendências bloqueantes da prontidão do instalador.</span>
            ) : null}
          </div>
          <p className="muted small">
            Cada comando instala um host: vale para {plural(QUICK_LINK_MAX_USES, 'download', 'downloads')}, por até 30
            dias, e quem o tiver registra um host neste tenant, então trate-o como segredo. Ele aparece uma única vez e
            pode ser revogado nas opções avançadas. Para outro host, clique de novo. Para vários hosts com o mesmo comando
            (GPO, Intune, automação), grupo e tags ou outra validade, use o comando personalizado.
          </p>
          <InlineError error={error} />
        </div>
      )}
      {created ? (
        <p className="muted small">
          Válido até <Time value={created.expires_at} />, {usesText(created.max_uses, windows)}.
        </p>
      ) : null}
    </Card>
  );
}

/**
 * Invalidate the one-click commands: revoking the default token makes every command made from it unusable for new
 * installs at once (links turn `token_revoked`); hosts already installed keep working, and the next click starts a
 * new default token. Its own card, away from the install task, saying how many commands it reaches.
 */
export function ExpireCommands({
  tokens,
  links,
  onDone,
}: {
  tokens: EnrollmentToken[] | undefined;
  links: InstallLink[] | undefined;
  onDone: () => void;
}) {
  const defaults = (tokens ?? []).filter((t) => plainDefault(t) && !t.revoked);
  if (defaults.length === 0) return null;
  const ids = new Set(defaults.map((t) => t.id));
  const live = (links ?? []).filter((l) => ids.has(l.enrollment_token_id) && !l.revoked_at && l.status === 'active').length;
  return (
    <Card title="Comandos de um clique já gerados">
      <p className="muted">
        {live > 0
          ? `${plural(live, 'comando ainda pode', 'comandos ainda podem')} registrar hosts. `
          : 'Nenhum comando de um clique ainda válido; o token padrão continua ativo. '}
        Invalide se um comando vazou: os que ainda não foram usados deixam de instalar na hora, inclusive em scripts ou
        tickets; os hosts já instalados continuam funcionando.
      </p>
      <div className="button-row">
        <ConfirmButton
          label="Invalidar todos os comandos já gerados"
          title="Invalidar os comandos de instalação em um clique?"
          description={`${live > 0 ? `${plural(live, 'comando deixa', 'comandos deixam')} de instalar.` : 'O token padrão é revogado.'} Os hosts já instalados continuam funcionando; o próximo clique gera um comando novo.`}
          confirmLabel="Invalidar comandos"
          tone="danger"
          small
          onConfirm={async () => {
            for (const t of defaults) await tokensApi.revoke(t.id);
          }}
          onDone={onDone}
        />
      </div>
    </Card>
  );
}
