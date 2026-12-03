import { Time } from '../../components/ui';

/** Backends of the Windows agent's ``<isolation backend>`` (13_cloud_agent/isolation.rs). */
export const ISOLATION_BACKEND_LABEL: Record<string, string> = {
  'wfp+com': 'driver WFP + Firewall do Windows',
  wfp: 'driver WFP (sem a regra persistente do Firewall)',
  'wfpu+com': 'filtros WFP do agente (modo usuário) + Firewall do Windows',
  wfpu: 'filtros WFP do agente (modo usuário, sem a regra persistente do Firewall)',
  com: 'Firewall do Windows',
  none: 'nenhuma camada',
};

function unixDate(value: unknown): string | null {
  const n = typeof value === 'string' && /^[0-9]{1,12}$/.test(value) ? Number(value) : 0;
  return n > 0 ? new Date(n * 1000).toISOString() : null;
}

/**
 * "Confirmado pelo agente" only when the agent reports the isolation as enforced. An agent before the
 * ``requested`` attribute keeps the old reading (its ``state`` was the confirmed request).
 */
export function isolationEnforcedByAgent(status?: Record<string, unknown> | null): boolean {
  const iso = status?.isolation as Record<string, unknown> | undefined;
  if (!iso || typeof iso.requested !== 'string') return true;
  return iso.state === 'isolated';
}

/**
 * What the agent says is enforcing the isolation (the Windows ``<isolation>`` element): the console's
 * "isolated" is the confirmed request, this is the enforcement. An agent before this element shows nothing.
 */
export function IsolationEnforcement({ status }: { status?: Record<string, unknown> | null }) {
  const iso = status?.isolation as Record<string, unknown> | undefined;
  if (!iso || typeof iso.state !== 'string' || typeof iso.requested !== 'string') return null;
  if (iso.state === 'not_enforced') {
    return (
      <p role="alert">
        <strong>O agente NÃO está impondo o isolamento</strong> (nenhuma camada confirmou
        {typeof iso.error === 'string' ? `: ${iso.error}` : ''}). Veja a saúde do dispositivo.
      </p>
    );
  }
  if (iso.state !== 'isolated') return null;
  const backend = typeof iso.backend === 'string' ? ISOLATION_BACKEND_LABEL[iso.backend] : undefined;
  const expires = unixDate(iso.expiresAt);
  return (
    <p className="small">
      Imposto por: {backend ?? 'desconhecido'}
      {iso.degraded === 'true' ? ' (degradado: uma camada falhou, a outra segura)' : ''}.
      {expires ? (
        <>
          {' '}
          Liberação automática em <Time value={expires} />.
        </>
      ) : null}
    </p>
  );
}
