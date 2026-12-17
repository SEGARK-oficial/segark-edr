import type { ReactNode } from 'react';
import { Link } from 'react-router';
import type { Alert, AlertSummary } from '../../api/types';
import { Badge, Card, KeyValue, Mono, SeverityBadge, Time } from '../../components/ui';
import {
  ALERT_CATEGORY_LABEL,
  AUTHORIZATION_CHECK_LABEL,
  AUTHORIZATION_KIND_LABEL,
  AUTHORIZED_BY_LABEL,
  AUTHORIZED_LABEL,
  DEVICE_KIND_LABEL,
  DEVICE_SIGNATURE_LABEL,
  TAMPER_CATEGORY_LABEL,
  SHUTDOWN_CHECK_LABEL,
  SILENCE_OUTCOME_LABEL,
  SILENCE_STATE_LABEL,
  label,
} from '../../lib/labels';
import { CardTable } from '../../components/CardTable';

/** Agent tampering: the platform's SENSOR-SILENCED, the agent's SENSOR-STOPPING/DOWN, SENSOR-TAMPER-* and self-heal. */
export function isAgentTamper(alert: Pick<Alert, 'category' | 'policy_id'>): boolean {
  const policy = alert.policy_id ?? '';
  return alert.category === 'agent_tamper' || policy === 'SENSOR-SILENCED' || policy.startsWith('SENSOR-TAMPER-');
}

export function CategoryBadge({ alert }: { alert: Pick<Alert, 'category' | 'policy_id'> }) {
  if (!isAgentTamper(alert)) return null;
  return (
    // Neutral: the severity already says how bad it is (one colour channel per row); this only says what kind.
    <Badge tone="neutral" title="Parada, silêncio ou adulteração do próprio agente (T1685)">
      {label(ALERT_CATEGORY_LABEL, 'agent_tamper')}
    </Badge>
  );
}

/** `authorized` of SENSOR-STOPPING / SENSOR-TAMPER-*: absent ('') on older agents. An authorization only the host
 *  vouches for (`authorization_check=unverified`: the `installer` base, which root can forge) is a warning. */
export function AuthorizationBadge({
  value,
  check,
  shutdown,
  shutdownState,
}: {
  value: string | null | undefined;
  check?: string | null;
  /** The agent stopped because the host was shutting down (summary.host_shutdown). */
  shutdown?: string | null;
  /** The platform's boot_id check of that shutdown (summary.shutdown_state, openedr/silence.py). */
  shutdownState?: string | null;
}) {
  // Colour only where it asks for action: an unauthorized stop (amber; the severity already carries the red).
  if (shutdown === 'true' && shutdownState === 'forged')
    return (
      <Badge tone="danger" title="O host não reiniciou (mesmo boot_id do kernel): o desligamento foi forjado para parar o agente">
        desligamento forjado
      </Badge>
    );
  if (shutdown === 'true' && shutdownState === 'unverified')
    return (
      <Badge tone="warning" title="Não foi possível confirmar pelo boot_id do kernel que o host reiniciou">
        desligamento não confirmado
      </Badge>
    );
  if (shutdown === 'true')
    return (
      <Badge tone="neutral" title="O systemd estava desligando ou reiniciando o host quando o agente parou">
        desligamento do host
      </Badge>
    );
  if (value === 'false') return <Badge tone="warning">{AUTHORIZED_LABEL.false}</Badge>;
  if (value === 'true' && check === 'unverified')
    return (
      <Badge tone="neutral" title={AUTHORIZATION_CHECK_LABEL.unverified}>
        autorizada só no host
      </Badge>
    );
  if (value === 'true') return <Badge tone="neutral">{AUTHORIZED_LABEL.true.toLowerCase()}</Badge>;
  return null;
}

const SIGNATURE_TONE: Record<string, 'success' | 'danger' | 'warning' | 'neutral'> = {
  verified: 'success',
  invalid: 'danger',
  key_mismatch: 'danger',
  no_registered_key: 'warning',
  absent: 'neutral',
};

/** The device's Ed25519 signature of the alert (§18.6), checked by the platform against the registered key. */
export function SignatureBadge({ value }: { value: string | null | undefined }) {
  if (!value || value === 'unchecked') return null;
  return <Badge tone={SIGNATURE_TONE[value] ?? 'neutral'}>{label(DEVICE_SIGNATURE_LABEL, value)}</Badge>;
}

const REQUESTER: [keyof AlertSummary, string][] = [
  ['requested_by_user', 'Usuário'],
  ['requested_by_uid', 'UID'],
  ['requested_by_loginuid', 'UID de login (loginuid)'],
  ['requested_by_session', 'Sessão'],
  ['requested_by_tty', 'Terminal (TTY)'],
  ['requested_by_pid', 'PID'],
  ['requested_by_comm', 'Processo'],
  ['requested_by_exe', 'Executável'],
  ['requested_by_cmdline', 'Linha de comando'],
  ['requested_by_source', 'Fonte (ebpf_exec, siginfo, proc)'],
];

function text(value: unknown): string {
  return value === undefined || value === null ? '' : String(value);
}

function minutes(seconds: unknown): string | null {
  const n = Number(seconds);
  if (!Number.isFinite(n) || n <= 0) return null;
  return n < 60 ? `${n} s` : `${Math.round(n / 60)} min`;
}

/** The anti-tamper and silence details of an alert (who asked, which component, authorized or not; for
 *  SENSOR-SILENCED, the silence and what the agent reported when it came back). Nothing for other alerts. */
export function AgentTamperCard({ alert }: { alert: Alert }) {
  if (!isAgentTamper(alert)) return null;
  const s = alert.summary ?? {};
  const silenced = alert.policy_id === 'SENSOR-SILENCED';
  const requester = REQUESTER.filter(([k]) => text(s[k]) !== '');
  const authorized = text(s.authorized);
  const hasAntiTamper =
    authorized !== '' || requester.length > 0 || text(s.component) !== '' || text(s.tamper_category) !== '';
  if (!silenced && !hasAntiTamper) return null;
  const reported = Array.isArray(s.reported) ? s.reported : [];
  return (
    <Card title="Adulteração do agente" subtitle="MITRE T1685 (Defense Impairment: Disable or Modify Tools)">
      {silenced ? (
        <>
          <p className={s.silence_state === 'silenced' ? 'state state-error' : 'muted'} role="status">
            {s.silence_state === 'silenced' && s.silence_reason === 'host_shutdown' ? (
              <>
                <strong>Host desligado</strong> desde <Time value={s.silenced_since} />: o agente avisou que o host
                estava desligando ou reiniciando. Na volta, a plataforma confere o boot_id do kernel (mesmo boot =
                desligamento forjado).
              </>
            ) : s.silence_state === 'silenced' ? (
              <>
                <strong>Sensor silenciado</strong> desde <Time value={s.silenced_since} />: o dispositivo parou de falar
                com a plataforma. O alerta do próprio agente não chega com o enlace caído; verifique o host.
              </>
            ) : (
              label(SILENCE_STATE_LABEL, text(s.silence_state))
            )}
          </p>
          <KeyValue
            items={[
              ['Classe do dispositivo', label(DEVICE_KIND_LABEL, text(s.device_kind))],
              ['Último contato', <Time key="since" value={s.silenced_since} />],
              ['Limite de silêncio', minutes(s.threshold_s)],
              ['Último pedido de comandos', s.last_command_poll_at ? <Time key="poll" value={s.last_command_poll_at} /> : null],
              ['Canal push encerrado em', s.push_stream_closed_at ? <Time key="push" value={s.push_stream_closed_at} /> : null],
              ['Voltou a falar em', s.returned_at ? <Time key="back" value={s.returned_at} /> : null],
              ['Duração do silêncio', minutes(s.silence_duration_s)],
              ['Resultado', s.outcome ? label(SILENCE_OUTCOME_LABEL, text(s.outcome)) : null],
              ['Desligamento do host', s.shutdown_check ? label(SHUTDOWN_CHECK_LABEL, text(s.shutdown_check)) : null],
            ]}
          />
          {s.silence_state === 'closed' ? (
            reported.length ? (
              <CardTable className="table table-compact" aria-label="O que o agente relatou ao voltar">
                <caption className="muted small">O que o agente relatou ao voltar</caption>
                <thead>
                  <tr>
                    <th>Quando</th>
                    <th>Severidade</th>
                    <th>Alerta</th>
                    <th>Autorização</th>
                  </tr>
                </thead>
                <tbody>
                  {reported.map((r) => (
                    <tr key={r.id} className={r.evidence === 'true' ? 'row-selected' : undefined}>
                      <td>
                        <Time value={r.observed_at} />
                      </td>
                      <td>
                        <SeverityBadge severity={r.severity} />
                      </td>
                      <td>
                        <Link to={`/alerts/${encodeURIComponent(r.id)}`}>{r.title || r.policy_id}</Link>{' '}
                        <Mono>{r.policy_id}</Mono>
                        {r.evidence === 'true' ? <Badge tone="danger">indício de adulteração</Badge> : null}
                      </td>
                      <td>
                        <AuthorizationBadge
                          value={r.authorized}
                          check={r.authorization_check}
                          shutdown={r.host_shutdown}
                          shutdownState={r.shutdown_state}
                        />
                        <SignatureBadge value={r.device_signature === 'verified' ? null : r.device_signature} />
                        {r.requested_by_user || r.requested_by_uid ? (
                          <span className="muted small"> por {r.requested_by_user || `uid ${r.requested_by_uid}`}</span>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            ) : (
              <p className="muted">O agente não relatou parada, queda nem adulteração no período.</p>
            )
          ) : null}
        </>
      ) : null}
      {hasAntiTamper ? (
        <KeyValue
          items={[
            [
              'Autorização',
              authorized ? (
                <AuthorizationBadge value={authorized} check={s.authorization_check} shutdown={s.host_shutdown} shutdownState={s.shutdown_state} />
              ) : (
                <span className="muted">não informada pelo agente</span>
              ),
            ],
            ['Base no host', s.authorized_by ? label(AUTHORIZED_BY_LABEL, text(s.authorized_by)) : null],
            ['Tipo de autorização', s.authorization ? label(AUTHORIZATION_KIND_LABEL, text(s.authorization)) : null],
            ['Nota do agente', s.authorization_note ? <Mono>{s.authorization_note}</Mono> : null],
            [
              'Conferência da plataforma',
              s.authorization_check ? label(AUTHORIZATION_CHECK_LABEL, text(s.authorization_check)) : null,
            ],
            ['Assinatura do dispositivo', <SignatureBadge key="sig" value={s.device_signature} />],
            ['Regra', s.rule_id || alert.policy_id ? <Mono>{text(s.rule_id) || alert.policy_id}</Mono> : null],
            ['Componente', s.component ? <Mono>{s.component}</Mono> : null],
            ['Categoria', s.tamper_category ? label(TAMPER_CATEGORY_LABEL, text(s.tamper_category)) : null],
            ['Operação', s.tamper_operation ? <Mono>{s.tamper_operation}</Mono> : null],
            ['Alvo', s.tamper_target ? <Mono>{s.tamper_target}</Mono> : null],
            ['Via', s.tamper_via ? <Mono>{s.tamper_via}</Mono> : null],
            ...requester.map(
              ([k, name]) =>
                [`Quem pediu: ${name}`, <span key={k} className="mono pre-wrap">{text(s[k])}</span>] as [ReactNode, ReactNode],
            ),
          ]}
        />
      ) : null}
    </Card>
  );
}
