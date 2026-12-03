/** Effective policy per type on one device: the one assigned and the one the agent applied. */
import { Link } from 'react-router';
import { policiesApi, type EffectiveType } from '../../api/policies';
import { DeviceTypeBadge } from '../../components/policy/PolicyBadges';
import { Badge, Card, Loadable, Mono, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { POLICY_TYPE_LABEL } from './policyLabels';
import './policies.css';
import './policies-theme.css';
import { CardTable } from '../../components/CardTable';
import { plural } from '../../lib/format';

const SKIP_REASON: Record<EffectiveType['skipped'][number]['reason'], string> = {
  disabled: 'desativada',
  not_published: 'sem versão publicada',
  no_match: 'nenhum alvo casa',
};

const WHY: Record<NonNullable<EffectiveType['why_code']>, { label: string; tone: Tone }> = {
  group: { label: 'Grupo', tone: 'info' },
  device: { label: 'Direta', tone: 'success' },
  all: { label: 'Todos', tone: 'neutral' },
  tag: { label: 'Tag', tone: 'neutral' },
  base: { label: 'Padrão', tone: 'neutral' },
  none: { label: '—', tone: 'neutral' },
};

function Why({ t }: { t: EffectiveType }) {
  const code = t.why_code;
  return (
    <span className="pol-why">
      {code && code !== 'none' ? <Badge tone={WHY[code].tone}>{WHY[code].label}</Badge> : null}
      <span>{t.why}</span>
    </span>
  );
}

function Rev({ value }: { value: string | null }) {
  return value ? <Mono>{value}</Mono> : <span className="muted">—</span>;
}

export function EffectivePoliciesPanel({ deviceId }: { deviceId: string }) {
  const state = useAsync((signal) => policiesApi.effective(deviceId, signal), [deviceId]);
  return (
    <Card
      title="Políticas efetivas"
      actions={
        <button type="button" className="btn btn-small" onClick={state.reload}>
          Atualizar
        </button>
      }
    >
      <Loadable state={state} loadingText="Calculando as políticas efetivas…">
        {(d) => (
          <div className="stack">
            {d.device_type ? (
              <p className="pol-device-kind">
                <DeviceTypeBadge deviceType={d.device_type} />{' '}
                <span className="muted">
                  Valem as políticas de {(d.device_type_label ?? '').toLowerCase()}
                  {d.group ? (
                    <>
                      {' '}
                      · grupo estático <strong>{d.group}</strong>
                    </>
                  ) : null}
                  . O tipo vem do agente (servidor ou estação de trabalho).
                </span>
              </p>
            ) : null}
            <p>
              {d.sync_state === 'received_not_enforced' ? (
                <Badge tone="info">Recebida, não imposta neste sistema</Badge>
              ) : d.in_sync ? (
                <Badge tone="success">Em sincronia</Badge>
              ) : (
                <Badge tone="warning">Aplicação pendente</Badge>
              )}{' '}
              <span className="muted">
                {d.sync_state === 'received_not_enforced'
                  ? `O agente verificou e guardou a revisão assinada mais recente, mas não impõe ${(d.enforcement?.not_enforced ?? []).join(', ')} neste sistema.`
                  : d.in_sync
                    ? 'O agente informou ter aplicado a revisão assinada mais recente.'
                    : 'O agente ainda não informou a revisão assinada mais recente (ele consulta a política periodicamente).'}
              </span>
            </p>
            {d.withheld?.some((w) => w.reason === 'sensor_not_configured') ? (
              <p className="state state-info">
                Este host não tem o sensor eBPF configurado: as opções de proteção e telemetria que dependem dele
                ({d.withheld.map((w) => w.kind).join(', ')}) não são enviadas, para que o restante da política seja
                aplicado (o agente aguardaria o sensor e adiaria tudo).
              </p>
            ) : null}
            {d.ransomguard?.downgraded ? (
              <p className="state state-warning" role="status">
                <strong>Bloqueio desativado neste host até atualizar o agente.</strong> A política pede o RansomGuard
                em bloquear, mas o agente deste host ainda não tem o motor seguro (que nunca contém gerenciadores de
                pacotes nem restaura caminhos do sistema): ele recebe auditar (só alerta), sem rollback. Atualize o
                agente para o bloqueio valer.
              </p>
            ) : null}
            {d.not_announced.length ? (
              <p className="state state-warning">
                O agente não anuncia {d.not_announced.join(', ')}: essas partes das políticas não são enviadas a ele.
              </p>
            ) : null}
            {d.manifest?.error ? <p className="state state-error">Erro ao gerar o manifesto: {d.manifest.error}</p> : null}
            {d.blocklist ? (
              <p className="muted small">
                Lista de bloqueio por hash (av_blocklist): {plural(d.blocklist.entries, 'hash', 'hashes')}
                {d.blocklist.excluded_by_allowlist
                  ? `; ${plural(d.blocklist.excluded_by_allowlist, 'omitido porque a política de exclusões deste dispositivo o permite', 'omitidos porque a política de exclusões deste dispositivo os permite')}`
                  : ''}
                {d.blocklist.capped
                  ? `; ${plural(d.blocklist.capped, 'mais antigo', 'mais antigos')} fora do limite do agente (10 000 entradas)`
                  : ''}
                .{' '}
                <Link to="/reputation">Reputação de arquivos</Link>
              </p>
            ) : null}
            <div className="table-wrap">
              <CardTable className="table table-compact">
                <caption className="sr-only">Política efetiva por tipo</caption>
                <thead>
                  <tr>
                    <th scope="col">Tipo</th>
                    <th scope="col">Política</th>
                    <th scope="col">Versão</th>
                    <th scope="col">Por que se aplica</th>
                    <th scope="col">Revisão desejada × aplicada</th>
                    <th scope="col">Situação</th>
                  </tr>
                </thead>
                <tbody>
                  {d.types.map((t) => (
                    <tr key={t.type}>
                      <th scope="row">{POLICY_TYPE_LABEL[t.type] ?? t.label}</th>
                      <td>
                        {t.policy ? (
                          <>
                            <Link to={`/policies/${t.policy.id}`}>{t.policy.name}</Link>{' '}
                            {t.policy.is_base ? <Badge tone="info">Base</Badge> : null}
                          </>
                        ) : (
                          <span className="muted">nenhuma</span>
                        )}
                      </td>
                      <td>{t.version !== null ? `v${t.version}` : '—'}</td>
                      <td>
                        <Why t={t} />
                        {t.skipped.length ? (
                          <details className="pol-skipped">
                            <summary>{plural(t.skipped.length, 'política acima não se aplica', 'políticas acima não se aplicam')}</summary>
                            <ul>
                              {t.skipped.map((s) => (
                                <li key={s.id}>
                                  <Link to={`/policies/${s.id}`}>{s.name}</Link>: {SKIP_REASON[s.reason] ?? s.reason}
                                </li>
                              ))}
                            </ul>
                          </details>
                        ) : null}
                        {t.chunks.length ? <div className="muted small">chunks: {t.chunks.join(', ')}</div> : null}
                      </td>
                      <td>
                        <Rev value={t.desired_rev} /> × <Rev value={t.applied_rev} />
                      </td>
                      <td>
                        {t.sync_state === 'received_not_enforced' ? (
                          <Badge tone="info" title={`Não imposta neste sistema: ${(t.not_enforced ?? []).join(', ')}`}>
                            Não imposta
                          </Badge>
                        ) : t.in_sync ? (
                          <Badge tone="success">Aplicada</Badge>
                        ) : (
                          <Badge tone="pending">Pendente</Badge>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
            <p className="muted small">
              Manifesto: {d.manifest ? d.manifest.status : 'nenhum'}
              {d.manifest?.signed_at ? (
                <>
                  {' '}
                  · assinado em <Time value={d.manifest.signed_at} />
                </>
              ) : null}
              {d.applied.last_check ? (
                <>
                  {' '}
                  · última verificação do agente <Time value={d.applied.last_check} />
                </>
              ) : null}
            </p>
          </div>
        )}
      </Loadable>
    </Card>
  );
}
