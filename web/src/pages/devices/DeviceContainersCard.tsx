import { Link } from 'react-router';
import { containersApi, type DeviceContainerSummary } from '../../api/containers';
import type { ConsoleDevice } from '../../api/console';
import { Badge, Card, Loadable, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { CONTAINER_RUNTIME_LABEL, label } from '../../lib/labels';
import { deviceContainersHref, imageSearchHref } from '../../lib/routes';

/**
 * The host's containers at a glance, in the device overview (`GET /api/devices/{id}/containers/summary`): only on a
 * container host (`container_isolation.container_host`), like the "Contêineres" tab; the full list stays in the tab.
 */
export function DeviceContainersCard({ device }: { device: ConsoleDevice }) {
  const summary = useAsync((signal) => containersApi.deviceSummary(device.id, signal), [device.id]);
  return (
    <Card
      title="Contêineres"
      className="device-containers-card"
      actions={
        <Link className="btn btn-small btn-ghost" to={deviceContainersHref(device.id)}>
          Ver todos
        </Link>
      }
    >
      <Loadable state={summary} skeleton="lines" loadingText="Carregando os contêineres…">
        {(s) => <SummaryBody summary={s} deviceId={device.id} />}
      </Loadable>
    </Card>
  );
}

function SummaryBody({ summary: s, deviceId }: { summary: DeviceContainerSummary; deviceId: string }) {
  const days = s.window_days;
  return (
    <div className="stack">
      {s.data_incomplete ? (
        <p className="state state-warning" role="note">
          O data lake está indisponível: os números mostram só os isolamentos registrados na plataforma.
        </p>
      ) : null}
      <dl className="container-card-facts">
        <div>
          <dt>Em execução</dt>
          <dd>{formatNumber(s.running)}</dd>
        </div>
        <div>
          <dt>Vistos em {days === 1 ? '1 dia' : `${days} dias`}</dt>
          <dd>{formatNumber(s.seen)}</dd>
        </div>
        <div>
          <dt>Isolados</dt>
          <dd>
            {s.isolated > 0 ? (
              <Link to={deviceContainersHref(deviceId)}>
                <Badge tone="critical" title="Contêineres com a rede isolada neste host (o host segue na rede)">
                  {plural(s.isolated, 'contêiner isolado', 'contêineres isolados')}
                </Badge>
              </Link>
            ) : (
              formatNumber(0)
            )}
            {s.pending ? <div className="muted small">{formatNumber(s.pending)} aguardando o agente</div> : null}
          </dd>
        </div>
        <div>
          <dt>Visto por último</dt>
          <dd className="small">
            <Time value={s.last_seen} />
          </dd>
        </div>
      </dl>
      <div className="container-card-lists">
        <section aria-label="Imagens mais usadas">
          <h3>Imagens mais usadas{s.image_count > s.images.length ? ` (de ${formatNumber(s.image_count)})` : ''}</h3>
          {s.images.length ? (
            <ul>
              {s.images.map((i) => (
                <li key={i.image ?? '-'}>
                  {i.image ? (
                    <Link className="mono" to={imageSearchHref(i.image)} title={`${i.image}: ver na aba Imagens`}>
                      {i.image}
                    </Link>
                  ) : (
                    <span className="muted">(imagem desconhecida)</span>
                  )}
                  <span className="muted small tabular">{formatNumber(i.containers)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted small">Nenhuma imagem na janela.</p>
          )}
        </section>
        <section aria-label="Runtimes">
          <h3>Runtimes</h3>
          {s.runtimes.length ? (
            <ul>
              {s.runtimes.map((r) => (
                <li key={r.value}>
                  <span>{label(CONTAINER_RUNTIME_LABEL, r.value)}</span>
                  <span className="muted small tabular">{formatNumber(r.count)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted small">O agente não informou o runtime.</p>
          )}
        </section>
        {s.namespaces.length || s.pods.length ? (
          <section aria-label="Kubernetes">
            <h3>Namespaces e pods</h3>
            <ul>
              {s.namespaces.map((n) => (
                <li key={`ns-${n.value}`}>
                  <span>{n.value}</span>
                  <span className="muted small tabular">{plural(n.count, 'contêiner', 'contêineres')}</span>
                </li>
              ))}
              {s.pods.slice(0, 3).map((p) => (
                <li key={`pod-${p.namespace ?? ''}/${p.pod}`}>
                  <span className="mono small">
                    {p.namespace ? `${p.namespace}/` : ''}
                    {p.pod}
                  </span>
                  <span className="muted small tabular">{formatNumber(p.containers)}</span>
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </div>
    </div>
  );
}
