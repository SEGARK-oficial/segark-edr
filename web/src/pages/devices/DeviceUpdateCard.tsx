import { useState, type ReactNode } from 'react';
import { ContextLink } from '../../components/ContextLink';
import { devicesApi } from '../../api/endpoints';
import {
  neverChecked,
  PRODUCT_DEFERRED_LABEL,
  PRODUCT_MODE_LABEL,
  RING_SOURCE_LABEL,
  ringsApi,
  UPDATE_ERROR_LABEL,
  UPDATE_NOW_HELP,
  UPDATE_STATE_LABEL,
  updateNowText,
  updateResultText,
  type BehaviorRulesDelivery,
  type DeviceUpdate,
} from '../../api/updates';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { reasonText } from '../../components/health';
import { useNotify } from '../../components/Notices';
import { Badge, Card, InlineError, KeyValue, Mono, Time, type Tone } from '../../components/ui';
import { MAX_COMMENT, routineReason } from '../../lib/actionReason';
import { capabilities, type DeviceOs } from '../../lib/deviceOs';
import { deviceHref } from '../../lib/routes';

const STATE_TONE: Record<string, Tone> = { outdated: 'warning', current: 'success', ahead: 'info', unknown: 'neutral' };
// Os slots K3 que o agente Linux informa: os autorais mantêm o nome legado (signatures/hashes)
const CHANNEL_ORDER = ['signatures', 'signatures-feeds', 'hashes', 'hashes-feeds', 'reputation', 'model', 'model-elf', 'model-pe', 'behavior-rules'];

function contentText(update: DeviceUpdate): string | null {
  const entries = Object.entries(update.content ?? {}).sort(
    ([a], [b]) => (CHANNEL_ORDER.indexOf(a) + 1 || 99) - (CHANNEL_ORDER.indexOf(b) + 1 || 99),
  );
  if (entries.length) return entries.map(([channel, seq]) => `${channel} ${seq}`).join(' · ');
  return update.content_sequence ? `signatures ${update.content_sequence}` : null;
}

/** The `behavior-rules` channel in one line: the pack the ring offers and, when a newer one is held back, why. */
export function rulesDeliveryText(d: BehaviorRulesDelivery): string {
  const offered = d.offered ? `sequência ${d.offered.sequence}` : 'nada ofertado (fica no pacote que tem)';
  if (!d.held) return `${offered} · escala ${d.abi}`;
  const who = d.held.reason === 'agent' ? `este agente anuncia ${d.abi}` : 'outro agente do anel anuncia menos';
  return `${offered} · a ${d.held.sequence} pede escala ${d.held.min_engine} e ${who}`;
}

/** "Atualizar agora" (agent contract §11): CORE/UpdateNow, responder; routine, so only an optional comment. */
function UpdateNowButton({ deviceId, active, onRequested }: { deviceId: string; active: boolean; onRequested?: () => void }) {
  const auth = useAuth();
  const notify = useNotify();
  if (!auth.can('responder')) return null;
  return (
    <ConfirmButton
      label="Atualizar agora"
      small
      title="Atualizar agora este dispositivo?"
      description={UPDATE_NOW_HELP}
      confirmLabel="Atualizar agora"
      disabled={!active}
      disabledReason="Ações só podem ser enviadas a dispositivos ativos."
      reason={{ label: 'Comentário (opcional, fica na auditoria)', maxLength: MAX_COMMENT }}
      onConfirm={(comment) =>
        devicesApi.createAction(deviceId, { app_id: 'CORE', kind: 'UpdateNow', payload: {}, reason: routineReason('UpdateNow', comment) })
      }
      onDone={() => {
        notify('success', 'Atualização pedida ao agente. O resultado aparece em “Última verificação”.');
        onRequested?.();
      }}
    />
  );
}

/** Move this device to another release ring (contract §16), admin: the rings load only when asked. */
function RingChanger({ deviceId, current, onChanged }: { deviceId: string; current: string | null; onChanged?: () => void }) {
  const auth = useAuth();
  const notify = useNotify();
  const [names, setNames] = useState<string[] | null>(null);
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  if (!auth.can('admin')) return null;
  const open = async () => {
    setError(null);
    try {
      const rings = await ringsApi.list();
      setNames(rings.items.map((r) => r.name));
    } catch (err) {
      setError(err);
    }
  };
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await ringsApi.setDevices([deviceId], value || null);
      notify('success', value ? `Dispositivo movido para o anel ${value}.` : 'O dispositivo volta ao anel do grupo (ou ao padrão).');
      setNames(null);
      onChanged?.();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  if (names === null) {
    return (
      <>
        <button type="button" className="btn-link small" onClick={open}>
          mudar anel
        </button>
        <InlineError error={error} />
      </>
    );
  }
  return (
    <span className="inline-form">
      <select aria-label="Anel de atualização do dispositivo" value={value} onChange={(e) => setValue(e.target.value)}>
        <option value="">do grupo / padrão</option>
        {names.map((n) => (
          <option key={n} value={n}>
            {n}
            {n === current ? ' (atual)' : ''}
          </option>
        ))}
      </select>
      <button type="button" className="btn btn-small" disabled={busy} onClick={save}>
        Salvar
      </button>
      <InlineError error={error} />
    </span>
  );
}

/** "Atualização": what the agent reported in its `<update>` element, against its release ring. */
/** The main update facts in view; the rest (counters, modes, errors) folded under "Mais detalhes". */
const PRIMARY_UPDATE_FACTS = new Set(['Versão instalada', 'Versão selecionada', 'Anel de atualização', 'Última verificação', 'Resultado']);

function UpdateFacts({ items }: { items: [string, ReactNode][] }) {
  const reported = items.filter(([, value]) => value != null && value !== '');
  const primary = reported.filter(([k]) => PRIMARY_UPDATE_FACTS.has(k));
  const more = reported.filter(([k]) => !PRIMARY_UPDATE_FACTS.has(k));
  return (
    <>
      {primary.length ? <KeyValue items={primary} /> : null}
      {more.length ? <details className="details">
        <summary>Mais detalhes da atualização</summary>
        <KeyValue items={more} />
      </details> : null}
    </>
  );
}

export function DeviceUpdateCard({
  update,
  os = 'linux',
  deviceId,
  active = false,
  onRequested,
}: {
  update: DeviceUpdate | undefined;
  /** The device's platform: the Windows agent updates through its MSI updater (no CORE/UpdateNow). */
  os?: DeviceOs;
  /** With it, the card offers "Atualizar agora" (responder). */
  deviceId?: string;
  active?: boolean;
  onRequested?: () => void;
}) {
  if (!update) return null;
  const reported = Boolean(update.reported_at);
  const failed = update.last_result?.startsWith('failed:');
  const never = neverChecked(update);
  const health = update.health;
  // Onda 4: a bad update check (never checked, no catalog for 72 h, failing) is "outdated" whatever the version.
  const failingCheck = health?.state === 'bad';
  const caps = capabilities(os);
  return (
    <Card
      title="Atualização"
      actions={
        deviceId ? (
          <span className="badge-row">
            {caps.updateNow ? <UpdateNowButton deviceId={deviceId} active={active} onRequested={onRequested} /> : null}
            <ContextLink className="btn-link small" to={`${deviceHref(deviceId)}?tab=actions`}>
              Ações
            </ContextLink>
          </span>
        ) : undefined
      }
    >
      <p>
        <Badge tone={failingCheck ? 'danger' : (STATE_TONE[update.state] ?? 'neutral')}>
          {never ? 'Nunca verificou' : (UPDATE_STATE_LABEL[update.state] ?? update.state)}
        </Badge>{' '}
        {failingCheck ? (
          <span className="small text-danger">
            {health.codes.map((c) => reasonText(c, os)).join('; ')}.{' '}
            {never ? caps.updaterNeverRan : 'O host não está recebendo atualizações.'}
          </span>
        ) : health?.state === 'warning' ? (
          <span className="small">{health.codes.map((c) => reasonText(c, os)).join('; ')}.</span>
        ) : null}
        {update.state === 'outdated' && !failingCheck ? (
          <span className="small">
            A versão instalada é anterior à do anel deste host para a sua arquitetura; o agente se atualiza pelo catálogo
            assinado do anel.
          </span>
        ) : null}
        {update.state === 'ahead' ? (
          <span className="small">
            A versão instalada é mais nova que a do anel deste host (o anel voltou para uma versão anterior). O agente só
            instala uma versão menor com a autorização de downgrade do anel (fixar a versão e autorizar, na página da
            plataforma); sem ela, fica nesta versão até o anel alcançá-la ou ser reinstalado.
          </span>
        ) : null}
        {!reported ? (
          <span className="muted small">
            O agente ainda não informou o estado da atualização.
          </span>
        ) : null}
      </p>
      <UpdateFacts
        items={[
          ['Versão instalada', update.installed_version ? <Mono key="i">{update.installed_version}</Mono> : null],
          ['Versão selecionada', update.target_version ? <Mono key="t">{update.target_version}</Mono> : null],
          [
            'Anel de atualização',
            update.ring ? (
              <span key="ring">
                <Mono>{update.ring}</Mono> ({RING_SOURCE_LABEL[update.ring_source ?? ''] ?? update.ring_source})
                {update.effective_ring && update.effective_ring !== update.ring && !update.reported_ring ? (
                  <span className="small text-warning">
                    {' '}
                    · agente anterior aos anéis: segue o catálogo padrão ({update.effective_ring})
                  </span>
                ) : update.reported_ring && update.reported_ring !== update.ring ? (
                  <span className="small text-warning"> · o agente ainda lê o catálogo de {update.reported_ring}</span>
                ) : null}{' '}
                {deviceId ? <RingChanger deviceId={deviceId} current={update.ring} onChanged={onRequested} /> : null}
              </span>
            ) : null,
          ],
          ['Pendente', update.pending_version ? <Mono key="p">{update.pending_version}</Mono> : null],
          ['Conteúdo AV (sequência)', contentText(update)],
          ['Regras comportamentais (canal)', update.behavior_rules ? rulesDeliveryText(update.behavior_rules) : null],
          [
            'Última verificação',
            update.last_check_at ? (
              <Time key="c" value={update.last_check_at} />
            ) : never ? (
              <span key="c" className="text-danger">
                nunca verificou
              </span>
            ) : null,
          ],
          ['Última leitura do catálogo', update.last_success_at ? <Time key="s" value={update.last_success_at} /> : null],
          [
            'Verificações seguidas com falha',
            update.fail_streak ? (
              <span key="f" className={update.fail_streak >= 4 ? 'text-danger' : undefined}>
                {update.fail_streak}
              </span>
            ) : null,
          ],
          [
            'Instalações seguidas com falha',
            update.install_fail_streak ? (
              <span key="if" className={update.install_fail_streak >= 3 ? 'text-danger' : undefined}>
                {update.install_fail_streak}
              </span>
            ) : null,
          ],
          ['Atualização da versão', update.product_mode ? PRODUCT_MODE_LABEL[update.product_mode] ?? update.product_mode : null],
          [
            'Produto adiado',
            update.product_deferred ? PRODUCT_DEFERRED_LABEL[update.product_deferred] ?? update.product_deferred : null,
          ],
          [
            'Atualizar agora',
            update.update_now ? (
              <span key="un" className={update.update_now === 'expired' ? 'text-danger' : undefined}>
                {updateNowText(update)}
              </span>
            ) : null,
          ],
          [
            'Resultado',
            reported ? (
              <span key="r" className={failed ? 'text-danger' : undefined}>
                {updateResultText(update.last_result)}
              </span>
            ) : null,
          ],
          [
            'Último erro',
            update.last_error ? (
              <span key="e">
                {UPDATE_ERROR_LABEL[update.last_error] ?? update.last_error} <Mono>{update.last_error}</Mono>
                {update.last_error_at ? (
                  <>
                    {' '}
                    · <Time value={update.last_error_at} />
                  </>
                ) : null}
              </span>
            ) : null,
          ],
          ['Relatado em', update.reported_at ? <Time key="at" value={update.reported_at} /> : null],
        ]}
      />
    </Card>
  );
}
