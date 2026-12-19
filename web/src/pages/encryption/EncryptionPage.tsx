import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import {
  diskEncryptionApi,
  type EncryptionDevice,
  type EncryptionFilter,
  type EncryptionSummary,
} from '../../api/fleetControls';
import type { DeviceType, Platform } from '../../api/policies';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { FilterTiles, type FilterTile } from '../../components/FilterTiles';
import { Icon } from '../../components/icons';
import { roleHint } from '../../components/RoleGate';
import { Tabs } from '../../components/Tabs';
import { Badge, Card, CursorPager, Loadable, PageHeader, SearchInput, Segmented, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { useDebounced } from '../../hooks/useDebounced';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatNumber } from '../../lib/format';
import { DISK_BOOT_REASON_LABEL, diskBootReason } from '../../lib/labels';
import { deviceHref, logsHref, policyListHref } from '../../lib/routes';
import { KeyIdSearch } from '../devices/RecoveryKeysCard';
import './encryption.css';

/**
 * "Criptografia": the fleet's disk encryption (BitLocker on Windows, the LUKS posture on Linux) and the recovery
 * passwords. The policy that asks for it stays with the other policies (same order, versions and signature); this page
 * shows what the hosts report and is where the help desk finds a recovery password.
 */

const STATE: Record<string, [string, Tone]> = {
  protected: ['Protegido', 'success'],
  pending: ['Cifrando', 'pending'],
  unprotected: ['Desprotegido', 'danger'],
  not_supported: ['Não suportado', 'neutral'],
  not_reported: ['Sem relato', 'neutral'],
};

const REASON: Record<string, string> = {
  error: 'erro do agente',
  policy_error: 'política recusada pelo agente',
  escrow_error: 'falha ao conferir a senha guardada',
  escrow_missing: 'senha de recuperação não guardada',
  stale: 'estado desatualizado',
  tamper: 'serviço do agente parado',
  reboot_pending: 'reinício pendente',
  ...DISK_BOOT_REASON_LABEL,
};

const FILTERS: EncryptionFilter[] = ['protected', 'pending', 'unprotected', 'not_reported', 'not_supported', 'attention'];

function isFilter(value: string | null): value is EncryptionFilter {
  return !!value && (FILTERS as string[]).includes(value);
}

type Tab = 'devices' | 'keys';
type Kind = 'all' | DeviceType;
type Os = 'all' | Platform;

function tiles(s: EncryptionSummary | undefined): FilterTile<EncryptionFilter>[] {
  return [
    { key: 'unprotected', label: 'Desprotegidos', count: s?.unprotected, tone: 'danger' },
    { key: 'attention', label: 'Pedem atenção', count: s?.attention, tone: 'warning', hint: s?.escrow_missing ? `${formatNumber(s.escrow_missing)} sem senha guardada` : undefined },
    { key: 'pending', label: 'Cifrando', count: s?.pending, tone: 'info' },
    { key: 'protected', label: 'Protegidos', count: s?.protected, tone: 'success' },
    { key: 'not_reported', label: 'Sem relato', count: s?.not_reported },
    { key: 'not_supported', label: 'Não suportado', count: s?.not_supported },
  ];
}

export function EncryptionPage() {
  usePageTitle('Criptografia');
  const auth = useAuth();
  const [params, setParams] = useSearchParams();
  const tab: Tab = params.get('tab') === 'keys' ? 'keys' : 'devices';
  const set = (patch: Record<string, string | null>) => {
    const q = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v === null || v === '' || v === 'all') q.delete(k);
      else q.set(k, v);
    }
    setParams(q, { replace: true });
  };
  return (
    <>
      <PageHeader
        title="Criptografia de disco"
        icon="key"
        actions={
          <span className="button-row">
            <Link className="btn btn-ghost" to={policyListHref('workstation', 'disk_encryption')}>
              Políticas de estações
            </Link>
            <Link className="btn btn-ghost" to={policyListHref('server', 'disk_encryption')}>
              Políticas de servidores
            </Link>
          </span>
        }
      />
      <Tabs
        label="Criptografia"
        current={tab}
        onChange={(t) => set({ tab: t === 'devices' ? null : t })}
        tabs={[
          { key: 'devices', label: 'Dispositivos' },
          { key: 'keys', label: 'Senhas de recuperação' },
        ]}
      >
        {tab === 'devices' ? <DevicesView params={params} set={set} /> : null}
        {tab === 'keys' ? (
          auth.can('responder') ? (
            <KeysView admin={auth.can('admin')} />
          ) : (
            <Card title="Senhas de recuperação">
              <p className="muted">{roleHint('responder')}</p>
            </Card>
          )
        ) : null}
      </Tabs>
    </>
  );
}

function DevicesView({ params, set }: { params: URLSearchParams; set: (patch: Record<string, string | null>) => void }) {
  const raw = params.get('state');
  const state = isFilter(raw) ? raw : null;
  const kind: Kind = params.get('type') === 'server' || params.get('type') === 'workstation' ? (params.get('type') as DeviceType) : 'all';
  const os: Os = params.get('os') === 'windows' || params.get('os') === 'linux' ? (params.get('os') as Platform) : 'all';
  const [q, setQ] = useState(params.get('q') ?? '');
  const search = useDebounced(q.trim(), 300);
  const [cursors, setCursors] = useState<string[]>([]);
  const cursor = cursors.at(-1);
  const fleet = useAsync(
    (signal) =>
      diskEncryptionApi.devices(
        {
          state: state ?? undefined,
          device_type: kind === 'all' ? undefined : kind,
          os: os === 'all' ? undefined : os,
          q: search || undefined,
          limit: 100,
          cursor,
        },
        signal,
      ),
    [state, kind, os, search, cursor],
  );
  const restart = (patch: Record<string, string | null>) => {
    setCursors([]);
    set(patch);
  };
  const summary = fleet.data?.summary;
  const label = state ? (state === 'attention' ? 'que pedem atenção' : STATE[state][0].toLowerCase()) : null;

  return (
    <div className="stack">
      <div className="enc-filters">
        <Segmented
          legend="Tipo"
          value={kind}
          onChange={(v) => restart({ type: v })}
          options={[
            { value: 'all', label: 'Todos' },
            { value: 'workstation', label: 'Estações' },
            { value: 'server', label: 'Servidores' },
          ]}
        />
        <Segmented
          legend="Sistema"
          value={os}
          onChange={(v) => restart({ os: v })}
          options={[
            { value: 'all', label: 'Todos' },
            { value: 'windows', label: 'Windows' },
            { value: 'linux', label: 'Linux' },
          ]}
        />
        <SearchInput
          label="Buscar host"
          placeholder="Buscar host"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setCursors([]);
          }}
        />
      </div>
      <p className="muted small enc-denominator" aria-live="polite">
        {summary ? (
          <>
            {formatNumber(summary.total)} dispositivos ativos
            {kind !== 'all' || os !== 'all' || search ? ' com os filtros acima' : ''}. Cada número abre a lista do que
            conta.
          </>
        ) : null}
      </p>
      <FilterTiles
        label="Estado da criptografia"
        tiles={tiles(summary)}
        value={state}
        onChange={(v) => restart({ state: v })}
      />
      <Loadable
        skeleton="table"
        state={fleet}
        loadingText="Carregando os dispositivos…"
        isEmpty={(d) => d.items.length === 0}
        empty={label ? `Nenhum dispositivo ${label}.` : 'Nenhum dispositivo ativo com esses filtros.'}
      >
        {(d) => (
          <>
            <div className="table-wrap">
              <CardTable className="table">
                <caption className="sr-only">
                  Dispositivos{label ? ` ${label}` : ''}: estado da criptografia de disco
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Dispositivo</th>
                    <th scope="col">Estado</th>
                    <th scope="col">Volumes</th>
                    <th scope="col">Senha de recuperação</th>
                    <th scope="col">Último relato</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((item) => (
                    <DeviceRow key={item.device_id} item={item} />
                  ))}
                </tbody>
              </CardTable>
            </div>
            {cursors.length > 0 || d.next_cursor ? (
              <CursorPager
                page={cursors.length}
                hasNext={!!d.next_cursor}
                onPrevious={() => setCursors((c) => c.slice(0, -1))}
                onNext={() => d.next_cursor && setCursors((c) => [...c, d.next_cursor as string])}
              />
            ) : null}
          </>
        )}
      </Loadable>
    </div>
  );
}

function DeviceRow({ item: d }: { item: EncryptionDevice }) {
  const [text, tone] = STATE[d.state] ?? [d.state, 'neutral' as Tone];
  const windows = d.os === 'windows';
  return (
    <tr>
      <td className="cell-main">
        <Link to={`${deviceHref(d.device_id)}?tab=controls`}>{d.hostname}</Link>
        <div className="cell-sub">
          {d.os_name || (windows ? 'Windows' : d.os === 'linux' ? 'Linux' : '')}
          {d.device_type === 'server' ? ' · servidor' : ' · estação'}
        </div>
      </td>
      <td>
        <Badge tone={tone}>{text}</Badge>
        {d.attention ? (
          <div className="enc-reasons small">
            <Icon name="warning" size={14} /> {d.reasons.map((r) => REASON[r] ?? r).join('; ')}
          </div>
        ) : null}
      </td>
      <td className="small">
        {d.volumes.length ? (
          <ul className="enc-volumes">
            {d.volumes.map((v, i) => (
              <li key={`${v.mount}-${i}`}>
                <strong>{v.mount || 'volume'}</strong>{' '}
                {v.conversion === 'fully_encrypted' || (v.percent === 100 && v.protection === 'on')
                  ? 'cifrado'
                  : v.percent !== null && v.percent < 100
                    ? `${v.percent}%`
                    : v.protection === 'off'
                      ? 'sem proteção'
                      : (v.conversion ?? '')}
                <VolumeReason volume={v} />
              </li>
            ))}
          </ul>
        ) : (
          <span className="muted">—</span>
        )}
      </td>
      <td className="small">
        {!windows ? (
          <span className="muted">Não se aplica (LUKS)</span>
        ) : d.recovery_keys > 0 ? (
          <span>
            {d.recovery_keys === 1 ? 'Guardada' : `${d.recovery_keys} guardadas`}
          </span>
        ) : d.state === 'protected' || d.state === 'pending' ? (
          <span className="enc-missing">
            <Icon name="warning" size={14} /> Não guardada
          </span>
        ) : (
          <span className="muted">—</span>
        )}
      </td>
      <td className="small">
        <Time value={d.last_status_at} />
        {d.online ? null : <div className="muted">offline</div>}
      </td>
    </tr>
  );
}

/** Why the agent did not arm the system volume (boot configuration), with what its BCD read found. */
function VolumeReason({ volume: v }: { volume: EncryptionDevice['volumes'][number] }) {
  const boot = diskBootReason(v);
  if (!boot) return null;
  return (
    <div className="enc-volume-reason">
      {DISK_BOOT_REASON_LABEL[boot] ?? boot}
      {v.boot_detail ? <div className="muted mono">{v.boot_detail}</div> : null}
    </div>
  );
}

function KeysView({ admin }: { admin: boolean }) {
  return (
    <div className="stack">
      <Card title="Encontrar a senha de recuperação">
        <p className="muted small">
          A pessoa na tela de recuperação do BitLocker lê a ID da chave (8 caracteres). A busca vale para todos os
          dispositivos, inclusive excluídos dentro da retenção.{' '}
          {admin ? 'Revelar exige MFA e motivo e fica na auditoria.' : 'Só administradores revelam a senha.'}
        </p>
        <KeyIdSearch />
      </Card>
      {admin ? (
        <p className="small">
          <Link to={logsHref('audit', { action: 'device.recovery_key.reveal' })}>
            Ver quem revelou senhas de recuperação (auditoria)
          </Link>
        </p>
      ) : null}
    </div>
  );
}
