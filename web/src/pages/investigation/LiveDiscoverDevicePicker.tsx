import { useEffect, useMemo, useState } from 'react';
import { liveDiscoverApi, type Target, type TargetPreview } from '../../api/liveDiscover';
import type { Device } from '../../api/types';
import { Icon, OsIcon } from '../../components/icons';
import { Badge, InlineError, OnlineBadge, SearchInput, Segmented } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { useDebounced } from '../../hooks/useDebounced';
import { deviceOs } from '../../lib/deviceOs';

export type TargetMode = 'devices' | 'group' | 'tag' | 'all';

export interface TargetSelection {
  /** null while the selection is incomplete (no device, no group...). */
  target: Target | null;
  onlineOnly: boolean;
  preview: TargetPreview | null;
}

const MODE_LABEL: Record<TargetMode, string> = {
  devices: 'Dispositivos',
  group: 'Grupo',
  tag: 'Tag',
  all: 'Todos online',
};

export function previewText(p: TargetPreview): string {
  const extra = [];
  if (p.offline) extra.push(`${formatNumber(p.offline)} offline`);
  if (p.inactive) extra.push(plural(p.inactive, 'inativo', 'inativos'));
  if (p.unsupported) extra.push(`${formatNumber(p.unsupported)} sem suporte a consultas`);
  return `${plural(p.eligible, 'dispositivo elegível', 'dispositivos elegíveis')}${extra.length ? ` (${extra.join(', ')} fora)` : ''}`;
}

/** Whether the target can run a query that uses `ip_in_cidr`: every eligible agent must announce it. */
export function cidrBlocked(p: TargetPreview | null): boolean {
  return Boolean(p && p.eligible > 0 && (p.cidr_unsupported ?? 0) > 0);
}

/** How many of the run limit the target uses, as a bar (danger above the limit). */
function LimitMeter({ preview }: { preview: TargetPreview }) {
  const pct = Math.min(100, (preview.eligible / Math.max(1, preview.max)) * 100);
  return (
    <span className="ld-meter" aria-hidden="true">
      <span className={preview.too_many ? 'over' : undefined} style={{ width: `${pct}%` }} />
    </span>
  );
}

/**
 * Target selection (devices, group, tag or every online device) with a live server preview. `needsCidr`: the query
 * uses `ip_in_cidr` (a CIDR range other than /8 /16 /24): the preview says how many agents lack it.
 */
export function LiveDiscoverDevicePicker({
  onChange,
  needsCidr = false,
  osFilter,
}: {
  onChange: (selection: TargetSelection) => void;
  needsCidr?: boolean;
  /** The systems the query is for: the device list shows only those ("N fora por sistema" says how many it hid). */
  osFilter?: string[];
}) {
  const [mode, setMode] = useState<TargetMode>('devices');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<Map<string, Device>>(new Map());
  const [group, setGroup] = useState('');
  const [tag, setTag] = useState('');
  const [onlineChecked, setOnlineOnly] = useState(true);
  const debouncedSearch = useDebounced(search, 300);
  // "Todos online" is online by definition: the box is hidden there and the run never reaches an offline host.
  const onlineOnly = mode === 'all' || onlineChecked;

  const facets = useAsync((signal) => liveDiscoverApi.deviceFacets(signal), []);
  const devices = useAsync((signal) => liveDiscoverApi.searchDevices(debouncedSearch, onlineOnly, signal), [debouncedSearch, onlineOnly], {
    enabled: mode === 'devices',
  });

  const allListed = devices.data?.items ?? [];
  const listed = osFilter && osFilter.length > 0 ? allListed.filter((d) => osFilter.includes(deviceOs(d))) : allListed;
  const hiddenByOs = allListed.length - listed.length;
  const selectedKey = [...selected.keys()].sort().join(',');
  const target = useMemo<Target | null>(() => {
    switch (mode) {
      case 'devices':
        return selectedKey ? { device_ids: selectedKey.split(',') } : null;
      case 'group':
        return group ? { group } : null;
      case 'tag':
        return tag ? { tag } : null;
      case 'all':
        return { all_online: true };
    }
  }, [mode, selectedKey, group, tag]);

  const targetKey = JSON.stringify(target);
  const debouncedKey = useDebounced(`${targetKey}|${onlineOnly}`, 350);
  const preview = useAsync(
    (signal) => liveDiscoverApi.previewTarget(target as Target, onlineOnly, signal),
    [debouncedKey],
    { enabled: target !== null && debouncedKey === `${targetKey}|${onlineOnly}` },
  );
  const current = target !== null && debouncedKey === `${targetKey}|${onlineOnly}` ? (preview.data ?? null) : null;

  useEffect(() => {
    onChange({ target, onlineOnly, preview: current });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetKey, onlineOnly, current]);

  const toggleDevice = (d: Device) =>
    setSelected((s) => {
      const next = new Map(s);
      if (next.has(d.id)) next.delete(d.id);
      else next.set(d.id, d);
      return next;
    });

  return (
    <div className="ld-picker">
      <div className="ld-picker-row">
        <Segmented<TargetMode>
          legend="Escolher o alvo por"
          value={mode}
          onChange={setMode}
          options={(Object.keys(MODE_LABEL) as TargetMode[]).map((m) => ({ value: m, label: MODE_LABEL[m] }))}
        />
        {mode !== 'all' ? (
          <label className="check">
            <input type="checkbox" checked={onlineChecked} onChange={(e) => setOnlineOnly(e.target.checked)} />
            Somente online
          </label>
        ) : null}
      </div>

      {mode === 'devices' ? (
        <div className="stack-tight">
          <SearchInput
            label="Buscar dispositivos"
            placeholder="Buscar por hostname…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          {selected.size > 0 ? (
            <div className="ld-chips" role="group" aria-label="Dispositivos selecionados">
              {[...selected.values()].map((d) => (
                <button
                  key={d.id}
                  type="button"
                  className="ld-chip"
                  aria-label={`Remover ${d.hostname} da seleção`}
                  onClick={() => toggleDevice(d)}
                >
                  <span className="mono">{d.hostname}</span>
                  <Icon name="close" size={12} />
                </button>
              ))}
              <button type="button" className="btn-link" onClick={() => setSelected(new Map())}>
                Limpar seleção
              </button>
            </div>
          ) : null}
          {devices.error ? <InlineError error={devices.error} /> : null}
          {hiddenByOs > 0 ? (
            <p className="small muted" role="status">
              {formatNumber(hiddenByOs)} fora por sistema (esta consulta é para {osFilter?.map((o) => (o === 'windows' ? 'Windows' : 'Linux')).join(' e ')}).
            </p>
          ) : null}
          <ul className="ld-device-list" aria-label="Resultado da busca de dispositivos" aria-busy={devices.loading}>
            {listed.map((d) => (
              <li key={d.id}>
                <label className="check">
                  <input type="checkbox" checked={selected.has(d.id)} onChange={() => toggleDevice(d)} />
                  <span className="mono">{d.hostname}</span> <OnlineBadge online={d.online} />
                  <OsIcon os={deviceOs(d)} className="muted" />
                  {d.os_name ? <span className="muted small">{d.os_name}</span> : null}
                  {d.group ? <span className="muted small">{d.group}</span> : null}
                </label>
              </li>
            ))}
            {devices.data && listed.length === 0 ? <li className="muted small">Nenhum dispositivo.</li> : null}
          </ul>
        </div>
      ) : null}

      {mode === 'group' ? (
        <select aria-label="Grupo do alvo" value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">Escolha um grupo…</option>
          {(facets.data?.groups ?? []).map((g) => (
            <option key={g.name} value={g.name}>
              {g.name} ({formatNumber(g.count)})
            </option>
          ))}
        </select>
      ) : null}

      {mode === 'tag' ? (
        <select aria-label="Tag do alvo" value={tag} onChange={(e) => setTag(e.target.value)}>
          <option value="">Escolha uma tag…</option>
          {(facets.data?.tags ?? []).map((t) => (
            <option key={t.tag} value={t.tag}>
              {t.tag} ({formatNumber(t.count)})
            </option>
          ))}
        </select>
      ) : null}

      {mode === 'all' ? <p className="small muted">Todos os dispositivos ativos do tenant que estiverem online.</p> : null}
      {(mode === 'group' || mode === 'tag') && facets.error ? <InlineError error={facets.error} /> : null}

      <div className={`ld-target-summary${current?.too_many ? ' over' : ''}`} aria-live="polite">
        {target === null ? (
          <span className="muted">Nenhum dispositivo escolhido.</span>
        ) : preview.error ? (
          <InlineError error={preview.error} />
        ) : current ? (
          <>
            <div className="ld-target-count">
              <span>{previewText(current)}</span>
              <span className="muted small">limite: {formatNumber(current.max)} por execução</span>
            </div>
            <LimitMeter preview={current} />
            {current.too_many ? (
              <Badge tone="danger">acima do limite de {formatNumber(current.max)} por execução — refine a seleção</Badge>
            ) : null}
            {needsCidr && cidrBlocked(current) ? (
              <p className="small ld-cidr-warning" role="status">
                <Icon name="warning" size={12} />{' '}
                {formatNumber(current.cidr_unsupported ?? 0)} de {formatNumber(current.eligible)}{' '}
                {current.eligible === 1 ? 'dispositivo não suporta' : 'dispositivos não suportam'} a faixa informada
                (ip_in_cidr): use /8, /16 ou /24, escolha só os que suportam ou atualize os agentes.
              </p>
            ) : null}
            {current.devices.length > 0 ? (
              <details className="ld-target-devices">
                <summary>
                  Ver dispositivos
                  {current.eligible > current.devices.length
                    ? ` (primeiros ${formatNumber(current.devices.length)})`
                    : ''}
                </summary>
                <ul>
                  {current.devices.map((d) => (
                    <li key={d.id}>
                      <span className="mono">{d.hostname}</span> <OnlineBadge online={d.online} />
                      {d.group ? <span className="muted small"> {d.group}</span> : null}
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
          </>
        ) : (
          <span className="muted">
            <span className="spinner" aria-hidden="true" /> Calculando…
          </span>
        )}
      </div>
    </div>
  );
}
