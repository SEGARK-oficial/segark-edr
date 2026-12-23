import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { aiApi, type AiAssetChange, type AiAssetType, type AiChange, type AiRisk } from '../../api/ai';
import { DeviceRef } from '../../components/DeviceRef';
import { Icon } from '../../components/icons';
import { Badge, Loadable, Mono, OffsetPager, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { plural } from '../../lib/format';
import { ASSET_TYPE_LABEL, CHANGE_LABEL, RISK_LABEL, RISK_TONE, lowerFirst, shortPrint } from './aiLabels';
import { AnalysisFlag, AspectText, IdentityBadge, Sha256, SignalList } from './supplyChainParts';
import { LakeDown } from './LakeDown';
import { clientName } from './conversationLabels';
import './ai.css';

const CHANGE_ICON = { added: 'plus', changed: 'refresh', removed: 'minus' } as const;
const DAYS = [1, 7, 30, 90];

export function ChangesTab() {
  const [params, setParams] = useSearchParams();
  const days = DAYS.includes(Number(params.get('days'))) ? Number(params.get('days')) : 30;
  const change = (['added', 'changed', 'removed'].includes(params.get('change') ?? '') ? params.get('change') : '') as AiChange;
  const risk = (['high', 'medium', 'low'].includes(params.get('risk') ?? '') ? params.get('risk') : '') as AiRisk;
  const assetId = params.get('asset_id') ?? '';
  const deviceId = params.get('device_id') ?? '';
  const [offset, setOffset] = useState(0);
  const set = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setOffset(0);
    setParams(next, { replace: true });
  };
  const page = useAsync(
    (signal) =>
      aiApi.changes({ days, change: change || undefined, risk: risk || undefined, asset_id: assetId || undefined, device_id: deviceId || undefined, limit: 50, offset }, signal),
    [days, change, risk, assetId, deviceId, offset],
  );
  return (
    <>
      <div className="toolbar ai-toolbar" role="group" aria-label="Filtros das mudanças">
        <label className="ai-inline-field">
          Período
          <select value={days} onChange={(e) => set('days', e.target.value === '30' ? null : e.target.value)}>
            {DAYS.map((d) => (
              <option key={d} value={d}>
                {d === 1 ? 'Último dia' : `Últimos ${d} dias`}
              </option>
            ))}
          </select>
        </label>
        <Segmented
          legend="Mudança"
          value={(change || 'all') as 'all' | Exclude<AiChange, ''>}
          onChange={(v) => set('change', v === 'all' ? null : v)}
          options={[
            { value: 'all', label: 'Todas' },
            { value: 'added', label: 'Apareceu' },
            { value: 'changed', label: 'Mudou' },
            { value: 'removed', label: 'Removido' },
          ]}
        />
        <Segmented
          legend="Risco"
          value={(risk || 'all') as 'all' | Exclude<AiRisk, ''>}
          onChange={(v) => set('risk', v === 'all' ? null : v)}
          options={[
            { value: 'all', label: 'Qualquer risco' },
            { value: 'high', label: 'Alto' },
            { value: 'medium', label: 'Médio' },
            { value: 'low', label: 'Baixo' },
          ]}
        />
        {assetId || deviceId ? (
          <span className="ai-chip">
            {assetId ? <>Ativo <Mono>{shortPrint(assetId.split(':').slice(-1)[0] || assetId)}</Mono></> : 'Um host'}
            <button type="button" className="btn-icon" aria-label="Remover o filtro do ativo" onClick={() => { const n = new URLSearchParams(params); n.delete('asset_id'); n.delete('device_id'); setOffset(0); setParams(n, { replace: true }); }}>
              <Icon name="close" size={12} />
            </button>
          </span>
        ) : null}
      </div>
      <Loadable state={page} skeleton="table">
        {(d) =>
          !d.available ? (
            <LakeDown what="o inventário" />
          ) : d.items.length === 0 ? (
            <p className="muted">Nenhuma mudança de ativo de IA no período{change ? ` do tipo “${CHANGE_LABEL[change as Exclude<AiChange, ''>]}”` : ''}{risk ? ` com risco ${RISK_LABEL[risk as Exclude<AiRisk, ''>].toLowerCase()}` : ''}.</p>
          ) : (
            <>
              <p className="ai-summary" role="status">
                {plural(d.total, 'mudança', 'mudanças')} {days === 1 ? 'no último dia' : `nos últimos ${days} dias`}
              </p>
              <ol className="ai-timeline" aria-label="Mudanças, da mais recente para a mais antiga">
                {d.items.map((c) => (
                  <ChangeItem key={c.event_id} c={c} />
                ))}
              </ol>
              <OffsetPager total={d.total} limit={d.limit} offset={d.offset} onChange={setOffset} />
            </>
          )
        }
      </Loadable>
    </>
  );
}

function ChangeItem({ c }: { c: AiAssetChange }) {
  const verb = c.change ? CHANGE_LABEL[c.change] : 'Mudança';
  return (
    <li className={`ai-tl-item ai-tl-${c.change || 'changed'}`}>
      <span className="ai-tl-mark" aria-hidden="true">
        <Icon name={c.change ? CHANGE_ICON[c.change] : 'refresh'} size={12} />
      </span>
      <div className="ai-tl-body">
        <div className="ai-tl-head">
          <strong>{verb}</strong> {lowerFirst(ASSET_TYPE_LABEL[c.asset_type as AiAssetType] ?? c.asset_type)}{' '}
          <span className="ai-tl-name">{c.name || c.asset_id}</span>
          {c.risk && RISK_TONE[c.risk] ? <> <Badge tone={RISK_TONE[c.risk]}>Risco {RISK_LABEL[c.risk as Exclude<AiRisk, ''>].toLowerCase()}</Badge></> : null}
          {c.identity ? <> <IdentityBadge identity={c.identity} /></> : null}
        </div>
        <div className="cell-sub">
          <Time value={c.observed_at} /> · <DeviceRef deviceId={c.device_id} hostname={c.hostname} />
          {c.user ? ` · ${c.user}` : ''}
          {c.client ? ` · ${clientName(c.client)}` : ''}
        </div>
        {c.path ? <div className="cell-sub mono ai-path">{c.path}</div> : null}
        {c.change === 'changed' && (c.previous_fingerprint || c.fingerprint) ? (
          <div className="cell-sub">
            Impressão digital <Mono title={c.previous_fingerprint}>{shortPrint(c.previous_fingerprint || '?')}</Mono> →{' '}
            <Mono title={c.fingerprint}>{shortPrint(c.fingerprint)}</Mono>
          </div>
        ) : null}
        {c.change === 'changed' && c.changed_aspects !== undefined ? (
          <div className="cell-sub">
            O que mudou: <AspectText aspects={c.changed_aspects} />
          </div>
        ) : null}
        {c.signals && c.signals.length ? <SignalList signals={c.signals} label={`Sinais de ${c.name || c.asset_id}`} /> : null}
        {c.sha256 ? (
          <div className="cell-sub">
            SHA-256 <Sha256 value={c.sha256} />
          </div>
        ) : null}
        <AnalysisFlag analysis={c.analysis} />
      </div>
    </li>
  );
}
