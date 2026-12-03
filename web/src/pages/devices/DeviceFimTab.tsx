import { useState, type FormEvent } from 'react';
import { FIM_CHANGE_LABEL, fimApi, type FimChange, type FimEvent, type FimState } from '../../api/fim';
import { useAuth } from '../../auth/AuthContext';
import { roleHint } from '../../components/RoleGate';
import { resolveRange, TimeRangeFields, type RangeValue } from '../../components/TimeRange';
import { Badge, Card, CursorPager, Field, KeyValue, Loadable, Mono, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatBytes, formatNumber } from '../../lib/format';
import { CardTable } from '../../components/CardTable';

/**
 * Windows Server File Integrity Monitoring of one device (agent crate 24): the `<fim>` state the agent reports and
 * its records (feed `fim_events`), filtered by path, change type and period. Attribution (process, user) is shown
 * only when the agent reported it; the USN journal and registry notifications carry no process.
 */

const STATE_LABEL: Record<NonNullable<FimState['state']>, [string, Tone]> = {
  active: ['Ativo', 'success'],
  starting: ['Iniciando', 'info'],
  degraded: ['Degradado', 'warning'],
  error: ['Com erro', 'danger'],
  disabled: ['Desligado pela política', 'neutral'],
  not_applicable: ['Não se aplica (estação de trabalho)', 'neutral'],
};

const SOURCE_LABEL: Record<string, string> = {
  usn: 'Diário USN do NTFS',
  registry: 'Notificações do registro',
  kernel: 'Driver (atribuição)',
};

const NOTE_LABEL: Record<string, string> = {
  usn_has_no_process: 'o diário USN não informa o processo',
  registry_notify_has_no_process: 'a notificação do registro não informa o processo',
  rescan_has_no_process: 'mudança vista na nova linha de base',
  rate_limited_recheck: 'mudança reconferida depois do limite de taxa',
  kernel_record_same_path_within_5s: 'correlacionado a um registro do driver no mesmo caminho (até 5 s)',
};

const HASH_SKIP_LABEL: Record<string, string> = {
  queue_full: 'fila de hash cheia',
  backlog: 'agente atrasado',
  budget: 'orçamento de leitura esgotado',
  timeout: 'tempo esgotado',
  disabled_by_limit: 'acima do limite de tamanho',
};

export function changeLabel(change: string): string {
  return FIM_CHANGE_LABEL[change as FimChange] ?? change;
}

export function FimStateCard({ state, isServer }: { state: FimState | null; isServer: boolean | null }) {
  if (!state || !state.state) {
    return (
      <Card title="Monitoramento de integridade (FIM)">
        <p className="muted">
          {isServer === false
            ? 'Este dispositivo é uma estação de trabalho: o FIM só roda em servidores Windows.'
            : 'O agente ainda não informou o estado do FIM (versão anterior ao FIM ou status pendente).'}
        </p>
      </Card>
    );
  }
  const [label, tone] = STATE_LABEL[state.state];
  const sources = (state.sources ?? '')
    .split(',')
    .filter(Boolean)
    .map((s) => SOURCE_LABEL[s] ?? s)
    .join(', ');
  const n = (v?: string) => (v === undefined ? null : formatNumber(Number(v)));
  return (
    <Card title="Monitoramento de integridade (FIM)" actions={<Badge tone={tone}>{label}</Badge>}>
      <KeyValue
        items={[
          ['Fontes ativas', sources || null],
          ['Volumes NTFS', n(state.volumes)],
          ['Regras de arquivo / registro', state.fileRules !== undefined ? `${n(state.fileRules)} / ${n(state.registryRules)}` : null],
          ['Chaves observadas', n(state.registryWatches)],
          ['Registros gravados / enviados', state.recorded !== undefined ? `${n(state.recorded)} / ${n(state.uploaded)}` : null],
          ['Aguardando envio', n(state.pending)],
          ['Resumidos por excesso', n(state.suppressed)],
          ['Descartados (banco local cheio)', n(state.dropped)],
          ['Novas linhas de base', n(state.rescans)],
          ['Chaves truncadas / mortas / pendentes', state.truncatedWatches !== undefined || state.deadWatches !== undefined || state.pendingWatches !== undefined
            ? `${n(state.truncatedWatches ?? '0')} / ${n(state.deadWatches ?? '0')} / ${n(state.pendingWatches ?? '0')}`
            : null],
          ['Erros do diário USN', n(state.journalErrors)],
          ['Registros sem caminho resolvido', n(state.unresolved)],
          ['Hashes pulados', n(state.hashSkipped)],
          ['Registros USN ilegíveis', n(state.parseErrors)],
          ['Envios adiados (fila do agente protegida)', n(state.uploadPaused)],
          ['Raízes truncadas (> 200 mil entradas)', n(state.truncatedRoots)],
          ['Última mudança', state.lastEventAt ? <Time value={Number(state.lastEventAt) * 1000} /> : null],
          ['Último erro', state.lastError ? <Mono>{state.lastError}</Mono> : null],
        ]}
      />
    </Card>
  );
}

function Attribution({ e }: { e: FimEvent }) {
  if (e.attribution !== 'kernel' && !e.process && !e.user) {
    const note = NOTE_LABEL[e.attribution_note] ?? e.attribution_note;
    return <span className="muted small">Sem atribuição{note ? ` (${note})` : ''}</span>;
  }
  return (
    <>
      {e.process ? <Mono>{e.process}</Mono> : <span className="muted">processo desconhecido</span>}
      {e.pid ? <span className="muted small"> · PID {e.pid}</span> : null}
      {e.user ? <div className="cell-sub">{e.user}</div> : null}
    </>
  );
}

function Detail({ e }: { e: FimEvent }) {
  const parts: string[] = [];
  if (e.change === 'fim_overflow') parts.push(`${formatNumber(e.count)} mudanças resumidas`);
  if (e.value_type) parts.push(`${e.value_type}${e.value_size ? `, ${formatBytes(e.value_size)}` : ''}`);
  if (e.change === 'reg_value_set' && e.value_existed === 'false') parts.push('valor novo');
  if (e.change === 'reg_value_set' && e.value_existed === 'true') parts.push('valor alterado');
  if (e.value_redacted) parts.push('conteúdo omitido');
  if (e.target_kind === 'file' && e.size) parts.push(formatBytes(e.size));
  if (e.security_changed) parts.push('permissões ou dono mudaram');
  return (
    <>
      {parts.length ? <div className="small">{parts.join(' · ')}</div> : null}
      {e.sha256 ? (
        <div className="cell-sub mono truncate" title={e.sha256}>
          SHA-256 {e.sha256}
        </div>
      ) : e.hash_state === 'skipped' && e.target_kind === 'file' ? (
        <div className="cell-sub muted">hash pulado ({HASH_SKIP_LABEL[e.hash_skip_reason] ?? (e.hash_skip_reason || 'sem motivo')})</div>
      ) : e.hash_state && e.hash_state !== 'computed' && e.target_kind === 'file' ? (
        <div className="cell-sub muted">sem hash ({e.hash_state})</div>
      ) : null}
    </>
  );
}

export function DeviceFimTab({ deviceId }: { deviceId: string }) {
  const auth = useAuth();
  const allowed = auth.can('analyst');
  const [range, setRange] = useState<RangeValue>({ preset: '24h' });
  const [pathInput, setPathInput] = useState('');
  const [path, setPath] = useState('');
  const [change, setChange] = useState('');
  const [alerts, setAlerts] = useState(false);
  const [cursors, setCursors] = useState<string[]>([]);
  const cursor = cursors[cursors.length - 1];
  const page = useAsync(
    (signal) =>
      fimApi.events(
        deviceId,
        { ...resolveRange(range), path: path || undefined, change: change || undefined, alerts: alerts || undefined, cursor, limit: 100 },
        signal,
      ),
    [deviceId, range.preset, range.from, range.to, path, change, alerts, cursor],
    { enabled: allowed },
  );
  if (!allowed) {
    return (
      <Card title="Integridade de arquivos (FIM)">
        <p className="muted">{roleHint('analyst')}</p>
      </Card>
    );
  }
  const reset = () => setCursors([]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setPath(pathInput.trim());
    reset();
  };
  return (
    <>
      {page.data ? <FimStateCard state={page.data.state} isServer={page.data.is_server} /> : null}
      <Card title="Mudanças registradas">
        <form className="inline-form" onSubmit={submit} aria-label="Filtrar as mudanças">
          <Field label="Caminho contém">
            <input value={pathInput} onChange={(e) => setPathInput(e.target.value)} placeholder="C:\inetpub ou HKLM\…\Run" maxLength={512} />
          </Field>
          <Field label="Tipo de mudança">
            <select
              value={change}
              onChange={(e) => {
                setChange(e.target.value);
                reset();
              }}
            >
              <option value="">Todas</option>
              {(Object.keys(FIM_CHANGE_LABEL) as FimChange[]).map((c) => (
                <option key={c} value={c}>
                  {FIM_CHANGE_LABEL[c]}
                </option>
              ))}
            </select>
          </Field>
          <TimeRangeFields
            value={range}
            onChange={(next) => {
              setRange(next);
              reset();
            }}
            presets={['1h', '24h', '7d', '30d', 'custom']}
          />
          <label className="check">
            <input
              type="checkbox"
              checked={alerts}
              onChange={(e) => {
                setAlerts(e.target.checked);
                reset();
              }}
            />
            Só alertas
          </label>
          <button type="submit" className="btn btn-small">
            Filtrar
          </button>
        </form>
        <Loadable skeleton="table" state={page} isEmpty={(d) => d.items.length === 0} empty="Nenhuma mudança registrada no período.">
          {(d) => (
            <>
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Mudanças de integridade</caption>
                  <thead>
                    <tr>
                      <th scope="col">Quando</th>
                      <th scope="col">Mudança</th>
                      <th scope="col">Alvo</th>
                      <th scope="col">Detalhe</th>
                      <th scope="col">Quem / processo</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((e) => (
                      <tr key={e.event_id}>
                        <td>
                          <Time value={e.observed_at} />
                        </td>
                        <td>
                          {changeLabel(e.change)}
                          {e.alert ? (
                            <>
                              {' '}
                              <Badge tone="danger">alerta</Badge>
                            </>
                          ) : null}
                        </td>
                        <td className="cell-main">
                          <span className="mono">{e.path || '—'}</span>
                          {e.value_name ? <div className="cell-sub mono">valor {e.value_name || '(padrão)'}</div> : null}
                          {e.old_path ? <div className="cell-sub mono">antes: {e.old_path}</div> : null}
                        </td>
                        <td>
                          <Detail e={e} />
                        </td>
                        <td>
                          <Attribution e={e} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
              </div>
              <CursorPager
                page={cursors.length}
                hasNext={Boolean(d.next_cursor)}
                onPrevious={() => setCursors((c) => c.slice(0, -1))}
                onNext={() => d.next_cursor && setCursors((c) => [...c, d.next_cursor as string])}
              />
            </>
          )}
        </Loadable>
      </Card>
    </>
  );
}
