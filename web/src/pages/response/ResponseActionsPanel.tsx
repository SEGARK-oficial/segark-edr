import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import { liveResponseApi, type ResponseActionInfo } from '../../api/liveResponse';
import type { Action, Device } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ActionStateBadge, Card, Field, InlineError, Loadable } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { actionReason, MAX_COMMENT, MAX_REASON, MIN_REASON, reasonLabel, reasonRequired } from '../../lib/actionReason';
import { lines } from '../../lib/format';
import { ROLE_LABEL } from '../../lib/labels';
import { actionHref } from '../../lib/routes';
import { isWindows } from '../../lib/deviceOs';

type Choice = 'isolate' | 'release' | 'scan' | 'threatclear';

const CHOICES: { key: Choice; kind: string; label: string; help: string }[] = [
  { key: 'isolate', kind: 'Isolation', label: 'Isolar host da rede', help: 'Corta o tráfego do host, exceto o canal com a plataforma e as exclusões abaixo.' },
  { key: 'release', kind: 'Isolation', label: 'Liberar isolamento', help: 'Devolve a conectividade normal ao host.' },
  { key: 'scan', kind: 'ScanNow', label: 'Varredura agora', help: 'Inicia uma varredura sob demanda. Sem caminhos, o agente usa o padrão ("/").' },
  { key: 'threatclear', kind: 'ThreatClear', label: 'Limpar ameaças', help: 'Marca ameaças como tratadas no agente: todas ou uma correlação.' },
];

export const EXCLUSION_RULE =
  'Cada exclusão: IPv4 /16 ou mais específica, IPv6 /48 ou mais específica, sem loopback/multicast; bits de host zerados (ex.: 10.20.0.0/16, 192.168.10.0/24).';

const NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;
const IPV6_RE = /^[0-9a-fA-F:.]+\/(\d{1,3})$/;

/** Obvious-shape check only; the agent applies the real rules and the server error is shown. */
export function checkExclusion(raw: string): string | null {
  // A plain address is a host route for the agent (/32 or /128).
  const cidr = raw.includes('/') ? raw : `${raw}/${raw.includes(':') ? 128 : 32}`;
  const v4 = IPV4_RE.exec(cidr);
  if (v4) {
    const octets = v4.slice(1, 5).map(Number);
    const bits = Number(v4[5]);
    if (octets.some((o) => o > 255) || bits > 32) return `Exclusão inválida: ${cidr}.`;
    if (bits < 16) return `Exclusão ampla demais (mínimo /16 no IPv4): ${cidr}.`;
    return null;
  }
  const v6 = IPV6_RE.exec(cidr);
  if (v6 && cidr.includes(':')) {
    const bits = Number(v6[1]);
    if (bits > 128) return `Exclusão inválida: ${cidr}.`;
    if (bits < 48) return `Exclusão ampla demais (mínimo /48 no IPv6): ${cidr}.`;
    return null;
  }
  return `Exclusão inválida (use CIDR): ${cidr}.`;
}

interface Draft {
  exclusions: string;
  scanName: string;
  scanPaths: string;
  clearAll: boolean;
  correlationId: string;
  reason: string;
}
const EMPTY: Draft = { exclusions: '', scanName: '', scanPaths: '', clearAll: true, correlationId: '', reason: '' };

export function buildResponsePayload(key: Choice, d: Draft): { payload: Record<string, unknown> } | { error: string } {
  switch (key) {
    case 'isolate': {
      const exclusions = lines(d.exclusions);
      if (exclusions.length > 64) return { error: 'No máximo 64 exclusões.' };
      for (const e of exclusions) {
        const problem = checkExclusion(e);
        if (problem) return { error: problem };
      }
      return { payload: exclusions.length ? { enabled: true, exclusions } : { enabled: true } };
    }
    case 'release':
      return { payload: { enabled: false } };
    case 'scan': {
      const payload: Record<string, unknown> = {};
      const name = d.scanName.trim();
      if (name) {
        if (!NAME_RE.test(name)) return { error: 'Nome da varredura: use letras, dígitos, _ . - (até 64 caracteres).' };
        payload.name = name;
      }
      const paths = lines(d.scanPaths);
      if (paths.length > 64) return { error: 'No máximo 64 caminhos.' };
      for (const p of paths) {
        if (!p.startsWith('/')) return { error: `O caminho precisa ser absoluto: ${p}` };
        if (p.split('/').includes('..')) return { error: `Caminhos não podem conter "..": ${p}` };
        if (p.length > 1024) return { error: 'Caminho maior que 1024 caracteres.' };
      }
      if (paths.length) payload.paths = paths;
      return { payload };
    }
    case 'threatclear':
      if (d.clearAll) return { payload: { all: true } };
      if (!d.correlationId.trim()) return { error: 'Informe o ID de correlação ou marque "todas".' };
      return { payload: { correlationId: d.correlationId.trim() } };
  }
}

export function ResponseActionsPanel({ device, onCreated }: { device: Device; onCreated?: (action: Action) => void }) {
  const auth = useAuth();
  const windows = isWindows(device);
  // Contract C4: the catalog is asked for this device, so capability-gated Windows actions (ScanNow,
  // quarantine, LiveQuery) are offered only when its agent announces them.
  const catalog = useAsync(
    (signal) => liveResponseApi.responseActions(signal, device.os, device.id),
    [device.os, device.id],
  );
  const [key, setKey] = useState<Choice | ''>('');
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [created, setCreated] = useState<Action | null>(null);

  const set = (patch: Partial<Draft>) => setDraft((d) => ({ ...d, ...patch }));
  const active = device.state === 'active';

  const submit = async (e: FormEvent, info: ResponseActionInfo) => {
    e.preventDefault();
    if (!key) return;
    setLocalError(null);
    setError(null);
    const built = buildResponsePayload(key, draft);
    if ('error' in built) {
      setLocalError(built.error);
      return;
    }
    // Isolation asks for a reason; scan and threat clean-up are routine (lib/actionReason.ts).
    const text = draft.reason.trim();
    if (reasonRequired(info.kind) && (text.length < MIN_REASON || text.length > MAX_REASON)) {
      setLocalError('Informe o motivo (4 a 500 caracteres): ele fica registrado na auditoria.');
      return;
    }
    setBusy(true);
    try {
      const action = await devicesApi.createAction(device.id, {
        app_id: info.app_id,
        kind: info.kind,
        payload: built.payload,
        reason: actionReason(info.kind, draft.reason),
      });
      setCreated(action);
      setDraft(EMPTY);
      setKey('');
      onCreated?.(action);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Ações de resposta">
      <Loadable state={catalog} loadingText="Carregando as ações…">
        {(data) => {
          const byKind = new Map(data.items.map((i) => [i.kind, i]));
          const choice = CHOICES.find((c) => c.key === key);
          const info = choice ? byKind.get(choice.kind) : undefined;
          const unavailable = data.items.filter((i) => !i.available);
          return (
            <>
              {created ? (
                <div className="state state-success" role="status">
                  Ação criada: <ActionStateBadge state={created.state} />{' '}
                  {created.state === 'requested' ? 'aguardando a aprovação de outro administrador. ' : null}
                  <Link to={actionHref(created.id)}>Acompanhar a ação</Link>
                </div>
              ) : null}
              <form
                className="stack"
                aria-label="Executar ação de resposta"
                onSubmit={(e) => (info ? void submit(e, info) : e.preventDefault())}
              >
                <Field label="Ação de resposta">
                  <select
                    value={key}
                    disabled={!active}
                    onChange={(e) => {
                      setKey(e.target.value as Choice | '');
                      setLocalError(null);
                      setError(null);
                    }}
                  >
                    <option value="">Selecione…</option>
                    {CHOICES.map((c) => {
                      const i = byKind.get(c.kind);
                      const allowed = !!i && i.available && auth.can(i.min_role);
                      return (
                        <option key={c.key} value={c.key} disabled={!allowed}>
                          {c.label}
                          {i?.needs_approval ? ' · quatro olhos' : ''}
                          {i && !auth.can(i.min_role) ? ` (requer ${ROLE_LABEL[i.min_role]})` : ''}
                          {!i || !i.available ? ' (indisponível)' : ''}
                        </option>
                      );
                    })}
                  </select>
                </Field>
                {!active ? <p className="field-hint">Ações só podem ser enviadas a dispositivos ativos.</p> : null}
                {windows ? (
                  <p className="field-hint">
                    Dispositivo Windows: o agente executa isolamento (Firewall do Windows) e liberação; varredura e
                    limpeza de ameaças ainda não existem nele.
                  </p>
                ) : null}
                {choice ? <p className="field-hint">{choice.help}</p> : null}
                {info?.needs_approval ? (
                  <div className="state state-warning" role="note">
                    Esta ação requer aprovação de outro administrador.
                  </div>
                ) : null}
                {key === 'isolate' ? (
                  <Field label="Exclusões de rede (opcional, um CIDR por linha, máx. 64)" hint={EXCLUSION_RULE}>
                    <textarea
                      className="mono"
                      rows={3}
                      value={draft.exclusions}
                      onChange={(e) => set({ exclusions: e.target.value })}
                      placeholder={'10.20.0.0/16\n192.168.10.0/24'}
                    />
                  </Field>
                ) : null}
                {key === 'isolate' || key === 'release' ? (
                  <div className="state state-info" role="note">
                    O estado do host só muda depois que o agente confirmar.
                  </div>
                ) : null}
                {key === 'scan' ? (
                  <>
                    <Field
                      label="Nome da varredura (opcional)"
                      hint={
                        windows
                          ? 'Letras, dígitos, _ . - (até 64). No Windows, um nome iniciado por quick ou rapida faz a varredura rápida; sem nome, a completa.'
                          : 'Letras, dígitos, _ . - (até 64).'
                      }
                    >
                      <input value={draft.scanName} onChange={(e) => set({ scanName: e.target.value })} maxLength={64} />
                    </Field>
                    {/* Paths are POSIX paths (the Linux contract); the Windows agent does not take them yet. */}
                    {!windows ? (
                      <Field label="Caminhos da varredura (opcional, um por linha, absolutos)" hint="Vazio: o agente usa o padrão (/).">
                        <textarea
                          className="mono"
                          rows={3}
                          value={draft.scanPaths}
                          onChange={(e) => set({ scanPaths: e.target.value })}
                          placeholder={'/home\n/tmp'}
                        />
                      </Field>
                    ) : null}
                  </>
                ) : null}
                {key === 'threatclear' ? (
                  <>
                    <label className="check">
                      <input type="checkbox" checked={draft.clearAll} onChange={(e) => set({ clearAll: e.target.checked })} />
                      Limpar todas as ameaças
                    </label>
                    {!draft.clearAll ? (
                      <Field label="ID de correlação">
                        <input
                          value={draft.correlationId}
                          onChange={(e) => set({ correlationId: e.target.value })}
                          maxLength={128}
                        />
                      </Field>
                    ) : null}
                  </>
                ) : null}
                {choice ? (
                  <Field
                    label={reasonRequired(choice.kind) ? 'Motivo da ação (fica na auditoria)' : reasonLabel(choice.kind)}
                    hint={reasonRequired(choice.kind) ? 'De 4 a 500 caracteres.' : 'Ação de rotina: não precisa de motivo.'}
                  >
                    <textarea
                      rows={2}
                      value={draft.reason}
                      onChange={(e) => set({ reason: e.target.value })}
                      minLength={reasonRequired(choice.kind) ? MIN_REASON : undefined}
                      maxLength={reasonRequired(choice.kind) ? MAX_REASON : MAX_COMMENT}
                      required={reasonRequired(choice.kind)}
                    />
                  </Field>
                ) : null}
                {localError ? (
                  <div className="inline-error" role="alert">
                    {localError}
                  </div>
                ) : null}
                <InlineError error={error} />
                {choice ? (
                  <div>
                    <button
                      type="submit"
                      className={`btn ${key === 'isolate' ? 'btn-danger' : 'btn-primary'}`}
                      disabled={busy || !active}
                    >
                      {busy ? 'Enviando…' : info?.needs_approval ? 'Solicitar (requer aprovação)' : 'Enviar ação'}
                    </button>
                  </div>
                ) : null}
              </form>
              {unavailable.length > 0 ? (
                <ul className="lr-unavailable" aria-label="Ações indisponíveis">
                  {unavailable.map((i) => (
                    <li key={i.kind}>
                      <strong>{i.kind}</strong> <span className="badge badge-neutral">Indisponível</span>
                      <div className="field-hint">{i.note ?? i.unavailable_reason ?? 'Indisponível nesta plataforma.'}</div>
                    </li>
                  ))}
                </ul>
              ) : null}
            </>
          );
        }}
      </Loadable>
    </Card>
  );
}
