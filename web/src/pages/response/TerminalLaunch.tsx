import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { liveResponseApi, type TerminalSessionCreated } from '../../api/liveResponse';
import type { Device } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Modal } from '../../components/Modal';
import { Field, InlineError, Loadable } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { liveResponseHref } from '../../lib/routes';
import { PURPOSE_MAX, PURPOSE_MIN, startBlockReason } from './SessionConsole';

const READY = 'openedr.terminal.ready';
const SESSION = 'openedr.terminal.session';
const ACCEPTED = 'openedr.terminal.accepted';

class LaunchError extends Error {}

function openWorkspace(deviceId: string, tenantId: string, purpose: string, signal: AbortSignal): Promise<void> {
  const origin = window.location.origin;
  const child = window.open(`${liveResponseHref(deviceId)}/console`, '_blank');
  if (!child) return Promise.reject(new LaunchError('Permita a abertura de abas para iniciar o Live Response.'));

  return new Promise((resolve, reject) => {
    let finished = false;
    let creating = false;
    let created: TerminalSessionCreated | null = null;
    const fail = (error: unknown) => {
      if (finished) return;
      finished = true;
      cleanup();
      if (!child.closed) child.close();
      if (created) void liveResponseApi.end(created.session.id).catch(() => undefined);
      reject(error);
    };
    const receive = async ({ source, origin: sender, data }: MessageEvent) => {
      if (finished || source !== child || sender !== origin || data?.deviceId !== deviceId || data?.tenantId !== tenantId) return;
      if (data.type === ACCEPTED && created && data.sessionId === created.session.id) {
        finished = true;
        cleanup();
        resolve();
        return;
      }
      if (data.type !== READY || creating) return;
      creating = true;
      try {
        const session = await liveResponseApi.createSession(deviceId, purpose);
        if (finished) {
          void liveResponseApi.end(session.session.id).catch(() => undefined);
          return;
        }
        created = session;
        if (child.closed) {
          fail(new LaunchError('A aba do terminal foi fechada. Tente novamente.'));
          return;
        }
        child.postMessage({ type: SESSION, deviceId, tenantId, created }, origin);
      } catch (error) {
        fail(error);
      }
    };
    const closed = window.setInterval(() => {
      if (child.closed) fail(new LaunchError('A aba do terminal foi fechada. Tente novamente.'));
    }, 250);
    const timeout = window.setTimeout(() => fail(new LaunchError('A aba do terminal não ficou pronta. Tente novamente.')), 20000);
    const abort = () => fail(new DOMException('Abertura cancelada.', 'AbortError'));
    function cleanup() {
      window.clearInterval(closed);
      window.clearTimeout(timeout);
      window.removeEventListener('message', receive);
      signal.removeEventListener('abort', abort);
    }
    window.addEventListener('message', receive);
    signal.addEventListener('abort', abort, { once: true });
  });
}

export function TerminalLaunch({ device, onClose }: { device: Device; onClose: () => void }) {
  const auth = useAuth();
  const status = useAsync((signal) => liveResponseApi.status(signal), []);
  const [purpose, setPurpose] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const value = purpose.trim();
    const tenant = auth.user?.tenant_id;
    if (request.current || !tenant || !status.data || startBlockReason(status.data, device) ||
      value.length < PURPOSE_MIN || value.length > PURPOSE_MAX) return;
    const controller = new AbortController();
    request.current = controller;
    setError(null);
    setBusy(true);
    try {
      await openWorkspace(device.id, tenant, value, controller.signal);
      onClose();
    } catch (err) {
      if (!controller.signal.aborted) {
        setError(err);
        setBusy(false);
      }
    } finally {
      request.current = null;
    }
  };

  return (
    <Modal title={`Live Response · ${device.hostname || device.id}`} onClose={onClose}>
      <Loadable state={status} loadingText="Verificando a disponibilidade…">
        {(info) => {
          const block = startBlockReason(info, device);
          return (
            <form className="stack" aria-label="Iniciar Live Response" onSubmit={(e) => void submit(e)}>
              {block ? <p className="state state-warning">{block}</p> : null}
              <Field label="Motivo" hint={`Sessão gravada e auditada. Informe de ${PURPOSE_MIN} a ${PURPOSE_MAX} caracteres.`}>
                <textarea autoFocus required rows={3} minLength={PURPOSE_MIN} maxLength={PURPOSE_MAX}
                  disabled={!!block || busy} value={purpose} onChange={(e) => setPurpose(e.target.value)} />
              </Field>
              {error instanceof LaunchError ? <p className="inline-error" role="alert">{error.message}</p> : <InlineError error={error} />}
              <div className="button-row">
                <button className="btn btn-primary" type="submit" disabled={!!block || busy || purpose.trim().length < PURPOSE_MIN}>
                  {busy ? 'Abrindo terminal…' : 'Iniciar sessão'}
                </button>
                <button type="button" className="btn" onClick={onClose}>Cancelar</button>
                <Link to={liveResponseHref(device.id)} className="btn btn-ghost">Ver sessões e ações</Link>
              </div>
            </form>
          );
        }}
      </Loadable>
    </Modal>
  );
}

export function useTerminalHandoff(deviceId: string, enabled: boolean) {
  const auth = useAuth();
  const userId = auth.user?.id;
  const tenantId = auth.user?.tenant_id;
  const [created, setCreated] = useState<TerminalSessionCreated | null>(null);

  useEffect(() => {
    const opener: Window | null = window.opener;
    if (!enabled || !opener || !userId || !tenantId) return;
    const origin = window.location.origin;
    const receive = ({ source, origin: sender, data }: MessageEvent) => {
      if (source !== opener || sender !== origin || data?.type !== SESSION || data.deviceId !== deviceId || data.tenantId !== tenantId) return;
      const value = data.created as TerminalSessionCreated | undefined;
      if (!value?.session?.id || value.session.device_id !== deviceId || value.session.operator_id !== userId ||
        typeof value.ticket !== 'string' || value.ws_url !== `/terminal/ws/${value.session.id}`) return;
      window.removeEventListener('message', receive);
      opener.postMessage({ type: ACCEPTED, deviceId, tenantId, sessionId: value.session.id }, origin);
      window.opener = null;
      setCreated(value);
    };
    window.addEventListener('message', receive);
    opener.postMessage({ type: READY, deviceId, tenantId }, origin);
    return () => window.removeEventListener('message', receive);
  }, [deviceId, enabled, tenantId, userId]);

  return created;
}
