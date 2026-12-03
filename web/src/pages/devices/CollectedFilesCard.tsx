import { useState } from 'react';
import { Link } from 'react-router';
import { saveBlob } from '../../api/client';
import { collectedFilesApi } from '../../api/endpoints';
import type { CollectedFile } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { roleHint } from '../../components/RoleGate';
import { Badge, Card, InlineError, Loadable, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatBytes, formatNumber } from '../../lib/format';
import { actionLabel } from '../../lib/labels';
import { actionHref } from '../../lib/routes';
import { CardTable } from '../../components/CardTable';

const STATE: Record<CollectedFile['state'], [string, Tone]> = {
  pending: ['Aguardando o agente', 'pending'],
  stored: ['Recebido', 'success'],
  failed: ['Falhou', 'danger'],
  expired: ['URL vencida', 'neutral'],
};

/** What the agent hashed against what the platform stored (backend file_transfers.view). */
function integrity(f: CollectedFile): { text: string; tone: Tone } | null {
  if (f.state !== 'stored') return null;
  if (f.verified) return { text: 'SHA-256 conferido', tone: 'success' };
  if (f.agent_sha256) return { text: 'SHA-256 diferente do agente', tone: 'danger' };
  return { text: 'Aguardando o resultado do agente', tone: 'pending' };
}

/** Files collected from this device by UploadFile/UploadFolder/UploadSafestoreFile/CollectDiagnostics. */
export function CollectedFilesCard({ deviceId, version }: { deviceId: string; version: number }) {
  const auth = useAuth();
  const files = useAsync(
    (signal) => collectedFilesApi.list({ device_id: deviceId, limit: 20, offset: 0 }, signal),
    [deviceId, version],
  );
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const canDownload = auth.can('responder');

  const download = async (f: CollectedFile) => {
    setBusy(f.id);
    setError(null);
    try {
      const { blob, filename } = await collectedFilesApi.download(f.id);
      saveBlob(blob, filename ?? f.filename);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card title="Arquivos coletados">
      <p className="field-hint">
        O agente envia cada arquivo por uma URL de uso único. O download fica registrado na auditoria.
        {canDownload ? null : ` Baixar: ${roleHint('responder')}`}
      </p>
      <InlineError error={error} />
      <Loadable
        skeleton="table"
        state={files}
        isEmpty={(d) => d.items.length === 0}
        empty="Nenhum arquivo coletado deste dispositivo."
      >
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-compact">
              <thead>
                <tr>
                  <th scope="col">Pedido em</th>
                  <th scope="col">Origem</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Tamanho</th>
                  <th scope="col">Integridade</th>
                  <th scope="col">
                    <span className="sr-only">Baixar</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((f) => {
                  const [label, tone] = STATE[f.state] ?? [f.state, 'neutral'];
                  const check = integrity(f);
                  return (
                    <tr key={f.id}>
                      <td>
                        <Link to={actionHref(f.action_id)}>
                          <Time value={f.created_at} />
                        </Link>
                      </td>
                      <td>
                        <div>{actionLabel('CORE', f.kind)}</div>
                        <div className="mono truncate" title={f.label}>
                          {f.label}
                        </div>
                      </td>
                      <td>
                        <Badge tone={tone} title={f.failure ?? undefined}>
                          {label}
                        </Badge>
                      </td>
                      <td>{f.size_bytes === null ? '—' : formatBytes(f.size_bytes)}</td>
                      <td>
                        {check ? (
                          <Badge tone={check.tone} title={f.sha256 ?? undefined}>
                            {check.text}
                          </Badge>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td>
                        {f.state === 'stored' && canDownload ? (
                          <button
                            type="button"
                            className="btn btn-small"
                            disabled={busy === f.id}
                            onClick={() => void download(f)}
                            aria-label={`Baixar ${f.filename}`}
                          >
                            {busy === f.id ? 'Baixando…' : 'Baixar'}
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </CardTable>
            {d.total > d.items.length ? (
              <p className="muted">
                Mostrando {d.items.length} de {formatNumber(d.total)}.
              </p>
            ) : null}
          </div>
        )}
      </Loadable>
    </Card>
  );
}
