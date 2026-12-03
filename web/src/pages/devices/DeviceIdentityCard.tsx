import type { ReactNode } from 'react';
import { devicesApi } from '../../api/endpoints';
import type { Device, DeviceIdentity, IdentityState } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Badge, Card, KeyValue, Mono, Time, type Tone } from '../../components/ui';

const STATE_LABEL: Record<IdentityState, string> = {
  ok: 'Confere com a linha de base',
  fingerprint_changed: 'Impressão digital mudou',
  cloned: 'Clone: duas cópias vivas',
};
const STATE_TONE: Record<IdentityState, Tone> = { ok: 'success', fingerprint_changed: 'warning', cloned: 'danger' };

const FAILURE_LABEL: Record<string, string> = {
  pop_required: 'refresh sem prova de posse',
  pop_invalid: 'assinatura inválida',
  pop_key_mismatch: 'outra chave',
  pop_clock: 'relógio fora da janela',
  pop_replay: 'nonce repetido',
};

/** Header badge of the device page: only when the identity needs attention. */
export function IdentityBadge({ identity }: { identity?: DeviceIdentity }) {
  if (!identity || identity.state === 'ok') return null;
  return identity.state === 'cloned' ? (
    <Badge tone="danger" title="A mesma credencial foi vista com duas impressões digitais ao mesmo tempo">
      clone
    </Badge>
  ) : (
    <Badge tone="warning">impressão digital mudou</Badge>
  );
}

function components(c: DeviceIdentity['components']): ReactNode {
  if (!c) return null;
  const parts = [
    c.machine_id ? 'machine-id' : null,
    c.product_uuid ? 'product_uuid' : null,
    c.macs ? `${c.macs} MAC${c.macs > 1 ? 's' : ''}` : null,
  ].filter(Boolean);
  return parts.length ? parts.join(', ') : 'nenhum componente legível';
}

/**
 * Agent package D: does the session refresh prove the device key, and does the hardware still match the
 * baseline? Admins accept a hardware change (new baseline) or reset the identity (key lost).
 */
export function DeviceIdentityCard({ device, onChange }: { device: Device; onChange: (d: Device) => void }) {
  const auth = useAuth();
  const notify = useNotify();
  const id = device.identity;
  if (!id) return null;
  const change = (action: 'rebaseline' | 'reset', text: string) => async (reason: string) => {
    const updated = await devicesApi.changeIdentity(device.id, { action, reason });
    onChange(updated);
    notify('success', text);
  };
  return (
    <Card title="Identidade do dispositivo">
      {id.proof_of_possession ? (
        <p>
          <Badge tone="success">Prova de posse ativa</Badge>{' '}
          <span className="muted">
            O refresh de sessão exige a assinatura da chave deste host: copiar só a credencial não basta.
          </span>
        </p>
      ) : (
        <p>
          <Badge tone="neutral">Sem prova de posse</Badge>{' '}
          <span className="muted">
            Agente sem chave registrada (versão anterior ou chave indisponível): a sessão renova só com a credencial.
          </span>
        </p>
      )}
      <KeyValue
        items={[
          ['Impressão digital', <Badge key="st" tone={STATE_TONE[id.state]}>{STATE_LABEL[id.state]}</Badge>],
          [
            'Chave',
            id.public_key_prefix ? (
              <span key="k">
                <Mono>{id.public_key_prefix}…</Mono>{' '}
                <span className="muted">{id.key_source === 'late' ? '(registrada depois do registro)' : '(registrada no registro)'}</span>
              </span>
            ) : null,
          ],
          ['Chave registrada em', id.key_registered_at ? <Time key="kr" value={id.key_registered_at} /> : null],
          ['Última prova válida', id.last_pop_at ? <Time key="lp" value={id.last_pop_at} /> : null],
          ['Componentes da linha de base', components(id.components)],
          ['Linha de base vista em', id.baseline_seen_at ? <Time key="bs" value={id.baseline_seen_at} /> : null],
          ['Impressão diferente vista em', id.changed_seen_at ? <Time key="cs" value={id.changed_seen_at} /> : null],
          [
            'Última recusa',
            id.last_pop_failure ? (
              <span key="f">
                {FAILURE_LABEL[id.last_pop_failure] ?? id.last_pop_failure} <Time value={id.last_pop_failure_at} />
              </span>
            ) : null,
          ],
        ].filter(([, value]) => value != null) as [ReactNode, ReactNode][]}
      />
      {id.state === 'cloned' ? (
        <div className="state state-error" role="alert">
          A mesma credencial foi vista com duas impressões digitais ao mesmo tempo: uma imagem copiada depois do registro.
          A cópia recebe 410 (cloned), descarta a chave e precisa de um token novo; a original segue.
        </div>
      ) : null}
      {auth.can('admin') ? (
        <div className="button-row">
          {id.state !== 'ok' ? (
            <ConfirmButton
              label="Aceitar nova impressão digital"
              title={`Aceitar o hardware atual de ${device.hostname}?`}
              description="Use depois de uma troca de hardware: a impressão digital vista por último vira a linha de base (os MACs antigos continuam valendo) e o alerta deixa de se repetir."
              confirmLabel="Aceitar"
              reason={{ label: 'Motivo (fica na auditoria)', minLength: 4, maxLength: 500 }}
              onConfirm={change('rebaseline', 'Nova linha de base aceita.')}
            />
          ) : null}
          {id.proof_of_possession ? (
            <ConfirmButton
              label="Redefinir identidade"
              tone="danger"
              title={`Redefinir a identidade de ${device.hostname}?`}
              description="Esquece a chave e a linha de base. A próxima prova de posse válida registra a chave que vier (use quando o host perdeu a chave). Até lá, qualquer cópia da credencial com uma chave própria pode se registrar."
              confirmLabel="Redefinir"
              reason={{ label: 'Motivo (fica na auditoria)', minLength: 4, maxLength: 500 }}
              onConfirm={change('reset', 'Identidade redefinida: a próxima prova registra a chave.')}
            />
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}
