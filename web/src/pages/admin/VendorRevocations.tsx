import { useState } from 'react';
import { vendorRevocationsApi, type RevocationAcknowledge } from '../../api/updates';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Card, Field, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { CardTable } from '../../components/CardTable';

const ACKNOWLEDGE: { code: RevocationAcknowledge; label: string; hint: string }[] = [
  {
    code: 'unknown_key',
    label: 'É uma raiz fixada no agente que a plataforma não conhece (por exemplo, uma reserva)',
    hint: 'Sem esta confirmação, só são aceitas as chaves de release que a plataforma usa para verificar os pacotes.',
  },
  {
    code: 'last_known_root',
    label: 'Entendo que, se for a última raiz conhecida, as atualizações automáticas param',
    hint: 'Novas versões só voltam a chegar quando uma raiz nova alcançar os agentes por um canal confiável.',
  },
];

/** Tenant-local denylist, independent of the platform-wide release catalog selection. */
export function VendorRevocationsCard() {
  const list = useAsync((signal) => vendorRevocationsApi.list(signal), []);
  const [fingerprint, setFingerprint] = useState('');
  const [acknowledge, setAcknowledge] = useState<RevocationAcknowledge[]>([]);
  const notify = useNotify();
  const valid = /^[0-9a-f]{64}$/.test(fingerprint);
  const toggle = (code: RevocationAcknowledge, on: boolean) =>
    setAcknowledge((current) => (on ? [...current, code] : current.filter((c) => c !== code)));
  return (
    <Card title="Revogação de chaves do fornecedor (Windows)">
      <p className="muted">
        Bloqueia atualizações assinadas por uma chave comprometida nos agentes Windows deste tenant que anunciam suporte.
        A revogação permanece nos dados do agente, inclusive após rollback de política ou atualização.
        Agentes desconectados só recebem a revogação quando voltam a obter a política assinada. Cada revogação sai
        autorizada por esta API; o assinador recusa entregar qualquer outra.
      </p>
      <Field label="SHA-256 da chave pública Ed25519" hint="64 caracteres hexadecimais minúsculos; calcule sobre os 32 bytes da chave pública.">
        <input value={fingerprint} onChange={(e) => setFingerprint(e.target.value.trim())} maxLength={64} spellCheck={false} autoComplete="off" />
      </Field>
      <fieldset className="stack">
        <legend className="small">Confirmações (o servidor pede quando se aplicam)</legend>
        {ACKNOWLEDGE.map((a) => (
          <label key={a.code} className="checkbox">
            <input type="checkbox" checked={acknowledge.includes(a.code)} onChange={(e) => toggle(a.code, e.target.checked)} />
            <span>
              {a.label}
              <span className="muted small"> {a.hint}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <ConfirmButton
        label="Revogar chave"
        title="Revogar permanentemente esta chave do fornecedor?"
        tone="danger"
        disabled={!valid || !list.data || list.data.items.length >= list.data.limit}
        disabledReason="Informe um SHA-256 válido; o limite cumulativo é de 256 chaves."
        description={<><p><Mono>{fingerprint}</Mono></p><p>Se esta for a última chave confiável, as atualizações automáticas param. A coleta do agente continua. Use uma chave reserva já fixada no agente para novas versões.</p></>}
        typeToConfirm="REVOGAR"
        mfaCode
        reason={{ label: 'Motivo da revogação', minLength: 8, maxLength: 512 }}
        onConfirm={(reason, mfaCode) => vendorRevocationsApi.revoke(fingerprint, reason, mfaCode, acknowledge)}
        onDone={() => {
          notify('success', 'Revogação registrada. A política será assinada e entregue aos agentes compatíveis.');
          setFingerprint('');
          setAcknowledge([]);
          list.reload();
        }}
      />
      <Loadable state={list}>
        {(data) => data.items.length ? (
          <div className="table-wrap"><CardTable className="table table-compact">
            <caption className="sr-only">Chaves do fornecedor revogadas neste tenant</caption>
            <thead><tr><th scope="col">SHA-256</th><th scope="col">Motivo</th><th scope="col">Registrada em</th><th scope="col">Entrega</th></tr></thead>
            <tbody>{data.items.map((row) => (
              <tr key={row.id}>
                <td><Mono>{row.fingerprint}</Mono></td>
                <td>{row.reason}</td>
                <td><Time value={row.created_at} /></td>
                <td>{row.authorized
                  ? 'Autorizada'
                  : <span className="text-danger">Sem autorização: não entregue. Se for anterior à atualização, o operador revisa com <Mono>openedr authorize-vendor-revocations</Mono>; se não, foi gravada fora da API: investigue.</span>}
                </td>
              </tr>
            ))}</tbody>
          </CardTable></div>
        ) : <p className="muted small">Nenhuma chave revogada neste tenant.</p>}
      </Loadable>
    </Card>
  );
}
