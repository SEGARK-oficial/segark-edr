/**
 * Editor da lista `entries` da política "Bloqueio de rede": endereços, redes (CIDR) e domínios que o host não pode
 * acessar. Cada linha guarda as chaves que a console não edita, e a lista pronta (preset) só acrescenta o que ainda
 * não está lá. As regras são as do agente; o servidor confere de novo.
 */
import { Fragment, useId, useState, type FormEvent } from 'react';
import type { FieldMeta, NetworkBlockPreset } from '../../api/policies';
import { Modal } from '../../components/Modal';
import { Badge } from '../../components/ui';
import { fromUnixSeconds, isRec, nextId, toUnixSeconds, type Rec } from './controlContent';
import {
  checkNetworkBlockEntry,
  checkNetworkBlockLimits,
  countEntries,
  entryKind,
  NB_MAX_ADDRESS_ENTRIES,
  NB_MAX_DOMAIN_ENTRIES,
  NB_MAX_REASON,
} from './networkBlockContent';

interface Props {
  field: FieldMeta;
  value: unknown;
  set: (v: unknown) => void;
  disabled: boolean;
}

const DEFAULT_DIRECTIONS = [
  { value: 'in', label: 'Entrada' },
  { value: 'out', label: 'Saída' },
  { value: 'both', label: 'Os dois sentidos' },
];

const KIND_LABEL = { address: 'Endereço', domain: 'Domínio' } as const;

function rows(value: unknown): Rec[] {
  return Array.isArray(value) ? value.map((r) => (isRec(r) ? r : {})) : [];
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v);
}

function RowProblems({ problems }: { problems: string[] }) {
  if (!problems.length) return null;
  return (
    <tr className="pol-row-problems">
      <td colSpan={9}>
        <ul className="inline-error small">
          {problems.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      </td>
    </tr>
  );
}

/** Uma chave do registro; `undefined` a remove (o valor vazio de endereço e domínio fica, para a linha não mudar de tipo). */
function withKeys(rec: Rec, patch: Rec): Rec {
  const out: Rec = { ...rec };
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) delete out[k];
    else out[k] = v;
  }
  return out;
}

export function NetworkBlockEntries({ field, value, set, disabled }: Props) {
  const list = rows(value);
  const maxAddresses = field.max_address_entries ?? NB_MAX_ADDRESS_ENTRIES;
  const maxDomains = field.max_domain_entries ?? NB_MAX_DOMAIN_ENTRIES;
  const maxReason = field.max_reason ?? NB_MAX_REASON;
  const directions = field.directions?.length ? field.directions : DEFAULT_DIRECTIONS;
  const { addresses, domains } = countEntries(list);
  const limitProblems = disabled ? [] : checkNetworkBlockLimits(list, maxAddresses, maxDomains);
  const update = (i: number, patch: Rec) => set(list.map((r, j) => (j === i ? withKeys(r, patch) : r)));
  const presets = field.presets ?? [];
  const [notice, setNotice] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<NetworkBlockPreset | null>(null);

  const applyPreset = (preset: NetworkBlockPreset) => {
    const have = new Set(list.map((r) => str(r.id)));
    const fresh = preset.entries.filter((e) => isRec(e) && !have.has(str(e.id)));
    if (fresh.length) set([...list, ...fresh.map((e) => ({ ...e }))]);
    setNotice(
      fresh.length
        ? `${fresh.length} ${fresh.length === 1 ? 'entrada adicionada' : 'entradas adicionadas'} de "${preset.label}"${
            fresh.length < preset.entries.length ? ` (${preset.entries.length - fresh.length} já estavam na lista)` : ''
          }.`
        : `Nenhuma entrada nova: todas as de "${preset.label}" já estão na lista.`,
    );
    setConfirming(null);
  };

  return (
    <div className="stack-tight">
      {list.length === 0 ? (
        <p className="muted small">Nenhuma entrada: nada é bloqueado por esta lista.</p>
      ) : (
        <div className="table-wrap">
          <table className="table table-compact pol-rules">
            <caption className="sr-only">{field.label}</caption>
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Tipo</th>
                <th scope="col">Endereço ou domínio</th>
                <th scope="col">Sentido</th>
                <th scope="col">Subdomínios</th>
                <th scope="col">Vence em</th>
                <th scope="col">Motivo</th>
                <th scope="col">
                  <span className="sr-only">Ações</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {list.map((rec, i) => {
                const n = i + 1;
                const kind = entryKind(rec);
                const problems = disabled ? [] : checkNetworkBlockEntry(rec, list.slice(0, i));
                return (
                  <Fragment key={i}>
                    <tr>
                      <td>
                        <input
                          aria-label={`ID da entrada ${n}`}
                          className="mono pol-ctl-id"
                          value={str(rec.id)}
                          maxLength={64}
                          disabled={disabled}
                          onChange={(e) => update(i, { id: e.target.value.trim() })}
                        />
                      </td>
                      <td>
                        <Badge tone={kind === 'domain' ? 'info' : 'neutral'}>{KIND_LABEL[kind]}</Badge>
                      </td>
                      <td>
                        <input
                          aria-label={`${kind === 'domain' ? 'Domínio' : 'Endereço ou rede'} da entrada ${n}`}
                          className="mono"
                          value={str(rec[kind])}
                          maxLength={kind === 'domain' ? 253 : 64}
                          disabled={disabled}
                          aria-invalid={problems.length > 0 || undefined}
                          onChange={(e) => update(i, { [kind]: e.target.value.trim() })}
                        />
                      </td>
                      <td>
                        {kind === 'domain' ? (
                          <span title="Domínio só vale no sentido de saída">Saída</span>
                        ) : (
                          <select
                            aria-label={`Sentido da entrada ${n}`}
                            value={str(rec.direction) || 'both'}
                            disabled={disabled}
                            onChange={(e) => update(i, { direction: e.target.value === 'both' ? undefined : e.target.value })}
                          >
                            {directions.map((d) => (
                              <option key={d.value} value={d.value}>
                                {d.label}
                              </option>
                            ))}
                          </select>
                        )}
                      </td>
                      <td>
                        {kind === 'domain' ? (
                          <input
                            type="checkbox"
                            aria-label={`Incluir subdomínios da entrada ${n}`}
                            checked={rec.include_subdomains === true}
                            disabled={disabled}
                            onChange={(e) => update(i, { include_subdomains: e.target.checked ? true : undefined })}
                          />
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td>
                        <input
                          type="datetime-local"
                          aria-label={`Vencimento da entrada ${n}`}
                          value={fromUnixSeconds(rec.expires_at)}
                          disabled={disabled}
                          onChange={(e) => update(i, { expires_at: toUnixSeconds(e.target.value) })}
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Motivo da entrada ${n}`}
                          value={str(rec.reason)}
                          maxLength={maxReason}
                          disabled={disabled}
                          onChange={(e) => update(i, { reason: e.target.value === '' ? undefined : e.target.value })}
                        />
                      </td>
                      <td>
                        {!disabled ? (
                          <button
                            type="button"
                            className="btn btn-small"
                            aria-label={`Remover a entrada ${n}`}
                            onClick={() => set(list.filter((_, j) => j !== i))}
                          >
                            Remover
                          </button>
                        ) : null}
                      </td>
                    </tr>
                    <RowProblems problems={problems} />
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className="small" aria-live="polite">
        {addresses} de {maxAddresses} endereços · {domains} de {maxDomains} domínios.
        {!disabled ? ` ${RULES_HINT}` : null}
      </p>
      {limitProblems.length ? (
        <ul className="inline-error small">
          {limitProblems.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      ) : null}
      {!disabled ? (
        <>
          <AddEntry
            list={list}
            maxReason={maxReason}
            directions={directions}
            full={addresses >= maxAddresses && domains >= maxDomains}
            onAdd={(entry) => {
              setNotice(null);
              set([...list, entry]);
            }}
          />
          {presets.length ? (
            <div className="stack-tight">
              {presets.map((p) => (
                <div key={p.id}>
                  <button type="button" className="btn btn-small" onClick={() => setConfirming(p)}>
                    {p.label}
                  </button>
                  {p.help ? <span className="muted small"> {p.help}</span> : null}
                </div>
              ))}
            </div>
          ) : null}
          {notice ? (
            <p className="small" role="status">
              {notice}
            </p>
          ) : null}
        </>
      ) : null}
      {confirming ? (
        <Modal title={confirming.label} onClose={() => setConfirming(null)}>
          <div className="stack">
            <p>
              Serão adicionadas {confirming.entries.length} entradas (as que já estão na lista, pelo ID, não se repetem).
            </p>
            {confirming.warning ? (
              <div className="state state-warning" role="note">
                {confirming.warning}
              </div>
            ) : null}
            <div className="modal-actions">
              <button type="button" className="btn" onClick={() => setConfirming(null)}>
                Voltar
              </button>
              <button type="button" className="btn btn-primary" onClick={() => applyPreset(confirming)}>
                Adicionar entradas
              </button>
            </div>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}

const RULES_HINT =
  'Endereço ou rede (CIDR): até /8 no IPv4 e /16 no IPv6, sem loopback, link-local, multicast nem reservadas. Domínio: só saída, em minúsculas (punycode se internacional).';

/** Formulário de uma entrada nova: confere antes de entrar na lista. */
function AddEntry({
  list,
  maxReason,
  directions,
  full,
  onAdd,
}: {
  list: Rec[];
  maxReason: number;
  directions: { value: string; label: string }[];
  full: boolean;
  onAdd: (entry: Rec) => void;
}) {
  const uid = useId();
  const [kind, setKind] = useState<'address' | 'domain'>('address');
  const [target, setTarget] = useState('');
  const [id, setId] = useState('');
  const [direction, setDirection] = useState('both');
  const [subdomains, setSubdomains] = useState(false);
  const [expires, setExpires] = useState('');
  const [reason, setReason] = useState('');
  const [problems, setProblems] = useState<string[]>([]);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const entry: Rec = { id: id.trim() || nextId(kind === 'domain' ? 'dominio' : 'rede', list) };
    entry[kind] = target.trim();
    if (kind === 'address' && direction !== 'both') entry.direction = direction;
    if (kind === 'domain') {
      entry.direction = 'out';
      if (subdomains) entry.include_subdomains = true;
    }
    const at = toUnixSeconds(expires);
    if (at !== undefined) entry.expires_at = at;
    if (reason.trim()) entry.reason = reason.trim();
    const found = checkNetworkBlockEntry(entry, list);
    setProblems(found);
    if (found.length) return;
    onAdd(entry);
    setTarget('');
    setId('');
    setDirection('both');
    setSubdomains(false);
    setExpires('');
    setReason('');
  };

  return (
    <form className="stack-tight" onSubmit={submit} aria-label="Adicionar entrada de bloqueio">
      <div className="button-row">
        <label>
          <span className="small">Tipo </span>
          <select
            value={kind}
            onChange={(e) => {
              setKind(e.target.value as 'address' | 'domain');
              setProblems([]);
            }}
          >
            <option value="address">Endereço ou rede</option>
            <option value="domain">Domínio</option>
          </select>
        </label>
        <label>
          <span className="small">{kind === 'domain' ? 'Domínio ' : 'Endereço ou rede (CIDR) '}</span>
          <input
            className="mono"
            value={target}
            placeholder={kind === 'domain' ? 'exemplo.com' : '203.0.113.0/24'}
            onChange={(e) => setTarget(e.target.value)}
            aria-describedby={problems.length ? `${uid}-problems` : undefined}
          />
        </label>
        {kind === 'address' ? (
          <label>
            <span className="small">Sentido </span>
            <select value={direction} onChange={(e) => setDirection(e.target.value)}>
              {directions.map((d) => (
                <option key={d.value} value={d.value}>
                  {d.label}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <label className="check">
            <input type="checkbox" checked={subdomains} onChange={(e) => setSubdomains(e.target.checked)} />
            Incluir subdomínios
          </label>
        )}
        <label>
          <span className="small">ID (opcional) </span>
          <input className="mono pol-ctl-id" value={id} maxLength={64} onChange={(e) => setId(e.target.value)} />
        </label>
        <label>
          <span className="small">Vence em (opcional) </span>
          <input type="datetime-local" value={expires} onChange={(e) => setExpires(e.target.value)} />
        </label>
        <label>
          <span className="small">Motivo (opcional) </span>
          <input value={reason} maxLength={maxReason} onChange={(e) => setReason(e.target.value)} />
        </label>
        <button type="submit" className="btn btn-small" disabled={full}>
          Adicionar entrada
        </button>
      </div>
      {problems.length ? (
        <ul className="inline-error small" id={`${uid}-problems`} role="alert">
          {problems.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      ) : null}
    </form>
  );
}
