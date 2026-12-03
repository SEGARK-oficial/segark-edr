import { useState, type FormEvent } from 'react';
import { installApi, type AgentRelease } from '../../api/install';
import {
  gateText,
  RING_NOTE_LABEL,
  ringGateText,
  ringsApi,
  type ReleaseRing,
  type ReleaseRings,
  type RingArch,
} from '../../api/updates';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Badge, Card, Field, InlineError, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { plural } from '../../lib/format';

const RING_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

/** Pin a ring (one architecture) to a release, optionally asking for a short downgrade authorisation (contract
 *  §8.8): a reason and a fresh MFA code here, then another platform administrator approves it (audit M1). */
function PinForm({
  ring,
  arch,
  maxHours,
  releases,
  onDone,
}: {
  ring: string;
  arch: RingArch;
  maxHours: number;
  releases: AgentRelease[];
  onDone: (r: ReleaseRings) => void;
}) {
  const notify = useNotify();
  const options = releases.filter((r) => r.arch === arch.arch && !r.withdrawn_at);
  const [releaseId, setReleaseId] = useState(options[0]?.id ?? '');
  const [downgrade, setDowngrade] = useState(false);
  const [hours, setHours] = useState(24);
  const [reason, setReason] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const stepUpOk = !downgrade || (reason.trim().length >= 8 && /^[0-9]{6}$/.test(code));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!releaseId || !stepUpOk) return;
    setBusy(true);
    setError(null);
    try {
      const next = await ringsApi.pin(
        ring,
        arch.arch,
        releaseId,
        downgrade ? { hours, reason: reason.trim(), mfa_code: code } : null,
      );
      const version = options.find((r) => r.id === releaseId)?.version ?? '';
      notify(
        'success',
        `Anel ${ring} (${arch.arch}) fixado em ${version}${
          downgrade ? `; o downgrade (${hours} h) aguarda a aprovação de outro administrador da plataforma` : ''
        }.`,
      );
      onDone(next);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  if (!options.length) return <span className="muted small">sem versões desta arquitetura</span>;
  return (
    <form className="inline-form" onSubmit={submit}>
      <select aria-label={`Versão para fixar o anel ${ring} (${arch.arch})`} value={releaseId} onChange={(e) => setReleaseId(e.target.value)}>
        {options.map((r) => (
          <option key={r.id} value={r.id}>
            {r.version}
          </option>
        ))}
      </select>
      <label className="small">
        <input type="checkbox" checked={downgrade} onChange={(e) => setDowngrade(e.target.checked)} /> autorizar downgrade por
      </label>
      <input
        type="number"
        aria-label="Horas da autorização de downgrade"
        min={1}
        max={maxHours}
        value={hours}
        disabled={!downgrade}
        onChange={(e) => setHours(Math.max(1, Math.min(maxHours, Number(e.target.value) || 1)))}
        style={{ width: '5em' }}
      />
      <span className="small">h</span>
      {downgrade ? (
        <>
          <input
            aria-label="Motivo do downgrade (fica na auditoria)"
            placeholder="motivo (mín. 8 caracteres)"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            minLength={8}
            maxLength={500}
          />
          <input
            aria-label="Código do autenticador (MFA)"
            placeholder="código MFA"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
            style={{ width: '7em' }}
          />
        </>
      ) : null}
      <button type="submit" className="btn btn-small" disabled={busy || !releaseId || !stepUpOk}>
        Fixar
      </button>
      <InlineError error={error} />
    </form>
  );
}

function ArchRow({
  ring,
  index,
  arch,
  data,
  releases,
  onChange,
}: {
  ring: ReleaseRing;
  index: number;
  arch: RingArch;
  data: ReleaseRings;
  releases: AgentRelease[];
  onChange: (r: ReleaseRings) => void;
}) {
  const notify = useNotify();
  const [pinning, setPinning] = useState(false);
  const gate = arch.gate;
  const request = arch.downgrade_request;
  const pendingDowngrade = !arch.downgrade_until && request?.requested_at ? request : null;
  return (
    <tr>
      <td className="mono">{arch.arch}</td>
      <td>
        {arch.release ? <Mono>{arch.release.version}</Mono> : <span className="muted">nenhuma</span>}
        {arch.since ? (
          <div className="cell-sub">
            desde <Time value={arch.since} />
          </div>
        ) : null}
      </td>
      <td>
        {arch.pinned ? <Badge tone="info">Fixado</Badge> : index === 0 ? <span className="small">segue a seleção</span> : null}
        {arch.downgrade_until ? (
          <div className="cell-sub text-warning">
            downgrade autorizado até <Time value={arch.downgrade_until} />
          </div>
        ) : null}
        {pendingDowngrade ? (
          <div className="cell-sub text-warning">
            downgrade de {pendingDowngrade.hours} h aguardando a aprovação de outro administrador
            {pendingDowngrade.reason ? ` (${pendingDowngrade.reason})` : ''}
          </div>
        ) : null}
        {arch.notes.map((n) => (
          <div key={n} className="cell-sub">
            {RING_NOTE_LABEL[n] ?? n}
          </div>
        ))}
        {gate ? <div className={`cell-sub ${gate.passed ? '' : 'text-danger'}`}>{gateText(gate)}</div> : null}
      </td>
      <td>
        <span className="badge-row">
          {gate && !arch.pinned ? (
            <ConfirmButton
              small
              label={gate.passed ? 'Promover' : 'Forçar promoção'}
              tone={gate.passed ? 'default' : 'danger'}
              title={`Levar ${gate.candidate.version} para o anel ${ring.name} (${arch.arch})?`}
              description={
                <p>
                  {gateText(gate)}.{' '}
                  {gate.passed
                    ? 'Os hosts do anel passam a receber esta versão no próximo catálogo.'
                    : 'O portão de saúde não passou: a promoção forçada fica na auditoria com o estado do portão.'}
                </p>
              }
              confirmLabel={gate.passed ? 'Promover' : 'Forçar'}
              reason={gate.passed ? undefined : { label: 'Motivo (fica na auditoria)', minLength: 8, maxLength: 500 }}
              mfaCode={!gate.passed}
              onConfirm={(reason, code) =>
                ringsApi.promote(ring.name, arch.arch, gate.passed ? undefined : { reason, mfa_code: code })
              }
              onDone={(next) => {
                notify('success', `${gate.candidate.version} promovida para o anel ${ring.name}.`);
                onChange(next as ReleaseRings);
              }}
            />
          ) : null}
          {pendingDowngrade ? (
            <ConfirmButton
              small
              tone="danger"
              label="Aprovar downgrade"
              title={`Aprovar o downgrade do anel ${ring.name} (${arch.arch}) para ${arch.release?.version ?? '?'}?`}
              description={
                <p>
                  Por {pendingDowngrade.hours} h a partir de agora, os agentes do anel que entendem a autorização podem
                  instalar esta versão abaixo da que rodam. Quem pediu não pode aprovar; a aprovação fica na auditoria.
                  {pendingDowngrade.reason ? ` Motivo: ${pendingDowngrade.reason}.` : ''}
                </p>
              }
              confirmLabel="Aprovar"
              mfaCode
              onConfirm={(_reason, code) => ringsApi.approveDowngrade(ring.name, arch.arch, code)}
              onDone={(next) => {
                notify('success', `Downgrade do anel ${ring.name} (${arch.arch}) aprovado.`);
                onChange(next as ReleaseRings);
              }}
            />
          ) : null}
          {pendingDowngrade || arch.downgrade_until ? (
            <ConfirmButton
              small
              label={pendingDowngrade ? 'Recusar downgrade' : 'Retirar downgrade'}
              title={`${pendingDowngrade ? 'Recusar' : 'Retirar'} a autorização de downgrade do anel ${ring.name} (${arch.arch})?`}
              description={<p>O anel continua fixado; os agentes deixam de receber a autorização.</p>}
              confirmLabel={pendingDowngrade ? 'Recusar' : 'Retirar'}
              onConfirm={() => ringsApi.cancelDowngrade(ring.name, arch.arch)}
              onDone={(next) => {
                notify('success', `Autorização de downgrade do anel ${ring.name} (${arch.arch}) retirada.`);
                onChange(next as ReleaseRings);
              }}
            />
          ) : null}
          {arch.pinned ? (
            <ConfirmButton
              small
              label="Desafixar"
              title={`Desafixar o anel ${ring.name} (${arch.arch})?`}
              description={
                <p>
                  {index === 0
                    ? 'O anel volta a seguir a seleção de versões.'
                    : 'O anel volta a receber as versões do anel anterior pelo portão de saúde.'}{' '}
                  Uma autorização de downgrade em curso é retirada.
                </p>
              }
              confirmLabel="Desafixar"
              onConfirm={() => ringsApi.unpin(ring.name, arch.arch)}
              onDone={(next) => {
                notify('success', `Anel ${ring.name} (${arch.arch}) desafixado.`);
                onChange(next as ReleaseRings);
              }}
            />
          ) : null}
          <button type="button" className="btn btn-small" onClick={() => setPinning((v) => !v)} aria-expanded={pinning}>
            {pinning ? 'Cancelar' : 'Fixar versão'}
          </button>
        </span>
        {pinning ? (
          <PinForm
            ring={ring.name}
            arch={arch}
            maxHours={data.max_downgrade_hours}
            releases={releases}
            onDone={(next) => {
              setPinning(false);
              onChange(next);
            }}
          />
        ) : null}
      </td>
    </tr>
  );
}

function RingSettings({ ring, onChange }: { ring: ReleaseRing; onChange: (r: ReleaseRings) => void }) {
  const notify = useNotify();
  const [soak, setSoak] = useState(ring.soak_hours);
  const [pct, setPct] = useState(ring.min_healthy_pct);
  const [minHosts, setMinHosts] = useState(ring.min_hosts ?? 1);
  const [auto, setAuto] = useState(ring.auto_progress);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const changed =
    soak !== ring.soak_hours || pct !== ring.min_healthy_pct || minHosts !== (ring.min_hosts ?? 1) || auto !== ring.auto_progress;
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const next = await ringsApi.update(ring.name, {
        soak_hours: soak,
        min_healthy_pct: pct,
        min_hosts: minHosts,
        auto_progress: auto,
      });
      notify('success', `Portão do anel ${ring.name} salvo.`);
      onChange(next);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="inline-form" onSubmit={save}>
      <label className="small">
        Horas em observação{' '}
        <input type="number" min={0} max={8760} value={soak} onChange={(e) => setSoak(Number(e.target.value) || 0)} style={{ width: '5em' }} />
      </label>
      <label className="small">
        % saudáveis{' '}
        <input type="number" min={0} max={100} value={pct} onChange={(e) => setPct(Number(e.target.value) || 0)} style={{ width: '4em' }} />
      </label>
      <label className="small" title="Com menos hosts, a versão não passa ao próximo anel só pelo tempo (0 = sem mínimo).">
        Mín. de hosts{' '}
        <input
          type="number"
          min={0}
          max={100000}
          value={minHosts}
          onChange={(e) => setMinHosts(Math.max(0, Number(e.target.value) || 0))}
          style={{ width: '5em' }}
        />
      </label>
      <label className="small">
        <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} /> promover sozinho para o próximo anel
      </label>
      <button type="submit" className="btn btn-small" disabled={busy || !changed}>
        Salvar portão
      </button>
      <InlineError error={error} />
    </form>
  );
}

function NewRing({ count, onChange }: { count: number; onChange: (r: ReleaseRings) => void }) {
  const notify = useNotify();
  const [name, setName] = useState('');
  const [position, setPosition] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const valid = RING_RE.test(name);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid) return;
    setBusy(true);
    setError(null);
    try {
      const next = await ringsApi.create({ name, position });
      notify('success', `Anel ${name} criado.`);
      setName('');
      onChange(next);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="inline-form" onSubmit={submit}>
      <Field label="Novo anel" hint="minúsculas, dígitos, - e _ (ex.: canary)">
        <input value={name} onChange={(e) => setName(e.target.value.trim())} maxLength={32} />
      </Field>
      <Field label="Posição" hint="0 = recebe primeiro">
        <input
          type="number"
          min={0}
          max={count}
          value={position}
          onChange={(e) => setPosition(Math.max(0, Math.min(count, Number(e.target.value) || 0)))}
          style={{ width: '5em' }}
        />
      </Field>
      <button type="submit" className="btn btn-small" disabled={busy || !valid}>
        Criar anel
      </button>
      <InlineError error={error} />
    </form>
  );
}

/**
 * Release rings (contract §16): the order in which a release reaches the fleet. The first ring follows the release
 * selection; each next ring receives its predecessor's release once the predecessor passed its health gate (hours with
 * the release, share of healthy hosts on it, no rolled-back install), by itself or with "Promover". A ring can be pinned
 * to a release and, with the pin, allowed to downgrade for a few hours (the signed policy carries the authorisation).
 */
export function ReleaseRingsCard() {
  const notify = useNotify();
  const rings = useAsync((signal) => ringsApi.list(signal), []);
  const releases = useAsync((signal) => installApi.releases(signal), []);
  return (
    <Card
      title="Anéis de atualização"
      actions={
        <button type="button" className="btn btn-small" onClick={() => rings.reload()}>
          Atualizar status
        </button>
      }
    >
      <p className="muted small">
        Os anéis valem para a stack inteira (uma stack por empresa): todos os tenants compartilham a mesma ordem e o
        mesmo portão. Cada anel tem o seu catálogo assinado (<Mono>/sus/agent/&lt;arch&gt;/&lt;anel&gt;/catalog.json</Mono>); o anel padrão
        também responde na URL sem anel, a dos agentes anteriores. Uma versão nova entra no primeiro anel e passa ao seguinte
        só depois do portão de saúde do anterior; uma instalação revertida congela a progressão. Downgrade só com a versão
        fixada e a autorização (até {rings.data?.max_downgrade_hours ?? 72} h), pedida com motivo e código MFA e aprovada por
        outro administrador da plataforma; ela vai na política assinada aos agentes que a entendem.
      </p>
      <Loadable skeleton="table" state={rings}>
        {(data) => (
          <>
            {data.items.map((ring, index) => (
              <section key={ring.name} className="stack-tight" aria-label={`Anel ${ring.name}`}>
                <h3 className="h3">
                  {index + 1}. <Mono>{ring.name}</Mono> {ring.is_default ? <Badge tone="success">Padrão</Badge> : null}{' '}
                  <span className="muted small">
                    {plural(ring.devices, 'dispositivo', 'dispositivos')} deste tenant
                    {ring.devices_following !== undefined && ring.devices_following < ring.devices
                      ? ` (${ring.devices - ring.devices_following} com agente antigo, que segue o catálogo padrão)`
                      : ''}{' '}
                    · portão para o próximo: {ringGateText(ring)}
                  </span>
                </h3>
                <div className="table-wrap" role="region" aria-label="Versões no anel" tabIndex={0}>
                  <table className="table table-compact">
                    <caption className="sr-only">Versões do anel {ring.name} por arquitetura</caption>
                    <thead>
                      <tr>
                        <th scope="col">Arquitetura</th>
                        <th scope="col">Versão</th>
                        <th scope="col">Estado</th>
                        <th scope="col">
                          <span className="sr-only">Ações</span>
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {ring.arches.map((a) => (
                        <ArchRow
                          key={a.arch}
                          ring={ring}
                          index={index}
                          arch={a}
                          data={data}
                          releases={releases.data?.items ?? []}
                          onChange={(next) => rings.setData(() => next)}
                        />
                      ))}
                    </tbody>
                  </table>
                </div>
                <RingSettings ring={ring} onChange={(next) => rings.setData(() => next)} />
                <span className="badge-row">
                  {!ring.is_default ? (
                    <ConfirmButton
                      small
                      label="Tornar padrão"
                      title={`Tornar ${ring.name} o anel padrão?`}
                      description={
                        <p>
                          Os dispositivos sem anel próprio nem de grupo passam a este anel, e a URL sem anel (agentes
                          anteriores) passa a servir o catálogo dele.
                        </p>
                      }
                      confirmLabel="Tornar padrão"
                      onConfirm={() => ringsApi.update(ring.name, { is_default: true })}
                      onDone={(next) => {
                        notify('success', `${ring.name} é o anel padrão.`);
                        rings.setData(() => next as ReleaseRings);
                      }}
                    />
                  ) : null}
                  {!ring.is_default ? (
                    <ConfirmButton
                      small
                      tone="danger"
                      label="Apagar anel"
                      title={`Apagar o anel ${ring.name}?`}
                      description={<p>Os dispositivos e grupos dele voltam ao anel padrão; o catálogo dele deixa de ser servido.</p>}
                      confirmLabel="Apagar"
                      onConfirm={() => ringsApi.remove(ring.name)}
                      onDone={(next) => {
                        notify('success', `Anel ${ring.name} apagado.`);
                        rings.setData(() => next as ReleaseRings);
                      }}
                    />
                  ) : null}
                </span>
              </section>
            ))}
            <NewRing count={data.items.length} onChange={(next) => rings.setData(() => next)} />
          </>
        )}
      </Loadable>
    </Card>
  );
}

/** A tenant administrator's groups -> rings (contract §16). A device's own ring wins over its group's. */
export function GroupRingsCard() {
  const notify = useNotify();
  const rings = useAsync((signal) => ringsApi.list(signal), []);
  const [group, setGroup] = useState('');
  const [ring, setRing] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!group.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const next = await ringsApi.setGroup(group.trim(), ring || null);
      notify('success', ring ? `Grupo ${group.trim()} no anel ${ring}.` : `Grupo ${group.trim()} volta ao anel padrão.`);
      rings.setData(() => next);
      setGroup('');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Anéis de atualização por grupo">
      <Loadable state={rings}>
        {(data) => (
          <>
            <p className="muted small">
              A versão do agente chega aos anéis na ordem {data.items.map((r) => r.name).join(' → ')}. Sem anel próprio nem de
              grupo, o dispositivo fica no anel padrão (<Mono>{data.default}</Mono>). Instalações novas de um grupo com anel já
              nascem nele.
            </p>
            {data.groups.length ? (
              <ul className="plain-list">
                {data.groups.map((g) => (
                  <li key={g.group}>
                    <Mono>{g.group}</Mono> → <Mono>{g.ring}</Mono>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted small">Nenhum grupo com anel próprio.</p>
            )}
            <form className="inline-form" onSubmit={save}>
              <Field label="Grupo">
                <input value={group} onChange={(e) => setGroup(e.target.value)} maxLength={128} />
              </Field>
              <Field label="Anel">
                <select value={ring} onChange={(e) => setRing(e.target.value)}>
                  <option value="">padrão ({data.default})</option>
                  {data.items.map((r) => (
                    <option key={r.name} value={r.name}>
                      {r.name}
                    </option>
                  ))}
                </select>
              </Field>
              <button type="submit" className="btn btn-small" disabled={busy || !group.trim()}>
                Salvar
              </button>
              <InlineError error={error} />
            </form>
          </>
        )}
      </Loadable>
    </Card>
  );
}
