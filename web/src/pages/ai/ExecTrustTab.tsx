import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import {
  execTrustApi,
  type ExceptionState,
  type ExceptionView,
  type ExecMatch,
  type LearnedSubject,
  type Overview,
  type Proposal,
} from '../../api/execTrust';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { DeviceRef } from '../../components/DeviceRef';
import { roleHint } from '../../components/RoleGate';
import { Badge, Button, Card, Field, InlineError, Loadable, Mono, Segmented, Select, TextInput, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { aiHref } from '../../lib/routes';
import { AiViews } from './AiPage';
import { LakeDown } from './LakeDown';
import {
  EXCEPTION_STATE_LABEL,
  EXCEPTION_STATE_TONE,
  KIND_LABEL,
  MATCH_LABEL,
  PROFILE_LABEL,
  PROFILE_NOTE,
  PROPOSAL_STATUS_LABEL,
  PROPOSAL_STATUS_TONE,
  PROPOSED_LABEL,
  matchText,
  provenanceLabel,
} from './execTrustLabels';
import './ai.css';

/**
 * Confiança no exec (fase 4B; contrato do agente `docs/contratos/confianca-exec.md`): o perfil proposto pelo
 * aprendizado (diff contra a política vigente, aprovação por outra pessoa e publicação como nova revisão assinada), as
 * exceções temporárias com quatro olhos e validade, e o que cada host preveniu (negou antes de rodar) ou conteve
 * (encerrou depois). A aba e a proposta aberta ficam na URL.
 */

const VIEWS: { value: 'perfil' | 'excecoes' | 'contencao'; label: string }[] = [
  { value: 'perfil', label: 'Perfil proposto' },
  { value: 'excecoes', label: 'Exceções' },
  { value: 'contencao', label: 'Contenção e prevenção' },
];

export function ExecTrustTab() {
  const overview = useAsync((signal) => execTrustApi.overview(signal), []);
  return (
    <>
      <Loadable state={overview} skeleton="card" loadingText="Carregando a política vigente…">
        {(o) => <PolicyLine o={o} />}
      </Loadable>
      <AiViews views={VIEWS} legend="Visão da execução">
        {(view) =>
          view === 'perfil' ? (
            <ProfileTab onPublished={overview.reload} />
          ) : view === 'excecoes' ? (
            <ExceptionsTab limits={overview.data?.limits} onPublished={overview.reload} />
          ) : (
            <EnforcementTab />
          )
        }
      </AiViews>
    </>
  );
}

function PolicyLine({ o }: { o: Overview }) {
  const et = o.policy?.exec_trust ?? null;
  const active = et?.exceptions.filter((x) => !x.expired).length ?? 0;
  return (
    <div className="et-policy-line" role="group" aria-label="Política vigente">
      {o.policy ? (
        <p>
          Revisão <Mono>{o.policy.rev}</Mono> · perfil{' '}
          <strong>{et ? PROFILE_LABEL[et.profile] : 'sem perfil'}</strong>
          {et ? <span className="muted"> ({PROFILE_NOTE[et.profile]})</span> : null} · {plural(active, 'exceção vigente', 'exceções vigentes')}
          {et ? <> · decisão tardia: {et.late === 'contain' ? 'conter' : 'só registrar'}</> : null}
        </p>
      ) : (
        <p>Nenhuma política de controle de aplicativos salva ainda.</p>
      )}
      <p>
        {formatNumber(o.coverage.v3)} de {plural(o.coverage.total, 'host recebe', 'hosts recebem')} o perfil de execução.{' '}
        {o.coverage.reduced ? (
          <Link to={aiHref('coberturaExecucao')}>
            <Badge tone="warning">{plural(o.coverage.reduced, 'host não o aplica', 'hosts não o aplicam')}</Badge>
          </Link>
        ) : null}
        {o.pending.proposals || o.pending.exceptions ? (
          <span>
            {' '}
            · aguardando aprovação: {plural(o.pending.proposals, 'proposta', 'propostas')} e{' '}
            <Link to={aiHref('excecoes', { estado: 'pending' })}>{plural(o.pending.exceptions, 'exceção', 'exceções')}</Link>
          </span>
        ) : null}
      </p>
    </div>
  );
}

// ----------------------------------------------------------------------------- perfil proposto

function ProfileTab({ onPublished }: { onPublished: () => void }) {
  const [params, setParams] = useSearchParams();
  const open = params.get('proposta');
  const proposals = useAsync((signal) => execTrustApi.proposals(signal), []);
  const openWith = (id: string | null) => {
    const next = new URLSearchParams(params);
    if (id) next.set('proposta', id);
    else next.delete('proposta');
    setParams(next, { replace: true });
  };
  const after = (id: string | null) => {
    proposals.reload();
    onPublished();
    openWith(id);
  };
  return (
    <>
      <Card title="Propostas de perfil estrito" subtitle="Nada é aplicado sem aprovação: a proposta aprovada vira uma nova revisão assinada." flush>
        <Loadable state={proposals} skeleton="table">
          {(d) =>
            d.items.length === 0 ? (
              <p className="ai-card-pad muted">Nenhuma proposta ainda. Gere uma a partir do conjunto aprendido abaixo.</p>
            ) : (
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Propostas de perfil estrito, da mais recente</caption>
                  <thead>
                    <tr>
                      <th scope="col">Proposta</th>
                      <th scope="col">Situação</th>
                      <th scope="col" className="num">Regras novas</th>
                      <th scope="col">Proposta por</th>
                      <th scope="col">Decisão</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((p) => (
                      <tr key={p.id} aria-current={p.id === open ? 'true' : undefined}>
                        <td>
                          <button type="button" className="link-button" onClick={() => openWith(p.id)}>
                            Proposta #{p.sequence}
                          </button>
                          <span className="cell-sub">
                            sobre <Mono>{p.base_rev ?? 'nada'}</Mono> → <Mono>{p.new_rev}</Mono>
                          </span>
                        </td>
                        <td>
                          <Badge tone={PROPOSAL_STATUS_TONE[p.status]}>{PROPOSAL_STATUS_LABEL[p.status]}</Badge>
                          {p.stale ? <span className="cell-sub">A política mudou: gere de novo</span> : null}
                        </td>
                        <td className="num">
                          {formatNumber(p.summary.added)}
                          {p.summary.weak ? <span className="cell-sub">{plural(p.summary.weak, 'fraca', 'fracas')}</span> : null}
                        </td>
                        <td>
                          {p.created_by?.name ?? '—'}
                          <span className="cell-sub">
                            <Time value={p.created_at} />
                          </span>
                        </td>
                        <td>
                          {p.decided_by?.name ?? '—'}
                          {p.decided_at ? (
                            <span className="cell-sub">
                              <Time value={p.decided_at} />
                            </span>
                          ) : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
              </div>
            )
          }
        </Loadable>
      </Card>
      {open ? <ProposalDetail id={open} onClose={() => openWith(null)} onDone={after} /> : null}
      <LearnedCard onProposed={(p) => after(p.id)} />
    </>
  );
}

function ProposalDetail({ id, onClose, onDone }: { id: string; onClose: () => void; onDone: (id: string | null) => void }) {
  const auth = useAuth();
  const state = useAsync((signal) => execTrustApi.proposal(id, signal), [id]);
  return (
    <Loadable state={state} skeleton="card" loadingText="Carregando a proposta…">
      {(p) => {
        const diff = p.diff;
        const mine = p.created_by?.id === auth.user?.id;
        const canApprove = auth.can('admin') && !mine && p.status === 'pending' && !p.stale;
        const why = !auth.can('admin')
          ? roleHint('admin', 'para aprovar')
          : mine
            ? 'Quem propôs não aprova: outra pessoa precisa aprovar (quatro olhos).'
            : p.stale
              ? 'A política mudou desde a proposta: gere uma nova.'
              : undefined;
        return (
          <Card
            title={`Proposta #${p.sequence}: ${PROPOSAL_STATUS_LABEL[p.status].toLowerCase()}`}
            subtitle={
              <>
                Revisão vigente <Mono>{p.base_rev ?? 'nenhuma'}</Mono> → nova revisão <Mono>{p.new_rev}</Mono> · resumo{' '}
                <Mono title={p.digest}>{p.digest.slice(0, 12)}…</Mono>
              </>
            }
            actions={
              <Button size="sm" onClick={onClose}>
                Fechar
              </Button>
            }
            flush
          >
            {p.stale ? (
              <p className="state state-warning ai-card-pad" role="note">
                A política mudou depois desta proposta. Ela não pode mais ser aprovada; gere uma nova a partir do conjunto aprendido.
              </p>
            ) : null}
            {diff ? (
              <>
                <ul className="et-diff-facts ai-card-pad">
                  <li>
                    Perfil: <strong>{diff.profile.from ? PROFILE_LABEL[diff.profile.from] : 'sem perfil'}</strong> →{' '}
                    <strong>{PROFILE_LABEL[diff.profile.to]}</strong>. {PROFILE_NOTE.strict}
                  </li>
                  <li>
                    Regras: {formatNumber(diff.rules_before)} → {formatNumber(diff.rules_after)} ({plural(diff.added.length, 'nova', 'novas')}
                    {diff.weak ? `, ${plural(diff.weak, 'fraca por caminho', 'fracas por caminho')}` : ''}).
                  </li>
                  <SkippedFacts diff={diff} />
                </ul>
                {diff.added.length ? (
                  <div className="table-wrap">
                    <CardTable className="table table-dense">
                      <caption className="sr-only">Regras que a proposta acrescenta</caption>
                      <thead>
                        <tr>
                          <th scope="col">Regra nova</th>
                          <th scope="col">Permite</th>
                          <th scope="col">Sujeito</th>
                          <th scope="col" className="num">Hosts</th>
                          <th scope="col" className="num">Execuções</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.added.map((r) => (
                          <tr key={r.id}>
                            <td>
                              <Mono>{r.id}</Mono>
                              {r.weak ? (
                                <span className="cell-sub">
                                  <Badge tone="warning">Fraca</Badge> outra cópia no mesmo caminho também passa
                                </span>
                              ) : null}
                            </td>
                            <td>{matchText(r.match)}</td>
                            <td className="ai-path">
                              {r.label ?? '—'}
                              <span className="cell-sub">{KIND_LABEL[r.kind]}</span>
                            </td>
                            <td className="num">{formatNumber(r.devices)}</td>
                            <td className="num">{formatNumber(r.exec_count)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </CardTable>
                  </div>
                ) : null}
              </>
            ) : null}
            <div className="ai-card-pad button-row">
              {p.status === 'pending' ? (
                <>
                  <ConfirmButton
                    tone="primary"
                    label="Aprovar e publicar…"
                    title="Aprovar o perfil estrito e publicar a nova revisão"
                    confirmLabel="Aprovar e publicar"
                    disabled={!canApprove}
                    disabledReason={why}
                    description={
                      <>
                        <p>
                          A revisão <Mono>{p.new_rev}</Mono> passa a valer em toda a organização com o perfil <strong>estrito</strong>: o que não veio de
                          regra, exceção, base confiável ou instalador confiável é bloqueado.
                        </p>
                        <p>
                          {plural(diff?.added.length ?? 0, 'regra nova', 'regras novas')}
                          {diff?.weak ? `, ${plural(diff.weak, 'fraca', 'fracas')}` : ''}. Ela vai assinada aos hosts cujo agente aplica o perfil; os outros
                          continuam sem ele.
                        </p>
                      </>
                    }
                    reason={{ label: 'Observação (opcional)', maxLength: 500 }}
                    onConfirm={(note) => execTrustApi.approveProposal(p.id, p.digest, note || null)}
                    onDone={() => onDone(p.id)}
                  />
                  <ConfirmButton
                    quietTrigger
                    tone="danger"
                    label="Recusar…"
                    title="Recusar a proposta"
                    confirmLabel="Recusar"
                    disabled={!auth.can('admin') && !mine}
                    disabledReason={`${roleHint('admin')} ou ter feito a proposta.`}
                    description={<p>A proposta é arquivada. A política vigente não muda.</p>}
                    reason={{ label: 'Motivo (opcional)', maxLength: 500 }}
                    onConfirm={(note) => execTrustApi.rejectProposal(p.id, note || null)}
                    onDone={() => onDone(p.id)}
                  />
                </>
              ) : null}
              {why && p.status === 'pending' ? <span className="muted small">{why}</span> : null}
              {p.decision_note ? <span className="small">Observação da decisão: {p.decision_note}</span> : null}
            </div>
          </Card>
        );
      }}
    </Loadable>
  );
}

function SkippedFacts({ diff }: { diff: NonNullable<Proposal['diff']> }) {
  const s = diff.skipped;
  const items = [
    s.trusted.length ? plural(s.trusted.length, 'sujeito já confiável pela procedência', 'sujeitos já confiáveis pela procedência') : null,
    s.covered.length ? plural(s.covered.length, 'já coberto por regra', 'já cobertos por regra') : null,
    s.inline.length ? plural(s.inline.length, 'código em linha sem regra possível', 'códigos em linha sem regra possível') : null,
    s.weak_excluded.length ? plural(s.weak_excluded.length, 'regra fraca deixada de fora', 'regras fracas deixadas de fora') : null,
  ].filter(Boolean);
  return (
    <>
      {items.length ? <li>Fora da proposta: {items.join('; ')}.</li> : null}
      {s.conflict.length ? (
        <li className="state state-warning">
          {plural(s.conflict.length, 'sujeito tem', 'sujeitos têm')} regra explícita de bloqueio (
          {s.conflict.map((c) => c.rule_id).join(', ')}): a proposta não os permite.
        </li>
      ) : null}
    </>
  );
}

function LearnedCard({ onProposed }: { onProposed: (p: Proposal) => void }) {
  const auth = useAuth();
  const learned = useAsync((signal) => execTrustApi.learned({}, signal), []);
  const [weak, setWeak] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const propose = async () => {
    setBusy(true);
    setError(null);
    try {
      onProposed(await execTrustApi.propose({ include_weak: weak }));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card
      title="Conjunto aprendido"
      subtitle="O que rodou nos hosts em aprendizado e a regra que a plataforma propõe para cada item."
      flush
    >
      <Loadable state={learned} skeleton="table">
        {(d) =>
          !d.available ? (
            <div className="ai-card-pad">
              <LakeDown what="o conjunto aprendido" />
            </div>
          ) : d.items.length === 0 ? (
            <p className="ai-card-pad muted">
              Nenhum sujeito aprendido. Ponha o perfil em aprendizado na política e aguarde a coleta dos hosts que o recebem.
            </p>
          ) : (
            <>
              <div className="ai-card-pad et-propose">
                <p className="small">
                  {plural(d.items.length, 'sujeito', 'sujeitos')} em {plural(d.devices.length, 'host', 'hosts')}
                  {d.truncated ? ' (lista truncada)' : ''}.
                  {d.divergent ? (
                    <>
                      {' '}
                      <Badge tone="warning">{plural(d.divergent, 'divergência', 'divergências')}</Badge> entre a proposta do agente e a da plataforma
                      (vale a da plataforma).
                    </>
                  ) : null}
                </p>
                <label className="ai-check">
                  <input type="checkbox" checked={weak} onChange={(e) => setWeak(e.target.checked)} /> Incluir regras fracas (por caminho, sem hash)
                </label>
                {auth.can('analyst') ? (
                  <Button variant="primary" size="sm" onClick={propose} disabled={busy}>
                    {busy ? 'Gerando…' : 'Gerar proposta de perfil estrito'}
                  </Button>
                ) : null}
                {error ? <InlineError error={error} /> : null}
              </div>
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Sujeitos aprendidos, dos que mais seriam bloqueados</caption>
                  <thead>
                    <tr>
                      <th scope="col">Sujeito</th>
                      <th scope="col">Procedência</th>
                      <th scope="col">Proposta</th>
                      <th scope="col" className="num">Hosts</th>
                      <th scope="col" className="num">Seria bloqueado</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((s) => (
                      <LearnedRow key={s.key} s={s} />
                    ))}
                  </tbody>
                </CardTable>
              </div>
            </>
          )
        }
      </Loadable>
    </Card>
  );
}

function LearnedRow({ s }: { s: LearnedSubject }) {
  const p = s.proposal;
  return (
    <tr>
      <td className="ai-path">
        {s.path || <span className="muted">sem arquivo</span>}
        <span className="cell-sub">
          {KIND_LABEL[s.kind]}
          {s.interpreter ? ` por ${s.interpreter}` : ''}
          {s.sha256 ? (
            <>
              {' '}
              · <Mono title={s.sha256}>{s.sha256.slice(0, 12)}…</Mono>
            </>
          ) : (
            ' · sem hash'
          )}
        </span>
      </td>
      <td>{provenanceLabel(s.provenance)}</td>
      <td>
        {p.weak ? <Badge tone="warning">{PROPOSED_LABEL[p.proposed]}</Badge> : PROPOSED_LABEL[p.proposed]}
        {p.rule ? (
          <span className="cell-sub">
            <Mono>{p.rule.id}</Mono>
          </span>
        ) : null}
        {s.divergent ? <span className="cell-sub">O agente propôs: {s.agent_proposed ? PROPOSED_LABEL[s.agent_proposed] : '—'}</span> : null}
      </td>
      <td className="num">{formatNumber(s.devices)}</td>
      <td className="num">
        {formatNumber(s.would_block_count)}
        <span className="cell-sub">de {plural(s.exec_count, 'execução', 'execuções')}</span>
      </td>
    </tr>
  );
}

// ----------------------------------------------------------------------------- exceções

const STATE_FILTERS: { value: 'all' | ExceptionState; label: string }[] = [
  { value: 'all', label: 'Todas' },
  { value: 'pending', label: 'Aguardando' },
  { value: 'active', label: 'Vigentes' },
  { value: 'expired', label: 'Vencidas' },
  { value: 'revoked', label: 'Revogadas' },
];

function ExceptionsTab({ limits, onPublished }: { limits: Overview['limits'] | undefined; onPublished: () => void }) {
  const [params, setParams] = useSearchParams();
  const filter = (STATE_FILTERS.find((f) => f.value === params.get('estado'))?.value ?? 'all') as 'all' | ExceptionState;
  const list = useAsync((signal) => execTrustApi.exceptions(filter === 'all' ? {} : { state: filter }, signal), [filter]);
  const setFilter = (v: 'all' | ExceptionState) => {
    const next = new URLSearchParams(params);
    if (v === 'all') next.delete('estado');
    else next.set('estado', v);
    setParams(next, { replace: true });
  };
  const reload = () => {
    list.reload();
    onPublished();
  };
  return (
    <>
      <RequestException limits={limits} onDone={reload} />
      <Card title="Exceções" subtitle="Cada aprovação publica uma nova revisão com as exceções vigentes; a vencida sai sozinha no agente." flush>
        <div className="ai-card-pad">
          <Segmented
            legend="Situação"
            options={STATE_FILTERS.map((f) => ({
              value: f.value,
              label: f.value === 'all' ? f.label : `${f.label} (${formatNumber(list.data?.counts[f.value] ?? 0)})`,
            }))}
            value={filter}
            onChange={setFilter}
          />
        </div>
        <Loadable state={list} skeleton="table">
          {(d) =>
            d.items.length === 0 ? (
              <p className="ai-card-pad muted">{filter === 'all' ? 'Nenhuma exceção pedida ainda.' : 'Nenhuma exceção nesta situação.'}</p>
            ) : (
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Exceções temporárias, da mais recente</caption>
                  <thead>
                    <tr>
                      <th scope="col">Exceção</th>
                      <th scope="col">Situação e validade</th>
                      <th scope="col">Justificativa</th>
                      <th scope="col">Pedida por</th>
                      <th scope="col">Aprovada por</th>
                      <th scope="col">Ações</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((x) => (
                      <ExceptionRow key={x.id} x={x} onDone={reload} />
                    ))}
                  </tbody>
                </CardTable>
              </div>
            )
          }
        </Loadable>
      </Card>
    </>
  );
}

function ExceptionRow({ x, onDone }: { x: ExceptionView; onDone: () => void }) {
  const auth = useAuth();
  const admin = auth.can('admin');
  const mine = x.requested_by?.id === auth.user?.id;
  const facts = (
    <ul className="ai-confirm-target">
      <li>
        Exceção <Mono>{x.exception_id}</Mono>: {matchText(x.match)}
      </li>
      <li>Escopo: {x.uids?.length ? `UID ${x.uids.join(', ')}` : 'todos os usuários'}</li>
      <li>
        Justificativa: {x.reason}
        {x.ticket ? ` (chamado ${x.ticket})` : ''}
      </li>
      <li>Pedida por {x.requested_by?.name ?? x.requested_by_name}</li>
    </ul>
  );
  return (
    <tr>
      <td>
        <Mono>{x.exception_id}</Mono>
        <span className="cell-sub ai-path">{matchText(x.match)}</span>
        <span className="cell-sub">{x.uids?.length ? `UID ${x.uids.join(', ')}` : 'Todos os usuários'}</span>
      </td>
      <td>
        <Badge tone={EXCEPTION_STATE_TONE[x.state]}>{EXCEPTION_STATE_LABEL[x.state]}</Badge>
        <span className="cell-sub">
          {x.state === 'active' && x.expires_at ? (
            <>
              Vence <Time value={x.expires_at} /> ({plural(x.days_left, 'dia', 'dias')})
            </>
          ) : x.state === 'expired' && x.expires_at ? (
            <>
              Venceu <Time value={x.expires_at} />
            </>
          ) : x.state === 'pending' ? (
            `Validade pedida: ${plural(x.valid_days, 'dia', 'dias')} a partir da aprovação`
          ) : null}
        </span>
        {x.policy_rev ? (
          <span className="cell-sub">
            Na revisão <Mono>{x.policy_rev}</Mono>
            {x.revoked_rev ? (
              <>
                , retirada em <Mono>{x.revoked_rev}</Mono>
              </>
            ) : null}
          </span>
        ) : null}
      </td>
      <td>
        {x.reason}
        {x.ticket ? <span className="cell-sub">Chamado {x.ticket}</span> : null}
      </td>
      <td>
        {x.requested_by?.name ?? x.requested_by_name}
        <span className="cell-sub">
          <Time value={x.created_at} />
        </span>
      </td>
      <td>
        {x.state === 'rejected' || x.state === 'cancelled' ? (
          <span className="muted">—</span>
        ) : (
          (x.decided_by?.name ?? <span className="muted">—</span>)
        )}
        {x.decided_at && x.state !== 'cancelled' ? (
          <span className="cell-sub">
            <Time value={x.decided_at} />
          </span>
        ) : null}
      </td>
      <td>
        <div className="button-row">
          {x.state === 'pending' ? (
            <>
              <ConfirmButton
                small
                tone="primary"
                label="Aprovar…"
                title={`Aprovar a exceção ${x.exception_id}`}
                confirmLabel="Aprovar e publicar"
                disabled={!admin || mine}
                disabledReason={!admin ? roleHint('admin', 'para aprovar') : 'Quem pediu não aprova (quatro olhos).'}
                description={
                  <>
                    {facts}
                    <p>
                      Vale por {plural(x.valid_days, 'dia', 'dias')} a partir de agora e vai numa nova revisão assinada. A exceção só permite: não passa por
                      cima de uma regra explícita de bloqueio.
                    </p>
                  </>
                }
                reason={{ label: 'Observação (opcional)', maxLength: 500 }}
                onConfirm={(note) => execTrustApi.approveException(x.id, note || null)}
                onDone={onDone}
              />
              {admin ? (
                <ConfirmButton
                  small
                  quietTrigger
                  tone="danger"
                  label="Recusar…"
                  title={`Recusar a exceção ${x.exception_id}`}
                  confirmLabel="Recusar"
                  description={facts}
                  reason={{ label: 'Motivo (opcional)', maxLength: 500 }}
                  onConfirm={(note) => execTrustApi.rejectException(x.id, note || null)}
                  onDone={onDone}
                />
              ) : null}
              {mine ? (
                <ConfirmButton
                  small
                  quietTrigger
                  label="Cancelar pedido"
                  title={`Cancelar o pedido ${x.exception_id}`}
                  confirmLabel="Cancelar pedido"
                  description={<p>O pedido é arquivado sem decisão.</p>}
                  onConfirm={() => execTrustApi.cancelException(x.id)}
                  onDone={onDone}
                />
              ) : null}
            </>
          ) : null}
          {x.state === 'active' && admin ? (
            <ConfirmButton
              small
              quietTrigger
              tone="danger"
              label="Revogar…"
              title={`Revogar a exceção ${x.exception_id}`}
              confirmLabel="Revogar e publicar"
              description={
                <>
                  {facts}
                  <p>Uma nova revisão sai sem esta exceção. Revogar restringe: não precisa de segundo operador.</p>
                </>
              }
              reason={{ label: 'Motivo (opcional)', maxLength: 500 }}
              onConfirm={(note) => execTrustApi.revokeException(x.id, note || null)}
              onDone={onDone}
            />
          ) : null}
        </div>
      </td>
    </tr>
  );
}

const SELECTORS: (keyof ExecMatch)[] = ['path', 'sha256', 'script_sha256', 'path_prefix', 'app_id'];
const SELECTOR_HINT: Partial<Record<keyof ExecMatch, string>> = {
  path: 'Caminho absoluto do executável ou do script, por exemplo /home/usuario/bin/relatorio.',
  sha256: '64 caracteres hexadecimais minúsculos.',
  script_sha256: 'SHA-256 do script aberto pelo interpretador (64 hexadecimais).',
  path_prefix: 'Diretório absoluto terminado em /, por exemplo /srv/ops/scripts/.',
  app_id: 'Identificador do aplicativo no catálogo.',
};

function RequestException({ limits, onDone }: { limits: Overview['limits'] | undefined; onDone: () => void }) {
  const auth = useAuth();
  const max = limits?.max_days ?? 90;
  const [selector, setSelector] = useState<keyof ExecMatch>('path');
  const [value, setValue] = useState('');
  const [uids, setUids] = useState('');
  const [reason, setReason] = useState('');
  const [ticket, setTicket] = useState('');
  const [days, setDays] = useState(String(limits?.default_days ?? 30));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<string | null>(null);
  if (!auth.can('analyst')) return null;
  const uidList = uids
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean);
  const uidError = uidList.some((u) => !/^\d{1,10}$/.test(u)) ? 'UIDs numéricos separados por vírgula.' : uidList.length > 64 ? 'Até 64 UIDs.' : null;
  const n = Number(days);
  const daysError = !Number.isInteger(n) || n < 1 || n > max ? `De 1 a ${max} dias.` : null;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (uidError || daysError || !value.trim() || !reason.trim()) return;
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const x = await execTrustApi.requestException({
        match: { [selector]: value.trim() },
        uids: uidList.length ? uidList.map(Number) : null,
        reason: reason.trim(),
        ticket: ticket.trim() || null,
        valid_days: n,
      });
      setDone(`Exceção ${x.exception_id} pedida. Outra pessoa, com papel de administrador, precisa aprová-la.`);
      setValue('');
      setReason('');
      setTicket('');
      setUids('');
      onDone();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Pedir exceção temporária" subtitle={`Permite um sujeito que o perfil ou o padrão bloqueariam. Validade de 1 a ${max} dias; quem pede não aprova.`}>
      <form className="et-form" onSubmit={submit} noValidate>
        <Field label="Seletor" required>
          <Select value={selector} onChange={(e) => setSelector(e.target.value as keyof ExecMatch)}>
            {SELECTORS.map((s) => (
              <option key={s} value={s}>
                {MATCH_LABEL[s]}
              </option>
            ))}
          </Select>
        </Field>
        <Field label={MATCH_LABEL[selector]} hint={SELECTOR_HINT[selector]} required className="et-wide">
          <TextInput value={value} onChange={(e) => setValue(e.target.value)} required autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="UIDs (opcional)" hint="Sem UIDs, vale para todos os usuários do host." error={uidError}>
          <TextInput value={uids} onChange={(e) => setUids(e.target.value)} inputMode="numeric" autoComplete="off" />
        </Field>
        <Field label="Validade em dias" hint={`Padrão ${limits?.default_days ?? 30}, máximo ${max}. Conta a partir da aprovação.`} error={daysError} required>
          <TextInput type="number" min={1} max={max} value={days} onChange={(e) => setDays(e.target.value)} required />
        </Field>
        <Field label="Justificativa" hint="Até 256 caracteres. Vai no documento assinado." required className="et-wide">
          <TextInput value={reason} onChange={(e) => setReason(e.target.value)} maxLength={256} required />
        </Field>
        <Field label="Chamado (opcional)">
          <TextInput value={ticket} onChange={(e) => setTicket(e.target.value)} maxLength={64} autoComplete="off" />
        </Field>
        <div className="et-form-actions">
          <Button type="submit" variant="primary" disabled={busy || !value.trim() || !reason.trim() || !!uidError || !!daysError}>
            {busy ? 'Enviando…' : 'Pedir exceção'}
          </Button>
          {error ? <InlineError error={error} /> : null}
          {done ? (
            <p className="state state-success" role="status">
              {done}
            </p>
          ) : null}
        </div>
      </form>
    </Card>
  );
}

// ----------------------------------------------------------------------------- contenção × prevenção

const PERIODS = [
  { value: '7', label: '7 dias' },
  { value: '30', label: '30 dias' },
  { value: '90', label: '90 dias' },
] as const;

function EnforcementTab() {
  const [params, setParams] = useSearchParams();
  const days = (PERIODS.find((p) => p.value === params.get('dias'))?.value ?? '7') as (typeof PERIODS)[number]['value'];
  const state = useAsync((signal) => execTrustApi.enforcement({ days: Number(days) }, signal), [days]);
  const setDays = (v: string) => {
    const next = new URLSearchParams(params);
    if (v === '7') next.delete('dias');
    else next.set('dias', v);
    setParams(next, { replace: true });
  };
  return (
    <Card
      title="Contenção e prevenção por host"
      subtitle="Prevenção: negado antes de o código rodar. Contenção: o processo rodou e foi encerrado depois. Observação: só registrado."
      flush
    >
      <div className="ai-card-pad">
        <Segmented legend="Período" options={PERIODS.map((p) => ({ value: p.value, label: p.label }))} value={days} onChange={setDays} />
      </div>
      <Loadable state={state} skeleton="table">
        {(d) =>
          !d.available ? (
            <div className="ai-card-pad">
              <LakeDown what="o painel de contenção e prevenção" />
            </div>
          ) : d.items.length === 0 ? (
            <p className="ai-card-pad muted">Nenhum bloqueio, contenção ou observação do controle de aplicativos nos últimos {d.days} dias.</p>
          ) : (
            <>
              {d.totals ? (
                <p className="ai-card-pad">
                  Últimos {d.days} dias: <strong>{plural(d.totals.prevention, 'prevenção', 'prevenções')}</strong>,{' '}
                  <strong>{plural(d.totals.containment, 'contenção', 'contenções')}</strong> e {plural(d.totals.observation, 'observação', 'observações')}.
                  A contenção nunca conta como prevenção: o processo chegou a rodar e pode ter produzido efeito antes do sinal.
                </p>
              ) : null}
              {d.totals?.mismatched ? (
                <p className="state state-warning ai-card-pad" role="note">
                  {plural(d.totals.mismatched, 'evento declara', 'eventos declaram')} uma classe que não bate com o evento (agente fora do contrato). A
                  contagem segue o evento.
                </p>
              ) : null}
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Contenção e prevenção por host no período</caption>
                  <thead>
                    <tr>
                      <th scope="col">Host</th>
                      <th scope="col" className="num">Prevenção</th>
                      <th scope="col" className="num">Contenção</th>
                      <th scope="col" className="num">Observação</th>
                      <th scope="col" className="num">Contenção recusada</th>
                      <th scope="col" className="num">Pelo perfil estrito</th>
                      <th scope="col" className="num">Permitidos por exceção</th>
                      <th scope="col">Último evento</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((h) => (
                      <tr key={h.device_id}>
                        <th scope="row">
                          <DeviceRef deviceId={h.device_id} hostname={h.hostname} />
                        </th>
                        <td className="num">{formatNumber(h.prevention)}</td>
                        <td className="num">{formatNumber(h.containment)}</td>
                        <td className="num">{formatNumber(h.observation)}</td>
                        <td className="num">{formatNumber(h.containment_refused)}</td>
                        <td className="num">{formatNumber(h.strict_profile)}</td>
                        <td className="num">{formatNumber(h.exception_allowed)}</td>
                        <td>
                          <Time value={h.last_event_at} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
              </div>
              <p className="ai-card-pad muted small">
                Contenção recusada: a conferência do processo falhou antes do sinal (saiu, fez outro exec ou o PID é de outro), e o evento ficou como
                observação. Sem permissão do fanotify no kernel, o host só observa ou contém.
              </p>
            </>
          )
        }
      </Loadable>
    </Card>
  );
}
