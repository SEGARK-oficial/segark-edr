import { Fragment, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';
import { auditApi } from '../../api/endpoints';
import type { AuditEvent, AuditVerify } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Badge, Card, ErrorBox, Field, InlineError, JsonBlock, Loading, Mono, Time, Empty } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, localInputToIso, shortId, plural } from '../../lib/format';
import { DateTimeInput } from '../../components/DateTimeInput';
import { CardTable } from '../../components/CardTable';

const LIMIT = 100;

function VerifyChain() {
  const auth = useAuth();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AuditVerify | null>(null);
  const [error, setError] = useState<unknown>(null);
  const run = async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await auditApi.verify());
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Integridade da trilha">
      <p>
        Cada evento guarda o hash do anterior. A verificação recalcula a cadeia inteira e aponta o primeiro evento
        adulterado, se houver.
      </p>
      <button
        type="button"
        className="btn btn-primary"
        onClick={run}
        disabled={busy || !auth.isPlatformAdmin}
        title={!auth.isPlatformAdmin ? 'A verificação da cadeia é restrita aos administradores da plataforma.' : undefined}
      >
        {busy ? 'Verificando…' : 'Verificar cadeia'}
      </button>
      {!auth.isPlatformAdmin ? (
        <p className="field-hint">A verificação da cadeia é restrita aos administradores da plataforma.</p>
      ) : null}
      {result ? (
        result.ok ? (
          <div className="state state-success" role="status">
            Cadeia íntegra: {plural(result.checked, 'evento verificado', 'eventos verificados')}.
          </div>
        ) : (
          <div className="state state-error" role="alert">
            Cadeia QUEBRADA: o primeiro evento inconsistente é o #{result.first_bad_id ?? '?'} ({formatNumber(result.checked)}{' '}
            verificados). Trate como incidente de segurança.
          </div>
        )
      ) : null}
      <InlineError error={error} />
    </Card>
  );
}

/** What the API records as the outcome of an audited operation, in the operator's words. */
const OUTCOME: Record<string, { text: string; tone: 'danger' | 'warning' }> = {
  denied: { text: 'Negado', tone: 'danger' },
  failure: { text: 'Falhou', tone: 'danger' },
  pending: { text: 'Pendente', tone: 'warning' },
  mfa_pending: { text: 'Aguardando MFA', tone: 'warning' },
};

/** The "Trilha de auditoria" tab (administrators): the tenant's hash-chained trail, newest first. */
export function AuditLog() {
  // A link from elsewhere opens the trail already filtered (e.g. who revealed recovery passwords, from "Criptografia").
  const [params] = useSearchParams();
  const initial = {
    action: params.get('action') || undefined,
    actor_id: params.get('actor_id') || undefined,
    target_id: params.get('target_id') || undefined,
  };
  const [action, setAction] = useState(initial.action ?? '');
  const [applied, setApplied] = useState<{ action?: string; actor_id?: string; target_id?: string; from?: string; to?: string }>(
    Object.fromEntries(Object.entries(initial).filter(([, v]) => v)),
  );
  const [draft, setDraft] = useState({ actor: initial.actor_id ?? '', target: initial.target_id ?? '', from: '', to: '' });
  const [pages, setPages] = useState<AuditEvent[][]>([]);
  const [beforeId, setBeforeId] = useState<number | undefined>(undefined);
  const [open, setOpen] = useState<number | null>(null);

  const page = useAsync(
    async (signal) => {
      const res = await auditApi.list({ limit: LIMIT, ...applied, before_id: beforeId }, signal);
      if (signal.aborted) return res;
      setPages((p) => (beforeId === undefined ? [res.items] : [...p, res.items]));
      return res;
    },
    [applied, beforeId],
  );
  const items = pages.flat();
  const lastPage = pages[pages.length - 1];
  const hasMore = !!lastPage && lastPage.length === LIMIT;

  const apply = (nextAction: string, next: typeof draft) => {
    setPages([]);
    setBeforeId(undefined);
    setApplied({
      action: nextAction.trim() || undefined,
      actor_id: next.actor.trim() || undefined,
      target_id: next.target.trim() || undefined,
      from: localInputToIso(next.from),
      to: localInputToIso(next.to),
    });
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    apply(action, draft);
  };
  // From a row: the filter takes the exact value (nobody types an id or remembers the action code).
  const filterByActor = (id: string) => {
    const next = { ...draft, actor: id };
    setDraft(next);
    apply(action, next);
  };
  const filterByAction = (code: string) => {
    setAction(code);
    apply(code, draft);
  };

  return (
    <>
      <p className="muted">Atividade da organização em ordem de registro, da mais recente para a mais antiga.</p>
      <VerifyChain />
      <Card title="Eventos">
        <form onSubmit={submit} className="filters filters-plain" aria-label="Filtro da auditoria">
          <Field label="Ação (exata)" hint="Ex.: auth.login, action.create, policy.publish, user.update">
            <input value={action} onChange={(e) => setAction(e.target.value)} maxLength={64} />
          </Field>
          <Field label="ID do ator"><input value={draft.actor} maxLength={128} onChange={(e) => setDraft({ ...draft, actor: e.target.value })} /></Field>
          <Field label="ID do objeto"><input value={draft.target} maxLength={128} onChange={(e) => setDraft({ ...draft, target: e.target.value })} /></Field>
          <Field label="De (hora local)"><DateTimeInput value={draft.from} onChange={(from) => setDraft({ ...draft, from })} /></Field>
          <Field label="Até (hora local)"><DateTimeInput value={draft.to} onChange={(to) => setDraft({ ...draft, to })} /></Field>
          <div className="filters-actions">
            <button type="submit" className="btn btn-primary">
              Filtrar
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setAction('');
                setPages([]);
                setBeforeId(undefined);
                setApplied({});
                setDraft({ actor: '', target: '', from: '', to: '' });
              }}
            >
              Limpar
            </button>
          </div>
        </form>
        {page.error && items.length === 0 ? (
          <ErrorBox error={page.error} onRetry={page.reload} />
        ) : items.length === 0 ? (
          page.loading ? (
            <Loading />
          ) : (
            <Empty>Nenhum evento de auditoria.</Empty>
          )
        ) : (
          <>
            <div className="table-wrap">
              <CardTable className="table table-compact">
                <caption className="sr-only">Eventos de auditoria</caption>
                <thead>
                  <tr>
                    <th scope="col">#</th>
                    <th scope="col">Quando</th>
                    <th scope="col">Ação</th>
                    <th scope="col">Ator</th>
                    <th scope="col">Alvo</th>
                    <th scope="col">Resultado</th>
                    <th scope="col">IP</th>
                    <th scope="col">
                      <span className="sr-only">Detalhes</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((ev) => (
                    <Fragment key={ev.id}>
                      <tr>
                        <td className="mono">{ev.id}</td>
                        <td>
                          <Time value={ev.at} />
                        </td>
                        <td className="mono">{ev.action}</td>
                        <td title={ev.actor_id ?? undefined}>
                          {ev.actor_name ?? (
                            <>
                              {ev.actor_type}: <Mono>{shortId(ev.actor_id)}</Mono>
                            </>
                          )}
                        </td>
                        <td>
                          {ev.target_type ? (
                            <>
                              {ev.target_type}: <Mono title={ev.target_id ?? undefined}>{shortId(ev.target_id)}</Mono>
                            </>
                          ) : (
                            '—'
                          )}
                        </td>
                        <td>
                          {ev.outcome === 'success' || !ev.outcome ? (
                            <Badge tone="success">Concluído</Badge>
                          ) : (
                            <Badge tone={OUTCOME[ev.outcome]?.tone ?? 'danger'} title={ev.outcome}>
                              {OUTCOME[ev.outcome]?.text ?? ev.outcome}
                            </Badge>
                          )}
                        </td>
                        <td className="mono">{ev.ip ?? '—'}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-small"
                            aria-expanded={open === ev.id}
                            onClick={() => setOpen(open === ev.id ? null : ev.id)}
                          >
                            {open === ev.id ? 'Ocultar' : 'Detalhes'}
                          </button>
                        </td>
                      </tr>
                      {open === ev.id ? (
                        <tr className="row-details">
                          <td colSpan={8}>
                            {/* The filters take the exact value from the row: nobody types an id or remembers
                                the action code. Here, not in every cell, so the table stays plain text. */}
                            <div className="button-row">
                              <button type="button" className="btn btn-small" onClick={() => filterByAction(ev.action)}>
                                Filtrar por esta ação
                              </button>
                              {ev.actor_id ? (
                                <button type="button" className="btn btn-small" onClick={() => filterByActor(ev.actor_id as string)}>
                                  Filtrar por este ator
                                </button>
                              ) : null}
                            </div>
                            <JsonBlock value={{ detail: ev.detail, hash: ev.hash, actor_id: ev.actor_id, target_id: ev.target_id }} />
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  ))}
                </tbody>
              </CardTable>
            </div>
            {page.error ? <ErrorBox error={page.error} onRetry={page.reload} /> : null}
            <div className="pager">
              <span>{plural(items.length, 'evento carregado', 'eventos carregados')}</span>
              <button
                type="button"
                className="btn btn-small"
                disabled={!hasMore || page.loading}
                onClick={() => setBeforeId(items[items.length - 1]?.id)}
              >
                {page.loading ? 'Carregando…' : 'Carregar mais antigos'}
              </button>
            </div>
          </>
        )}
      </Card>
    </>
  );
}
