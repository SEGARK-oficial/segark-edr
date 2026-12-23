import { useState } from 'react';
import { Link } from 'react-router';
import { conversationsApi, type CaptureExclusion, type CaptureMode, type CaptureView, type ConvSettings } from '../../api/aiConversations';
import { usersApi } from '../../api/endpoints';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Badge, Button, Card, Field, InlineError, KeyValue, Loadable, Mono, Time } from '../../components/ui';
import { useAsync, type AsyncState } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { conversationHref } from '../../lib/routes';
import { CAPTURE_LABEL, SOURCE_LABEL, clientName } from './conversationLabels';
import { LiveAnnouncer } from './LiveAnnouncer';
import './ai.css';
import './conversations.css';

const MODE_TONE: Record<CaptureMode, 'success' | 'warning' | 'neutral'> = { full: 'success', metadata: 'warning', off: 'neutral' };

const CWD_LABEL: Record<CaptureView['section']['cwd'], string> = {
  full: 'caminho inteiro',
  home_relative: 'relativo ao home (~)',
  hash: 'só o hash',
  omit: 'omitido',
};

function exclusionText(x: CaptureExclusion): string {
  const who = [
    x.users?.length ? `usuários ${x.users.join(', ')}` : '',
    x.clients?.length ? `clientes ${x.clients.map(clientName).join(', ')}` : '',
    x.cwd_prefixes?.length ? `diretórios ${x.cwd_prefixes.join(', ')}` : '',
  ].filter(Boolean);
  return who.join('; ');
}

export function PrivacyTab() {
  const { can } = useAuth();
  const admin = can('admin');
  const capture = useAsync((signal) => conversationsApi.capture(signal), []);
  const settings = useAsync((signal) => conversationsApi.settings(signal), []);
  return (
    <>
      <p className="ai-lead">
        Os segredos são mascarados antes de o conteúdo sair do host ou do navegador. Ver o conteúdo exige a permissão própria e uma justificativa; cada leitura fica na trilha de auditoria.
      </p>
      <div className="ai-order-grid">
        <Card title="Política de captura" flush>
          <Loadable state={capture}>
            {(c) => (
              <div className="ai-card-pad">
                <WindowsNote hosts={c.windows_hosts} unsupported={c.unsupported_hosts} />
                <KeyValue
                  items={[
                    ['Organização', <Badge key="m" tone={MODE_TONE[c.section.mode]}>{CAPTURE_LABEL[c.section.mode]}</Badge>],
                    ['Limite por mensagem', `${formatNumber(c.section.max_content_bytes)} bytes`],
                    ['Fontes', c.section.sources?.length ? c.section.sources.map((s) => SOURCE_LABEL[s]).join('; ') : 'todas'],
                    ['Clientes', c.section.clients?.length ? c.section.clients.map(clientName).join(', ') : 'todos'],
                    ['Diretório de trabalho', CWD_LABEL[c.section.cwd]],
                    ['Histórico na ativação', `${formatNumber(c.section.backfill_hours)} h`],
                    ['Revisão', c.rev ? <Mono key="r">{c.rev}</Mono> : 'padrão: a política não define a captura'],
                  ]}
                />
                {c.group_overrides.length || c.section.exclusions.length ? (
                  <ul className="conv-overrides" aria-label="Reduções por grupo e exclusões">
                    {c.group_overrides.map((o) => (
                      <li key={`g-${o.id}`}>
                        grupo {o.group}: <strong>{CAPTURE_LABEL[o.mode]}</strong>
                      </li>
                    ))}
                    {c.section.exclusions.map((x) => (
                      <li key={`x-${x.id}`}>
                        {exclusionText(x)}: <strong>{CAPTURE_LABEL[x.mode]}</strong>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="muted small">Nenhuma redução por grupo e nenhuma exclusão.</p>
                )}
                <p className="muted small">Uma redução só restringe: o efetivo é o mais restritivo entre organização, grupo e exclusões.</p>
              </div>
            )}
          </Loadable>
        </Card>
        <RetentionCard admin={admin} state={settings} />
      </div>
      {admin ? (
        <>
          <GrantsCard />
          <AccessesCard />
          <ErasuresCard />
        </>
      ) : (
        <p className="muted small">Concessões, trilha de acesso e exclusão por titular: só administradores.</p>
      )}
    </>
  );
}

/** O agente antigo no Windows ainda captura sem ler esta política: sem o aviso, a tela prometeria um controle que não há. */
function WindowsNote({ hosts, unsupported }: { hosts: CaptureView['windows_hosts']; unsupported: CaptureView['unsupported_hosts'] }) {
  const named = (unsupported ?? []).filter((h) => h.os === 'windows').slice(0, 5);
  if (!hosts) {
    return <p className="muted small">Vale nos hosts Linux. Não foi medido quantos hosts Windows já seguem esta política.</p>;
  }
  if (!hosts.not_honoring) return null;
  return (
    <p className="state state-warning" role="status">
      {plural(hosts.not_honoring, 'host Windows ainda não segue', 'hosts Windows ainda não seguem')} esta política (de {formatNumber(hosts.total)}): neles a captura
      não muda com o que está aqui.{' '}
      {named.length ? (
        <>
          {named.map((h, i) => (
            <span key={h.device_id}>
              {i ? ', ' : ''}
              <Link to={`/devices/${h.device_id}`}>{h.hostname ?? h.device_id}</Link>
              {h.agent_version ? ` (agente ${h.agent_version})` : ''}
            </span>
          ))}
          {hosts.not_honoring > named.length ? ` e mais ${formatNumber(hosts.not_honoring - named.length)}` : ''}.{' '}
        </>
      ) : null}
      <Link to="/devices?platform=windows">Ver os hosts Windows</Link>
    </p>
  );
}

function RetentionCard({ admin, state }: { admin: boolean; state: AsyncState<ConvSettings> }) {
  const [value, setValue] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState('');
  return (
    <Card title="Retenção" subtitle="Depois do prazo, o conteúdo é apagado." flush>
      <Loadable state={state}>
        {(s) => {
          const current = value ?? String(s.retention_days);
          const n = Number(current);
          const invalid = !Number.isInteger(n) || n < s.min_days || n > s.max_days;
          return (
            <div className="ai-card-pad">
              <LiveAnnouncer text={saved} label="Retenção" />
              {admin ? (
                <form
                  className="conv-inline-form"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (invalid) return;
                    setError(null);
                    try {
                      const r = await conversationsApi.saveSettings(n);
                      state.setData(() => r);
                      setValue(null);
                      setSaved(`Retenção salva: ${r.retention_days} dias.`);
                    } catch (err) {
                      setError(err);
                    }
                  }}
                >
                  <Field label="Dias" error={invalid ? `De ${s.min_days} a ${s.max_days} dias.` : null} hint="Reduzir apaga o que passou do novo prazo; aumentar vale para o que chegar.">
                    <input type="number" inputMode="numeric" min={s.min_days} max={s.max_days} value={current} onChange={(e) => setValue(e.target.value)} />
                  </Field>
                  <Button type="submit" size="sm" disabled={invalid || n === s.retention_days}>
                    Salvar retenção
                  </Button>
                </form>
              ) : (
                <p>{plural(s.retention_days, 'dia', 'dias')}</p>
              )}
              {error ? <InlineError error={error} /> : null}
              <p className="muted small">
                Atualizada <Time value={s.updated_at} fallback="nunca (padrão)" />.
              </p>
            </div>
          );
        }}
      </Loadable>
    </Card>
  );
}

function GrantsCard() {
  const grants = useAsync((signal) => conversationsApi.grants(signal), []);
  const users = useAsync((signal) => usersApi.list({ limit: 200, offset: 0 }, signal), []);
  const [userId, setUserId] = useState('');
  const [reason, setReason] = useState('');
  const [days, setDays] = useState('90');
  const [touched, setTouched] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [said, setSaid] = useState('');
  const reasonError = touched && reason.trim().length < 10 ? 'Escreva pelo menos 10 caracteres.' : null;
  const userError = touched && !userId ? 'Escolha um usuário.' : null;
  return (
    <Card title="Quem pode ver o conteúdo" subtitle="A permissão Ver conteúdo de IA. Nenhum papel a tem por padrão, nem o administrador." flush>
      <div className="ai-card-pad">
        <LiveAnnouncer text={said} label="Concessões" />
        <form
          className="conv-grant-form"
          noValidate
          aria-label="Conceder a permissão Ver conteúdo de IA"
          onSubmit={async (e) => {
            e.preventDefault();
            setTouched(true);
            if (!userId || reason.trim().length < 10) return;
            setError(null);
            try {
              const g = await conversationsApi.grant({ user_id: userId, reason: reason.trim(), days: days ? Number(days) : null });
              grants.setData((cur) => (cur ? { items: [g, ...cur.items] } : cur));
              setReason('');
              setTouched(false);
              setSaid(`Permissão concedida a ${g.user.name ?? g.user.username}.`);
            } catch (err) {
              setError(err);
            }
          }}
        >
          <Field label="Usuário" required error={userError}>
            <select value={userId} onChange={(e) => setUserId(e.target.value)} required>
              <option value="">Escolha…</option>
              {(users.data?.items ?? []).map((u) => (
                <option key={u.id} value={u.id}>
                  {u.full_name ? `${u.full_name} (${u.username})` : u.username}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Motivo" required error={reasonError}>
            <input type="text" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required />
          </Field>
          <Field label="Validade">
            <select value={days} onChange={(e) => setDays(e.target.value)}>
              <option value="30">30 dias</option>
              <option value="90">90 dias</option>
              <option value="365">365 dias</option>
              <option value="">Sem validade</option>
            </select>
          </Field>
          <Button type="submit" size="sm" variant="primary">
            Conceder
          </Button>
        </form>
        {error ? <InlineError error={error} /> : null}
      </div>
      <Loadable state={grants} isEmpty={(d) => d.items.length === 0} empty="Ninguém tem a permissão: o conteúdo não sai da API.">
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-dense">
              <caption className="sr-only">Concessões da permissão Ver conteúdo de IA</caption>
              <thead>
                <tr>
                  <th scope="col">Usuário</th>
                  <th scope="col">Motivo</th>
                  <th scope="col">Validade</th>
                  <th scope="col">Estado</th>
                  <th scope="col">
                    <span className="sr-only">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((g) => (
                  <tr key={g.id}>
                    <td className="cell-stack">
                      {g.user.name ?? g.user.username}
                      <div className="cell-sub">
                        por {g.granted_by?.name ?? 'conta removida'} em <Time value={g.granted_at} />
                      </div>
                    </td>
                    <td>{g.reason}</td>
                    <td>
                      <Time value={g.expires_at} fallback="sem validade" />
                    </td>
                    <td>
                      <Badge tone={g.state === 'active' ? 'success' : 'neutral'}>{g.state === 'active' ? 'Ativa' : g.state === 'expired' ? 'Vencida' : 'Revogada'}</Badge>
                    </td>
                    <td>
                      {g.state === 'active' ? (
                        <ConfirmButton
                          label="Revogar"
                          small
                          quietTrigger
                          tone="danger"
                          triggerLabel={`Revogar a permissão de ${g.user.name ?? g.user.username}`}
                          title="Revogar a permissão Ver conteúdo de IA"
                          description={`${g.user.name ?? g.user.username} deixa de ver o conteúdo das conversas na hora; os acessos já registrados ficam na trilha.`}
                          confirmLabel="Revogar"
                          onConfirm={() => conversationsApi.revokeGrant(g.id)}
                          onDone={(r) => {
                            grants.setData((cur) => (cur ? { items: cur.items.map((x) => (x.id === g.id ? (r as typeof g) : x)) } : cur));
                            setSaid(`Permissão de ${g.user.name ?? g.user.username} revogada.`);
                          }}
                        />
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
    </Card>
  );
}

const SCOPE_LABEL = { session: 'Abriu a sessão', search: 'Buscou no conteúdo', export: 'Exportou com conteúdo' } as const;

function AccessesCard() {
  const state = useAsync((signal) => conversationsApi.accesses(signal), []);
  return (
    <Card title="Quem viu o conteúdo" subtitle="Cada abertura, busca e exportação com conteúdo, com a justificativa. Também na trilha de auditoria encadeada." flush>
      <Loadable state={state} isEmpty={(d) => d.items.length === 0} empty="Ninguém abriu conteúdo ainda.">
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-dense">
              <caption className="sr-only">Acessos ao conteúdo das conversas, do mais recente</caption>
              <thead>
                <tr>
                  <th scope="col">Quando</th>
                  <th scope="col">Quem</th>
                  <th scope="col">O quê</th>
                  <th scope="col">Justificativa</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <Time value={a.created_at} />
                    </td>
                    <td>{a.user?.name ?? 'conta removida'}</td>
                    <td className="cell-stack">
                      {SCOPE_LABEL[a.scope]}
                      {a.session_key ? (
                        <div className="cell-sub">
                          <Link to={conversationHref(a.session_key)}>
                            sessão <Mono>{a.session_key.slice(0, 8)}</Mono>
                          </Link>
                        </div>
                      ) : null}
                      {a.query ? <div className="cell-sub">termo “{a.query}”</div> : null}
                    </td>
                    <td>{a.justification}</td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
    </Card>
  );
}

function ErasuresCard() {
  const state = useAsync((signal) => conversationsApi.erasures(signal), []);
  const [subject, setSubject] = useState('');
  const [said, setSaid] = useState('');
  const subjectOk = /^[^\s]{2,254}$/.test(subject.trim());
  return (
    <Card title="Exclusão por titular" subtitle="Apaga do armazenamento de conteúdo todas as conversas de um usuário do SO ou de uma conta. Para o futuro, ponha o usuário em Desligada na política." flush>
      <div className="ai-card-pad conv-inline-form">
        <LiveAnnouncer text={said} label="Exclusão por titular" />
        <Field label="Titular (usuário do SO ou e-mail da conta)" hint="Exatamente como aparece na coluna Usuário das sessões.">
          <input type="text" value={subject} onChange={(e) => setSubject(e.target.value)} maxLength={254} autoComplete="off" />
        </Field>
        <ConfirmButton
          label="Excluir conversas do titular…"
          tone="danger"
          disabled={!subjectOk}
          disabledReason="Escreva o titular primeiro."
          title={`Excluir todas as conversas de ${subject.trim() || 'titular'}`}
          description="A exclusão é definitiva e não tem volta. Ela vale para o conteúdo e os metadados das conversas; a trilha de auditoria guarda o pedido."
          confirmLabel="Excluir"
          reason={{ label: 'Motivo (protocolo do pedido do titular)', minLength: 10, maxLength: 500 }}
          typeToConfirm={subject.trim() || undefined}
          onConfirm={(reason) => conversationsApi.erase(subject.trim(), reason)}
          onDone={(r) => {
            state.setData((cur) => (cur ? { items: [r as never, ...cur.items] } : cur));
            setSaid(`Exclusão de ${subject.trim()} pedida.`);
            setSubject('');
          }}
        />
      </div>
      <Loadable state={state} isEmpty={(d) => d.items.length === 0} empty="Nenhuma exclusão pedida.">
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-dense">
              <caption className="sr-only">Exclusões por titular</caption>
              <thead>
                <tr>
                  <th scope="col">Titular</th>
                  <th scope="col">Motivo</th>
                  <th scope="col">Pedida</th>
                  <th scope="col">Estado</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((e) => (
                  <tr key={e.id}>
                    <td>
                      <Mono>{e.subject}</Mono>
                    </td>
                    <td>{e.reason}</td>
                    <td className="cell-stack">
                      <Time value={e.requested_at} />
                      <div className="cell-sub">por {e.requested_by?.name ?? 'conta removida'}</div>
                    </td>
                    <td className="cell-stack">
                      <Badge tone={e.state === 'done' ? 'success' : e.state === 'failed' ? 'danger' : 'pending'}>
                        {e.state === 'done' ? 'Concluída' : e.state === 'failed' ? 'Falhou' : 'Pendente'}
                      </Badge>
                      {e.executed_at ? (
                        <div className="cell-sub">
                          <Time value={e.executed_at} />
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
    </Card>
  );
}
