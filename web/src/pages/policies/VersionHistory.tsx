/** "Histórico de versões": states, who did what, sensitive changes, field diff, rollback and (when the tenant
 * requires it) the second-administrator approval. */
import { useState } from 'react';
import { policiesApi, type PolicyDetail, type PolicyTypeMeta, type PolicyVersion, type UserRef } from '../../api/policies';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Card, Field, Time, VersionStateBadge } from '../../components/ui';
import { shortId, plural } from '../../lib/format';
import { diffContent, formatValue, labelForPath } from './content';

export const SINGLE_ADMIN_TEXT =
  'Um administrador publica as versões. Cada publicação fica na auditoria com quem, quando e o que mudou; para voltar ' +
  'atrás, publique uma versão anterior (“Reverter para esta versão”).';

export const FOUR_EYES_TEXT =
  'Versões com alterações marcadas “Requer aprovação” ficam aguardando ao publicar. Quem aprova precisa ser outro ' +
  'administrador: não pode ser o autor da versão nem quem pediu a publicação, e nenhum dos dois pode ter criado a ' +
  'conta dele (nem ele a deles). Uma versão rejeitada não volta a ser publicada: crie uma nova versão.';

function who(ref: UserRef | null, me: string | undefined): string {
  if (!ref) return '—';
  if (me && ref.id === me) return 'você';
  return ref.username ?? shortId(ref.id);
}

export function VersionHistory({
  policy,
  meta,
  readOnly,
  secondApproval = false,
  onChange,
}: {
  policy: PolicyDetail;
  meta: PolicyTypeMeta | undefined;
  readOnly: boolean;
  /** The tenant requires a second administrator for risky publications. */
  secondApproval?: boolean;
  onChange: () => void;
}) {
  const auth = useAuth();
  const notify = useNotify();
  const me = auth.user?.id;
  const versions = [...policy.versions].sort((a, b) => b.version - a.version);

  const publish = async (v: PolicyVersion) => {
    const res = await policiesApi.publish(policy.id, v.version);
    if (res.approval_required) {
      notify('warning', `A versão ${v.version} tem alterações de risco e está aguardando a aprovação de outro administrador.`);
    } else {
      notify('success', `Versão ${v.version} publicada; ${plural(res.devices_changed, 'dispositivo atualizado', 'dispositivos atualizados')}.`);
    }
  };

  return (
    <div className="stack">
      <Card title="Versões">
        <p className="field-hint">{secondApproval ? FOUR_EYES_TEXT : SINGLE_ADMIN_TEXT}</p>
        <ol className="pol-versions" aria-label="Versões da política">
          {versions.map((v) => {
            const author = !!me && v.created_by?.id === me;
            const publisher = !!me && v.publish_requested_by?.id === me;
            const approveReason = author
              ? 'Você é o autor desta versão: outro administrador precisa aprová-la.'
              : publisher
                ? 'Você pediu a publicação desta versão: outro administrador precisa aprová-la.'
                : undefined;
            return (
              <li key={v.version} className="pol-version" aria-label={`Versão ${v.version}`}>
                <div className="pol-version-head">
                  <strong>v{v.version}</strong> <VersionStateBadge state={v.state} />
                  {policy.published_version === v.version ? <span className="muted small"> (em vigor)</span> : null}
                  <span className="pol-version-note">{v.note}</span>
                </div>
                <dl className="pol-version-meta">
                  <div>
                    <dt>Autor</dt>
                    <dd>
                      {who(v.created_by, me)} · <Time value={v.created_at} />
                    </dd>
                  </div>
                  {v.publish_requested_by ? (
                    <div>
                      <dt>{v.approved_by || v.state === 'pending_approval' || v.state === 'rejected' ? 'Publicação pedida por' : 'Publicada por'}</dt>
                      <dd>
                        {who(v.publish_requested_by, me)} · <Time value={v.publish_requested_at} />
                      </dd>
                    </div>
                  ) : null}
                  {v.approved_by ? (
                    <div>
                      <dt>Aprovada por</dt>
                      <dd>{who(v.approved_by, me)}</dd>
                    </div>
                  ) : null}
                  {v.published_at ? (
                    <div>
                      <dt>Publicada em</dt>
                      <dd>
                        <Time value={v.published_at} />
                      </dd>
                    </div>
                  ) : null}
                  {v.rejected_by ? (
                    <div>
                      <dt>Rejeitada por</dt>
                      <dd>
                        {who(v.rejected_by, me)} · <Time value={v.rejected_at} />
                        {v.reject_reason ? <> · motivo: {v.reject_reason}</> : null}
                      </dd>
                    </div>
                  ) : null}
                </dl>
                {(v.state === 'draft' || v.state === 'pending_approval') && v.risky_changes.length > 0 ? (
                  <div className="pol-risky">
                    <strong>
                      {secondApproval
                        ? 'Alterações que exigem aprovação de outro administrador:'
                        : 'Alterações sensíveis (ficam registradas na auditoria):'}
                    </strong>
                    <ul>
                      {v.risky_changes.map((c) => (
                        <li key={JSON.stringify(c.path)}>
                          {c.label}: {formatValue(c.before)} → {formatValue(c.after)}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {!readOnly ? (
                  <div className="button-row">
                    {v.state === 'draft' || v.state === 'superseded' || (v.state === 'pending_approval' && !secondApproval) ? (
                      <ConfirmButton
                        small
                        tone="primary"
                        label={v.state === 'superseded' ? 'Reverter para esta versão' : 'Publicar'}
                        title={
                          v.state === 'superseded'
                            ? `Reverter para a versão ${v.version}?`
                            : `Publicar a versão ${v.version}?`
                        }
                        description={
                          secondApproval
                            ? 'Sem alterações sensíveis, a versão passa a valer imediatamente para os dispositivos em que esta política se aplica; com alterações sensíveis, fica aguardando a aprovação de outro administrador.'
                            : 'A versão passa a valer imediatamente para os dispositivos em que esta política se aplica. A publicação fica registrada na auditoria.'
                        }
                        confirmLabel={v.state === 'superseded' ? 'Reverter' : 'Publicar'}
                        onConfirm={() => publish(v)}
                        onDone={onChange}
                      />
                    ) : null}
                    {v.state === 'rejected' ? (
                      <span className="muted small">Crie uma nova versão para publicar de novo.</span>
                    ) : null}
                    {v.state === 'pending_approval' && secondApproval ? (
                      <>
                        <ConfirmButton
                          small
                          tone="primary"
                          label="Aprovar"
                          title={`Aprovar e publicar a versão ${v.version}?`}
                          description={FOUR_EYES_TEXT}
                          confirmLabel="Aprovar e publicar"
                          disabled={!!approveReason}
                          disabledReason={approveReason}
                          onConfirm={async () => {
                            const res = await policiesApi.approve(policy.id, v.version);
                            notify('success', `Versão ${v.version} aprovada e publicada; ${plural(res.devices_changed, 'dispositivo atualizado', 'dispositivos atualizados')}.`);
                          }}
                          onDone={onChange}
                        />
                        <ConfirmButton
                          small
                          tone="danger"
                          label="Rejeitar"
                          title={`Rejeitar a versão ${v.version}?`}
                          description="A versão rejeitada não pode ser publicada de novo; o autor precisa criar uma nova versão."
                          reason={{ label: 'Motivo (opcional)', maxLength: 500 }}
                          confirmLabel="Rejeitar"
                          onConfirm={async (reason) => {
                            await policiesApi.reject(policy.id, v.version, reason || undefined);
                            notify('success', `Versão ${v.version} rejeitada.`);
                          }}
                          onDone={onChange}
                        />
                      </>
                    ) : null}
                  </div>
                ) : null}
              </li>
            );
          })}
        </ol>
      </Card>
      {versions.length > 1 ? <VersionDiff versions={versions} meta={meta} published={policy.published_version} /> : null}
    </div>
  );
}

function VersionDiff({
  versions,
  meta,
  published,
}: {
  versions: PolicyVersion[];
  meta: PolicyTypeMeta | undefined;
  published: number | null;
}) {
  const newest = versions[0].version;
  const defaultFrom = published !== null && published !== newest ? published : versions[1].version;
  const [from, setFrom] = useState(defaultFrom);
  const [to, setTo] = useState(newest);
  const a = versions.find((v) => v.version === from);
  const b = versions.find((v) => v.version === to);
  const changes = a && b ? diffContent(a.content, b.content) : [];
  return (
    <Card title="Comparar versões">
      <div className="filters filters-plain">
        <Field label="De">
          <select value={from} onChange={(e) => setFrom(Number(e.target.value))}>
            {versions.map((v) => (
              <option key={v.version} value={v.version}>
                v{v.version}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Para">
          <select value={to} onChange={(e) => setTo(Number(e.target.value))}>
            {versions.map((v) => (
              <option key={v.version} value={v.version}>
                v{v.version}
              </option>
            ))}
          </select>
        </Field>
      </div>
      {changes.length === 0 ? (
        <p className="muted">Sem diferenças entre v{from} e v{to}.</p>
      ) : (
        <div className="table-wrap">
          <table className="table table-compact pol-diff">
            <caption className="sr-only">
              Diferenças entre v{from} e v{to}
            </caption>
            <thead>
              <tr>
                <th scope="col">Configuração</th>
                <th scope="col">v{from}</th>
                <th scope="col">v{to}</th>
              </tr>
            </thead>
            <tbody>
              {changes.map((c) => (
                <tr key={JSON.stringify(c.path)}>
                  <th scope="row">{labelForPath(meta, c.path)}</th>
                  <td className="pol-diff-old">{formatValue(c.before)}</td>
                  <td className="pol-diff-new">{formatValue(c.after)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
