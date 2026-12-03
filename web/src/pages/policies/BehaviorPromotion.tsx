/** "Promoção a alerta": the human review of the shadow measurement (`sombra.json`). The platform generates it
 * from its own shadow observations ("Gerar proposta a partir da sombra", the same computation as the agent
 * repository's `medir.py`), or the administrator imports the file `medir.py` wrote. Either way the proposal is
 * validated by the server, each proposed rule shows its evidence next to what the platform knows, the
 * administrator ticks the rules to accept (a reason for each one left out), sees the new version's diff and only
 * then creates it (confirmed); publishing is a second, confirmed step. */
import { useState, type ChangeEvent } from 'react';
import {
  behaviorPolicyApi,
  type PromotionPreview,
  type PromotionResult,
  type PromotionRule,
  type RuleOverride,
} from '../../api/behaviorPolicy';
import { policiesApi, type PolicyDetail } from '../../api/policies';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Badge, Card, Field, InlineError, Mono } from '../../components/ui';
import { formatNumber, plural } from '../../lib/format';

const MIN_REASON = 3;
const DEFAULT_DAYS = 7;
const MAX_DAYS = 90;

async function readAll(files: FileList | null): Promise<string[]> {
  return Promise.all(Array.from(files ?? []).map((f) => f.text()));
}

function override(o: RuleOverride | null | undefined): string {
  if (!o) return 'modo do motor (sem ajuste)';
  const mode = o.mode === 'alert' ? 'alerta' : o.mode === 'shadow' ? 'sombra' : 'desligada';
  return `${mode} na v${o.version}${o.response?.length ? ` · resposta: ${o.response.join(', ')}` : ''}`;
}

function rate(value: number | null): string {
  return value === null ? '—' : value.toLocaleString('pt-BR', { maximumFractionDigits: 4 });
}

function lab(rule: PromotionRule): string {
  const l = rule.laboratory;
  return l ? `${l.detectados}/${l.executados} detectados` : 'sem teste';
}

function review(rule: PromotionRule): string {
  const r = rule.review;
  return r ? `v${r.versao} por ${r.revisor}${r.data ? ` em ${r.data}` : ''}` : '—';
}

function versionCell(rule: PromotionRule): string {
  const seen = rule.platform_version;
  return `v${rule.version} · frota: ${seen === null ? 'sem observação' : `v${seen}`}`;
}

export function BehaviorPromotion({
  policy,
  readOnly,
  secondApproval,
  onChange,
}: {
  policy: PolicyDetail;
  readOnly: boolean;
  secondApproval: boolean;
  onChange: () => void;
}) {
  const notify = useNotify();
  const [text, setText] = useState('');
  const [fileName, setFileName] = useState<string | null>(null);
  const [preview, setPreview] = useState<PromotionPreview | null>(null);
  const [accepted, setAccepted] = useState<Set<string>>(new Set());
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [diff, setDiff] = useState<PromotionPreview | null>(null);
  const [note, setNote] = useState('');
  const [created, setCreated] = useState<PromotionResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [platform, setPlatform] = useState<'linux' | 'windows'>('linux');
  const [daysText, setDaysText] = useState(String(DEFAULT_DAYS));
  const [labTexts, setLabTexts] = useState<string[]>([]);
  const [labNames, setLabNames] = useState<string[]>([]);
  const [reviewsText, setReviewsText] = useState<string | null>(null);
  const [reviewsName, setReviewsName] = useState<string | null>(null);

  const days = Number(daysText);
  const daysOk = Number.isInteger(days) && days >= 1 && days <= MAX_DAYS;

  const reset = () => {
    setPreview(null);
    setDiff(null);
    setAccepted(new Set());
    setReasons({});
    setCreated(null);
    setError(null);
  };

  const pick = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    reset();
    setText(await file.text());
    setFileName(file.name);
  };

  const pickLab = async (e: ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    setLabTexts(await readAll(files));
    setLabNames(Array.from(files ?? []).map((f) => f.name));
  };

  const pickReviews = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    setReviewsText(file ? await file.text() : null);
    setReviewsName(file?.name ?? null);
  };

  const previewReport = async (report: string) => {
    try {
      const view = await behaviorPolicyApi.previewPromotion(policy.id, { report, accepted: [] });
      setPreview(view);
      setAccepted(new Set(view.rules.filter((r) => r.acceptable).map((r) => r.id)));
      setNote(`Promoção a alerta pela medição da sombra (${view.window.desde.slice(0, 10)} a ${view.window.ate.slice(0, 10)})`);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  // The platform measures the shadow itself; the report then goes through the same validation as a file.
  const generate = async () => {
    setBusy(true);
    reset();
    try {
      const gen = await behaviorPolicyApi.generatePromotion(policy.id, {
        platform,
        days,
        laboratory: labTexts,
        ...(reviewsText !== null ? { reviews: reviewsText } : {}),
      });
      setText(gen.report);
      setFileName(null);
      await previewReport(gen.report);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  const validate = async () => {
    setBusy(true);
    reset();
    await previewReport(text);
  };


  const toggle = (id: string) => {
    setDiff(null);
    setAccepted((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const proposed = preview?.rules.filter((r) => r.proposed) ?? [];
  const others = preview?.rules.filter((r) => !r.proposed) ?? [];
  const leftOut = proposed.filter((r) => r.acceptable && !accepted.has(r.id));
  const reasonsOk = leftOut.every((r) => (reasons[r.id] ?? '').trim().length >= MIN_REASON);
  const selection = [...accepted].sort();
  const diffCurrent = !!diff && diff.accepted.join(',') === selection.join(',');

  const showDiff = async () => {
    setBusy(true);
    setError(null);
    try {
      setDiff(await behaviorPolicyApi.previewPromotion(policy.id, { report: text, accepted: selection }));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const create = async () => {
    if (!diff) return;
    const res = await behaviorPolicyApi.applyPromotion(policy.id, {
      report: text,
      sha256: diff.sha256,
      base_version: diff.base_version,
      accepted: selection,
      refusals: Object.fromEntries(leftOut.map((r) => [r.id, (reasons[r.id] ?? '').trim()])),
      note: note.trim(),
      confirm: true,
    });
    setCreated(res);
    notify('success', `Versão ${res.version} criada (rascunho). Confira e publique no passo 2.`);
    onChange();
  };

  const publish = async () => {
    if (!created) return;
    const res = await policiesApi.publish(policy.id, created.version);
    if (res.approval_required) {
      notify('warning', `A versão ${created.version} está aguardando a aprovação de outro administrador (Histórico de versões).`);
    } else {
      notify('success', `Versão ${created.version} publicada; ${plural(res.devices_changed, 'dispositivo atualizado', 'dispositivos atualizados')}.`);
    }
    setCreated(null);
    reset();
    setText('');
    setFileName(null);
    onChange();
  };

  return (
    <div className="stack">
      <Card
        title="Promoção de regras a alerta"
        subtitle="Revisão humana da medição da sombra: nada é aplicado sem a sua confirmação, e publicar é um passo à parte."
      >
        <p className="field-hint">
          A plataforma mede a sombra desta política (as observações dos dispositivos dela, a saúde do motor em cada
          host e os critérios conservadores de promoção) e gera a proposta; ou importe o <Mono>sombra.json</Mono> que o{' '}
          <Mono>medir.py</Mono> grava. A promoção grava só <Mono>{'rules.<id> = {mode: "alert", version: N}'}</Mono>{' '}
          para as regras que você aceitar: o modo do motor e as regras desligadas desta política não mudam. Uma regra
          em alerta abre detecção no console; nada é feito no host (a resposta automática é outra tela).
        </p>
        {readOnly ? (
          <p className="state state-info" role="status">
            Só administradores geram ou importam propostas e criam versões.
          </p>
        ) : (
          <div className="stack">
            <section className="stack" aria-label="Revisar regras em observação">
              <h3>Revisar regras em observação</h3>
              <p className="muted small">
                Mede as regras que rodam em sombra (observam sem alertar) na frota e propõe quais podem passar a alertar.
              </p>
              <div className="grid grid-3">
                <Field label="Plataforma medida">
                  <select value={platform} onChange={(e) => setPlatform(e.target.value as 'linux' | 'windows')}>
                    <option value="linux">Linux</option>
                    <option value="windows">Windows</option>
                  </select>
                </Field>
                <Field label={`Janela (dias, 1–${MAX_DAYS})`} hint="Dias inteiros em UTC, até hoje 00:00.">
                  <input
                    type="number"
                    min={1}
                    max={MAX_DAYS}
                    value={daysText}
                    onChange={(e) => setDaysText(e.target.value)}
                  />
                </Field>
              </div>
              <div className="grid grid-3">
                <Field
                  label="Resultados do laboratório (opcional)"
                  hint={labNames.length ? `Lidos: ${labNames.join(', ')}` : 'resultados.json do laboratório do ART; um ou mais.'}
                >
                  <input type="file" accept="application/json,.json" multiple onChange={pickLab} />
                </Field>
                <Field
                  label="Revisões das regras experimentais (opcional)"
                  hint={reviewsName ? `Lido: ${reviewsName}` : 'revisadas.json: revisor e versão de cada regra revisada.'}
                >
                  <input type="file" accept="application/json,.json" onChange={pickReviews} />
                </Field>
              </div>
              <p className="muted small">
                Os critérios exigem, para propor uma regra, a detecção no laboratório e a revisão humana da regra
                experimental. Sem esses arquivos a medição sai mesmo assim e cada regra diz por que fica em sombra.
              </p>
              <div className="button-row">
                <button type="button" className="btn btn-primary" disabled={busy || !daysOk} onClick={generate}>
                  Gerar proposta
                </button>
              </div>
            </section>
            <h3>Ou importe o sombra.json do medir.py</h3>
            <Field label="Arquivo sombra.json" hint={fileName ? `Lido: ${fileName}` : 'Ou cole o conteúdo abaixo.'}>
              <input type="file" accept="application/json,.json" onChange={pick} />
            </Field>
            <Field label="Conteúdo do sombra.json">
              <textarea
                className="mono"
                rows={6}
                value={text}
                onChange={(e) => {
                  setText(e.target.value);
                  setFileName(null);
                  reset();
                }}
                spellCheck={false}
              />
            </Field>
            <div className="button-row">
              <button type="button" className="btn" disabled={busy || !text.trim()} onClick={validate}>
                Validar proposta
              </button>
            </div>
          </div>
        )}
        <InlineError error={error} />
      </Card>

      {preview ? (
        <Card title="Evidência por regra" subtitle={`Proposta SHA-256 ${preview.sha256}`}>
          <dl className="pol-version-meta">
            <div>
              <dt>Origem</dt>
              <dd>{preview.origin === 'plataforma' ? 'gerada pela plataforma' : 'sombra.json importado'}</dd>
            </div>
            <div>
              <dt>Plataforma medida</dt>
              <dd>{preview.platform === 'windows' ? 'Windows' : 'Linux'}</dd>
            </div>
            <div>
              <dt>Janela</dt>
              <dd>
                {preview.window.desde.slice(0, 10)} a {preview.window.ate.slice(0, 10)} ({formatNumber(preview.window.dias)} dias)
              </dd>
            </div>
            <div>
              <dt>Hosts saudáveis em sombra</dt>
              <dd>
                {formatNumber(preview.hosts.saudaveis_em_sombra)} de {formatNumber(preview.hosts.selecionados)} (
                {formatNumber(preview.hosts.host_dias)} host-dias)
              </dd>
            </div>
            <div>
              <dt>Pacote medido</dt>
              <dd>
                <Mono>{preview.reference_pack ?? '—'}</Mono>
              </dd>
            </div>
            <div>
              <dt>Parte da versão</dt>
              <dd>{preview.base_version ? `v${preview.base_version} (em vigor)` : 'política base (sem versão publicada)'}</dd>
            </div>
          </dl>
          {preview.global_blockers.map((b) => (
            <p key={b} className="state state-error" role="alert">
              {b}
            </p>
          ))}
          {preview.warnings.map((w) => (
            <p key={w} className="state state-warning" role="status">
              {w}
            </p>
          ))}
          {proposed.length === 0 ? (
            <p className="state state-info">A medição não propõe nenhuma regra.</p>
          ) : (
            <div className="table-wrap">
              <table className="table table-dense" aria-label="Regras propostas">
                <thead>
                  <tr>
                    <th>Aceitar</th>
                    <th>Regra</th>
                    <th>Versão</th>
                    <th>Observações</th>
                    <th>Hosts distintos</th>
                    <th title="Observações da regra em modo sombra por host e por dia, na janela medida. É volume bruto, não taxa de falso positivo: essa só existe depois de as observações serem adjudicadas.">
                      Observações por host-dia
                    </th>
                    <th>Laboratório</th>
                    <th>Revisão</th>
                    <th>Plataforma</th>
                  </tr>
                </thead>
                <tbody>
                  {proposed.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`Aceitar ${r.id} v${r.version}`}
                          checked={accepted.has(r.id)}
                          disabled={readOnly || !r.acceptable}
                          onChange={() => toggle(r.id)}
                        />
                      </td>
                      <td>
                        <Mono>{r.id}</Mono> {r.title}
                        <div className="muted small">
                          {r.status} · gravidade {r.severity} · confiança {r.confidence}
                          {r.techniques.length ? ` · ${r.techniques.join(', ')}` : ''}
                        </div>
                      </td>
                      <td>{versionCell(r)}</td>
                      <td>{formatNumber(r.observations)}</td>
                      <td>{formatNumber(r.distinct_hosts)}</td>
                      <td>{rate(r.obs_per_host_day)}</td>
                      <td>{lab(r)}</td>
                      <td>{review(r)}</td>
                      <td>
                        {r.blockers.length ? (
                          <>
                            <Badge tone="danger">bloqueada</Badge>
                            <ul className="small">
                              {r.blockers.map((b) => (
                                <li key={b}>{b}</li>
                              ))}
                            </ul>
                          </>
                        ) : (
                          <Badge tone="success">pode promover</Badge>
                        )}
                        {r.notes.length ? (
                          <ul className="small muted">
                            {r.notes.map((n) => (
                              <li key={n}>{n}</li>
                            ))}
                          </ul>
                        ) : null}
                        {r.acceptable && !accepted.has(r.id) && !readOnly ? (
                          <Field label={`Motivo da recusa de ${r.id}`} hint={`Mínimo de ${MIN_REASON} caracteres; vai para a auditoria.`}>
                            <input
                              value={reasons[r.id] ?? ''}
                              maxLength={500}
                              onChange={(e) => setReasons({ ...reasons, [r.id]: e.target.value })}
                            />
                          </Field>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {others.length ? (
            <details>
              <summary>
                {plural(others.length, 'regra fica', 'regras ficam')} em sombra pela medição (com o motivo)
              </summary>
              <ul aria-label="Regras que ficam em sombra">
                {others.map((r) => (
                  <li key={r.id}>
                    <Mono>{r.id}</Mono> v{r.version} · {formatNumber(r.observations)} observações em{' '}
                    {plural(r.distinct_hosts, 'host', 'hosts')}: {r.refusal_reasons.join('; ') || '—'}
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
          {!readOnly && proposed.length ? (
            <div className="button-row">
              <button
                type="button"
                className="btn"
                disabled={busy || selection.length === 0}
                onClick={showDiff}
              >
                Ver a diferença da nova versão
              </button>
              {selection.length === 0 ? <span className="muted small">Marque ao menos uma regra.</span> : null}
            </div>
          ) : null}
        </Card>
      ) : null}

      {diff && diffCurrent && !created ? (
        <Card title="Passo 1: criar a nova versão" subtitle={`Parte da v${diff.base_version ?? '— (base)'}; vira a v${(diff.latest_version ?? 0) + 1}, em rascunho.`}>
          <div className="table-wrap">
            <table className="table table-dense" aria-label="Diferença da nova versão">
              <thead>
                <tr>
                  <th>Regra</th>
                  <th>Antes</th>
                  <th>Depois</th>
                </tr>
              </thead>
              <tbody>
                {diff.diff.map((d) => (
                  <tr key={d.rule}>
                    <td>
                      <Mono>{d.rule}</Mono>
                    </td>
                    <td>{override(d.before)}</td>
                    <td>{override(d.after)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {diff.risky_changes.length ? (
            <div className="pol-risky">
              <strong>Alterações sensíveis:</strong>
              <ul>
                {diff.risky_changes.map((c) => (
                  <li key={c.path.join('.')}>{c.label}</li>
                ))}
              </ul>
            </div>
          ) : null}
          {leftOut.length ? (
            <p className="muted small">
              Recusadas por você: {leftOut.map((r) => r.id).join(', ')} (o motivo vai para a auditoria).
            </p>
          ) : null}
          <Field label="Nota da versão">
            <input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
          </Field>
          <div className="button-row">
            <ConfirmButton
              tone="primary"
              label="Criar a nova versão"
              disabled={!reasonsOk || !note.trim()}
              disabledReason={!reasonsOk ? 'Escreva o motivo de cada regra proposta que ficou de fora.' : 'Escreva a nota da versão.'}
              title={`Criar a v${(diff.latest_version ?? 0) + 1} com ${plural(selection.length, 'regra', 'regras')} em alerta?`}
              description={
                <>
                  <p>
                    Em alerta: {selection.join(', ')}. A versão fica em rascunho: nada chega aos dispositivos até ela ser
                    publicada (passo 2).
                  </p>
                  <p className="muted small">
                    A auditoria registra você, a hora, o SHA-256 da proposta e as regras aceitas, recusadas (com o motivo)
                    e bloqueadas.
                  </p>
                </>
              }
              confirmLabel="Criar versão"
              onConfirm={create}
            />
          </div>
        </Card>
      ) : null}

      {created ? (
        <Card title={`Passo 2: publicar a v${created.version}`}>
          <p>
            A v{created.version} está em rascunho com {created.promotion.accepted.join(', ')} em alerta. Publicar envia a
            política aos dispositivos; só os agentes que leem a v2 do chunk recebem as regras em alerta.
          </p>
          {secondApproval && created.risky_changes.length ? (
            <p className="state state-warning" role="status">
              Esta versão tem alterações sensíveis: ao publicar, ela aguarda a aprovação de outro administrador.
            </p>
          ) : null}
          <div className="button-row">
            <ConfirmButton
              tone="primary"
              label={`Publicar a v${created.version}`}
              title={`Publicar a versão ${created.version}?`}
              description="Os dispositivos desta política passam a receber as regras em alerta na próxima política aplicada."
              confirmLabel="Publicar"
              onConfirm={publish}
            />
            <button type="button" className="btn" onClick={() => setCreated(null)}>
              Publicar depois (Histórico de versões)
            </button>
          </div>
        </Card>
      ) : null}
    </div>
  );
}
