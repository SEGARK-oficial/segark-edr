/** "Configurações": the settings form of one policy, generated from the type metadata. */
import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  policiesApi,
  type PolicyContent,
  type PolicyDetail,
  type PolicyTypeMeta,
  type Platform,
  type Requirement,
} from '../../api/policies';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { LinuxMark, PlatformBadges, WindowsMark } from '../../components/policy/PolicyBadges';
import { Badge, Button, Card, Field, InlineError, KeyValue, Loadable } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { NavigationGuard } from '../../components/NavigationGuard';
import { allFields, clone, countDeviations, deepEqual, validateContent, weakenings } from './content';
import { FieldRow } from './fields';
import { controlContentIssues } from './controlContent';
import { DowngradeNotice } from './controlFields';
import { plural } from '../../lib/format';

type PlatformFilter = 'all' | Platform;

function applies(platforms: Platform[] | undefined, filter: PlatformFilter): boolean {
  return filter === 'all' || !platforms || platforms.length === 0 || platforms.includes(filter);
}

export function PolicyForm({
  policy,
  meta,
  requires,
  readOnly,
  secondApproval = false,
  onSaved,
  onDirtyChange,
}: {
  policy: PolicyDetail;
  meta: PolicyTypeMeta;
  requires: Partial<Record<Requirement, string>>;
  readOnly: boolean;
  /** The tenant requires a second administrator for risky publications. */
  secondApproval?: boolean;
  onSaved: (version: number, published: boolean) => void;
  /** Tells the page there are edits not saved yet (it marks the tab while another one is open). */
  onDirtyChange?: (dirty: boolean) => void;
}) {
  const notify = useNotify();
  const latest = policy.versions[policy.versions.length - 1];
  const initial = withMissingSections(latest?.content, meta.recommended);
  const [content, setContent] = useState<PolicyContent>(() => clone(initial));
  const [review, setReview] = useState(false);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [platform, setPlatform] = useState<PlatformFilter>('all');
  const needsCatalog = allFields(meta).some((f) => f.type === 'scheduled_queries');
  const catalog = useAsync((signal) => policiesApi.scheduledQueries(signal), [], { enabled: needsCatalog });

  const dirty = !deepEqual(content, initial);
  const dirtyChanged = useRef(onDirtyChange);
  dirtyChanged.current = onDirtyChange;
  useEffect(() => {
    dirtyChanged.current?.(dirty);
    return () => dirtyChanged.current?.(false);
  }, [dirty]);
  const deviations = countDeviations(meta, content);
  const issues = [...validateContent(meta, content, catalog.data), ...controlContentIssues(meta, content)];
  const atRecommended = deepEqual(content, meta.recommended);
  const weaker = weakenings(meta, initial, content);
  const canSave = dirty && !!note.trim() && issues.length === 0 && !busy;

  const save = async (publish: boolean) => {
    if (!canSave) return;
    setBusy(true);
    setError(null);
    try {
      const v = await policiesApi.createVersion(policy.id, content, note.trim());
      if (!publish) {
        notify('success', `Versão ${v.version} salva como rascunho. Publique-a em "Histórico de versões".`);
        setNote('');
        onSaved(v.version, false);
        return;
      }
      const res = await policiesApi.publish(policy.id, v.version);
      setReview(false);
      if (res.approval_required) {
        notify(
          'warning',
          `Versão ${v.version} salva e aguardando a aprovação de outro administrador (exigida pela empresa).`,
        );
        onSaved(v.version, false);
      } else {
        notify('success', `Versão ${v.version} publicada; ${plural(res.devices_changed, 'dispositivo atualizado', 'dispositivos atualizados')}.`);
        onSaved(v.version, true);
      }
      setNote('');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (canSave) { setError(null); setReview(true); }
  };

  // The sticky bar's shortcut: with everything filled it opens the impact review; otherwise it
  // takes the operator to what is missing (the version note, or the problems listed above it).
  const noteRef = useRef<HTMLInputElement>(null);
  const reviewFromBar = () => {
    if (canSave) { setError(null); setReview(true); return; }
    noteRef.current?.scrollIntoView({ block: 'center' });
    noteRef.current?.focus({ preventScroll: true });
  };

  const sections = meta.sections
    .map((s) => ({ ...s, fields: s.fields.filter((f) => applies(f.platforms, platform)) }))
    .filter((s) => s.fields.length > 0);

  return (
    <div className="stack">
      <NavigationGuard when={dirty && !readOnly} title="Sair sem salvar a política?" leaveLabel="Sair sem salvar">
        <p>As alterações desta política ainda não foram salvas e serão perdidas ao sair desta página.</p>
      </NavigationGuard>
      <div className="pol-form-bar" role="status" aria-live="polite">
        <span>
          {latest ? `Configurações da versão ${latest.version}` : 'Valores recomendados'}
          {dirty ? (
            <>
              {' '}
              <Badge tone="info">Alterações não salvas</Badge>
            </>
          ) : null}
        </span>
        <span className="badge-row">
          {deviations > 0 ? (
            <Badge tone="warning">{plural(deviations, 'configuração', 'configurações')} fora do recomendado</Badge>
          ) : (
            <Badge tone="success">Tudo nos valores recomendados</Badge>
          )}
          {!readOnly ? (
            <button
              type="button"
              className="btn btn-small"
              disabled={atRecommended}
              onClick={() => setContent(clone(meta.recommended))}
            >
              Restaurar todos os valores recomendados
            </button>
          ) : null}
          {!readOnly && dirty ? (
            <button type="button" className="btn btn-primary btn-small" disabled={busy} onClick={reviewFromBar}>
              Revisar e publicar
            </button>
          ) : null}
        </span>
      </div>
      <fieldset className="pol-os-filter">
        <legend>Mostrar ajustes de</legend>
        {(
          [
            ['all', 'Todos os sistemas'],
            ['linux', 'Linux'],
            ['windows', 'Windows'],
          ] as [PlatformFilter, string][]
        ).map(([value, label]) => (
          <label key={value} className={`pol-os-option ${platform === value ? 'pol-os-on' : ''}`}>
            <input
              type="radio"
              name={`pol-os-${policy.id}`}
              value={value}
              checked={platform === value}
              onChange={() => setPlatform(value)}
            />
            {value === 'linux' ? <LinuxMark /> : value === 'windows' ? <WindowsMark /> : null}
            {label}
          </label>
        ))}
      </fieldset>
      {readOnly ? (
        <p className="state state-info">
          {policy.archived ? 'Política arquivada: somente leitura.' : 'Somente leitura: apenas administradores alteram políticas.'}
        </p>
      ) : null}
      <DowngradeNotice meta={meta} content={content} />
      {sections.map((section) => (
        <Card
          key={section.id}
          title={section.label}
          className="pol-section"
          actions={<PlatformBadges platforms={section.platforms} />}
        >
          {section.help ? <p className="field-hint pol-section-help">{section.help}</p> : null}
          <div className="pol-fields">
            {section.fields.map((field) => (
              <FieldRow
                key={JSON.stringify(field.path)}
                field={field}
                meta={meta}
                content={content}
                onChange={setContent}
                readOnly={readOnly}
                requires={requires}
                secondApproval={secondApproval}
                weakened={weaker.includes(field)}
                catalog={field.type === 'scheduled_queries' ? catalog : undefined}
              />
            ))}
          </div>
        </Card>
      ))}
      {review ? (
        <PolicyImpactDialog policy={policy} content={content} busy={busy} error={error}
          onClose={() => { if (!busy) { setReview(false); setError(null); } }} onPublish={() => void save(true)} />
      ) : null}
      {!readOnly ? (
        <Card title="Revisar e publicar">
          <p className="muted small">
            Escopo atual da política em vigor: {plural(policy.device_count, 'dispositivo', 'dispositivos')}.
            Confira as atribuições e os requisitos por sistema antes de publicar.
          </p>
          <form onSubmit={submit} className="stack" aria-label="Salvar como nova versão">
            {issues.length ? (
              <ul className="inline-error pol-issues" role="alert">
                {issues.map((i) => (
                  <li key={i}>{i}</li>
                ))}
              </ul>
            ) : null}
            {weaker.length ? (
              <div className="pol-weaken" role="note">
                <strong>Estas alterações enfraquecem a proteção dos dispositivos:</strong>
                <ul>
                  {weaker.map((f) => (
                    <li key={JSON.stringify(f.path)}>{f.label}</li>
                  ))}
                </ul>
                <span>
                  {secondApproval
                    ? 'A empresa exige um segundo administrador: ao publicar, a versão aguarda a aprovação dele.'
                    : 'Confira antes de publicar; a mudança fica registrada na auditoria e pode ser revertida pelo histórico.'}
                </span>
              </div>
            ) : null}
            <Field label="Nota da versão (obrigatória)" hint="O que mudou e por quê; aparece no histórico e na auditoria.">
              <input ref={noteRef} value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />
            </Field>
            <InlineError error={error} />
            <div className="button-row">
              <button type="submit" className="btn btn-primary" disabled={!canSave}>
                {busy ? 'Salvando…' : 'Salvar e publicar'}
              </button>
              <button type="button" className="btn" disabled={!canSave} onClick={() => void save(false)}>
                Salvar como nova versão
              </button>
              <button type="button" className="btn" disabled={!dirty || busy} onClick={() => setContent(clone(initial))}>
                Descartar alterações
              </button>
              {!dirty ? <span className="muted small">Nenhuma alteração para salvar.</span> : null}
              {dirty && !note.trim() ? <span className="muted small">Escreva a nota da versão para salvar.</span> : null}
            </div>
            <p className="field-hint">
              “Salvar e publicar” cria a nova versão e a aplica nos dispositivos em que a política vale. “Salvar como
              nova versão” guarda um rascunho para publicar depois no histórico.
            </p>
          </form>
        </Card>
      ) : null}
    </div>
  );
}

function PolicyImpactDialog({
  policy, content, busy, error, onClose, onPublish,
}: {
  policy: PolicyDetail; content: PolicyContent; busy: boolean; error: unknown;
  onClose: () => void; onPublish: () => void;
}) {
  const impact = useAsync((signal) => policiesApi.impact(policy.id, content, signal), [policy.id, content]);
  return (
    <Modal title="Revisar impacto da publicação" onClose={onClose}>
      <div className="stack">
        <p className="muted">Estimativa com as atribuições, versões e conexão informadas no momento da revisão.</p>
        <Loadable state={impact} loadingText="Calculando o impacto…">
          {({ devices: d }) => <KeyValue items={[
            ['Dispositivos no escopo efetivo', d.total],
            ['Linux', d.linux], ['Windows', d.windows], ['Offline', d.offline],
            ['Sem suporte anunciado para a política', d.no_policy_chunks],
            ['RansomGuard em auditoria por compatibilidade', d.ransomguard_audit || null],
            ['Recebem a versão reduzida (sem o esquema v2)', (d.device_control_v1 ?? d.disk_encryption_v1) || null],
          ]} />}
        </Loadable>
        <InlineError error={error} />
        <div className="modal-actions">
          <Button onClick={onClose} disabled={busy}>Voltar</Button>
          <Button variant="primary" onClick={onPublish} loading={busy} disabled={impact.loading || !impact.data || !!impact.error}>Confirmar publicação</Button>
        </div>
      </div>
    </Modal>
  );
}

/** A version saved before a section existed (e.g. `reputation`, W3.7) shows the section with its
 * recommended values, which is what the platform compiles for it; other content is untouched. */
function withMissingSections(content: PolicyContent | undefined, recommended: PolicyContent): PolicyContent {
  if (!content || Object.keys(content).length === 0) return content ?? recommended;
  const missing = Object.keys(recommended).filter((k) => !(k in content));
  if (missing.length === 0) return content;
  return { ...content, ...Object.fromEntries(missing.map((k) => [k, clone(recommended[k])])) };
}
