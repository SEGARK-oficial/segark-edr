/** "Configurações": the settings form of one policy, generated from the type metadata. */
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';
import {
  policiesApi,
  type FieldMeta,
  type PolicyContent,
  type PolicyDetail,
  type PolicyTypeMeta,
  type Platform,
  type Requirement,
} from '../../api/policies';
import { useHelpTip } from '../../components/HelpTip';
import { Icon } from '../../components/icons';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { LinuxMark, WindowsMark } from '../../components/policy/PolicyBadges';
import { Badge, Button, Card, Field, InlineError, KeyValue, Loadable } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { NavigationGuard } from '../../components/NavigationGuard';
import { allFields, clone, countDeviations, deepEqual, fieldDeviates, validateContent, weakenings } from './content';
import { FieldRow } from './fields';
import { controlContentIssues } from './controlContent';
import { DowngradeNotice } from './controlFields';
import { plural } from '../../lib/format';

const PLATFORM_NAME: Record<Platform, string> = { windows: 'Windows', linux: 'Linux' };

function fieldPlatforms(platforms: Platform[] | undefined): Platform[] {
  return platforms && platforms.length ? platforms : ['linux', 'windows'];
}

/** Systems that have at least one setting in this policy type, Windows first. */
function typePlatforms(meta: PolicyTypeMeta): Platform[] {
  const seen = new Set(allFields(meta).flatMap((f) => fieldPlatforms(f.platforms)));
  return (['windows', 'linux'] as Platform[]).filter((p) => seen.has(p));
}

/**
 * The system the editor opens on: the one with more hosts under this policy now (the operator edits for the machines
 * they have); with none yet, Windows for workstations and Linux for servers.
 */
function defaultPlatform(policy: PolicyDetail, available: Platform[]): Platform {
  if (available.length === 1) return available[0];
  const counts = policy.devices;
  if (counts && counts.total > 0) return counts.windows >= counts.linux ? 'windows' : 'linux';
  return policy.device_type === 'workstation' ? 'windows' : 'linux';
}

/** The `no_effect` notes of a section shown once (several fields of a section often share the same note). */
function sharedNotes(fields: FieldMeta[]): { text: string; labels: string[] }[] {
  const byText = new Map<string, string[]>();
  for (const f of fields) {
    if (!f.no_effect) continue;
    byText.set(f.no_effect, [...(byText.get(f.no_effect) ?? []), f.label]);
  }
  return [...byText.entries()].map(([text, labels]) => ({ text, labels }));
}

function SectionHead({ title, help }: { title: string; help: string }) {
  const tip = useHelpTip(title);
  return (
    <div className="pol-section-head">
      <h3 className="pol-section-title">
        {title}
        {help ? tip.button : null}
      </h3>
      {help ? tip.panel(<p>{help}</p>) : null}
    </div>
  );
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
  const available = typePlatforms(meta);
  const [params, setParams] = useSearchParams();
  const requested = params.get('os');
  const platform: Platform =
    requested === 'windows' || requested === 'linux'
      ? available.includes(requested)
        ? requested
        : defaultPlatform(policy, available)
      : defaultPlatform(policy, available);
  const setPlatform = (next: Platform) => {
    const q = new URLSearchParams(params);
    q.set('os', next);
    setParams(q, { replace: true });
  };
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
    .map((s) => ({ ...s, fields: s.fields.filter((f) => fieldPlatforms(f.platforms).includes(platform)) }))
    .filter((s) => s.fields.length > 0);
  const other = available.find((p) => p !== platform);
  const hidden = other
    ? allFields(meta).filter((f) => !fieldPlatforms(f.platforms).includes(platform) && fieldDeviates(f, content)).length
    : 0;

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
      {available.length > 1 ? (
        <div className="pol-os-row">
          <div className="pol-os-tabs" role="tablist" aria-label="Sistema operacional">
            {available.map((p) => {
              const n = policy.devices ? policy.devices[p] : null;
              return (
                <button
                  key={p}
                  type="button"
                  role="tab"
                  id={`pol-os-tab-${p}`}
                  aria-selected={platform === p}
                  aria-controls="pol-os-panel"
                  tabIndex={platform === p ? 0 : -1}
                  className={`pol-os-tab ${platform === p ? 'pol-os-tab-on' : ''}`}
                  onClick={() => setPlatform(p)}
                  onKeyDown={(e) => {
                    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                      e.preventDefault();
                      const next = available[(available.indexOf(p) + 1) % available.length];
                      setPlatform(next);
                      document.getElementById(`pol-os-tab-${next}`)?.focus();
                    }
                  }}
                >
                  {p === 'windows' ? <WindowsMark size={16} /> : <LinuxMark size={16} />}
                  {PLATFORM_NAME[p]}
                  {n !== null ? <span className="tab-count">{n}</span> : null}
                </button>
              );
            })}
          </div>
          <span className="pol-os-note">
            Os ajustes comuns aparecem nos dois sistemas: mudar num muda no outro.
            {hidden > 0 && other ? (
              <span className="pol-os-other" role="status">
                {' '}
                <Icon name="warning" size={14} /> {plural(hidden, 'ajuste', 'ajustes')} do {PLATFORM_NAME[other]} fora do
                recomendado.
              </span>
            ) : null}
          </span>
        </div>
      ) : null}
      {readOnly ? (
        <p className="state state-info">
          {policy.archived ? 'Política arquivada: somente leitura.' : 'Somente leitura: apenas administradores alteram políticas.'}
        </p>
      ) : null}
      <DowngradeNotice meta={meta} content={content} />
      <div
        className="stack"
        {...(available.length > 1 ? { role: 'tabpanel', id: 'pol-os-panel', 'aria-labelledby': `pol-os-tab-${platform}` } : {})}
      >
        {sections.length > 3 ? (
          <nav className="pol-section-index" aria-label="Seções da política">
            {sections.map((s) => (
              <a key={s.id} href={`#pol-sec-${s.id}`} onClick={(e) => {
                e.preventDefault();
                document.getElementById(`pol-sec-${s.id}`)?.scrollIntoView({ block: 'start' });
              }}>
                {s.label}
              </a>
            ))}
          </nav>
        ) : null}
        {sections.map((section) => {
          const notes = sharedNotes(section.fields);
          return (
            <section key={section.id} id={`pol-sec-${section.id}`} className="card pol-section" aria-label={section.label}>
              <SectionHead title={section.label} help={section.help} />
              {notes.length ? (
                <details className="pol-compat">
                  <summary>
                    <Icon name="warning" size={14} />{' '}
                    {plural(
                      notes.reduce((n, x) => n + x.labels.length, 0),
                      'opção depende da versão do agente',
                      'opções dependem da versão do agente',
                    )}
                  </summary>
                  {notes.map((n) => (
                    <p key={n.text} className="pol-no-effect">
                      <span className="pol-no-effect-scope">{n.labels.join(', ')}:</span> {n.text}
                    </p>
                  ))}
                </details>
              ) : null}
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
                    platform={available.length > 1 ? platform : undefined}
                    noteShown
                  />
                ))}
              </div>
            </section>
          );
        })}
      </div>
      {review ? (
        <PolicyImpactDialog policy={policy} content={content} busy={busy} error={error}
          onClose={() => { if (!busy) { setReview(false); setError(null); } }} onPublish={() => void save(true)} />
      ) : null}
      {!readOnly ? (
        <Card title="Revisar e publicar">
          <p className="muted small">
            Publicar aplica a nova versão em {plural(policy.device_count, 'dispositivo', 'dispositivos')} (Windows e
            Linux).
          </p>
          <form onSubmit={submit} className="stack" aria-label="Salvar como nova versão">
            {issues.length ? (
              // The alert wraps the list: a role on the <ul> itself took away its list semantics (axe "listitem").
              <div role="alert">
                <ul className="inline-error pol-issues">
                  {issues.map((i) => (
                    <li key={i}>{i}</li>
                  ))}
                </ul>
              </div>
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
              <button
                type="button"
                className="btn"
                disabled={!canSave}
                title="Guarda a versão sem aplicar; publique depois no histórico"
                onClick={() => void save(false)}
              >
                Salvar como nova versão
              </button>
              <button type="button" className="btn" disabled={!dirty || busy} onClick={() => setContent(clone(initial))}>
                Descartar alterações
              </button>
              {!dirty ? <span className="muted small">Nenhuma alteração para salvar.</span> : null}
              {dirty && !note.trim() ? <span className="muted small">Escreva a nota da versão para salvar.</span> : null}
            </div>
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
            ['Agente sem suporte a esta política', d.no_policy_chunks],
            ['RansomGuard em auditoria por compatibilidade', d.ransomguard_audit || null],
            ['Recebem a política sem os itens novos (agente antigo)', (d.device_control_v1 ?? d.disk_encryption_v1) || null],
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
