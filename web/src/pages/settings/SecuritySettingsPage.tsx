import { useId, useMemo, useState, type FormEvent } from 'react';
import { settingsApi, type SettingValue, type SettingsResponse, type TenantSetting, type TenantSettingKey } from '../../api/settings';
import { useAuth } from '../../auth/AuthContext';
import { Icon } from '../../components/icons';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Badge, Button, ErrorBox, Field, InlineError, Loading, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { NavigationGuard } from '../../components/NavigationGuard';
import { usePageTitle } from '../../hooks/usePageTitle';
import type { Scope } from '../../components/ScopeBadge';
import { isWeaker, SETTING_META } from './catalog';
import { PostureBadge, ScopeBadge } from './parts';
import { SETTINGS_PATH } from './SettingsHub';

/** A pending change: a value chosen explicitly, or back to the recommended default. */
type Draft = Partial<Record<TenantSettingKey, { value: SettingValue; reset: boolean }>>;

interface Section {
  id: string;
  title: string;
  summary: string;
  scope: Scope;
  keys: TenantSettingKey[];
}

const SECTIONS: Section[] = [
  {
    id: 'acesso',
    title: 'Acesso ao console',
    summary: 'Valem para todas as contas desta organização, inclusive administradores.',
    scope: 'console',
    keys: ['mfa_min_role', 'session_idle_minutes', 'session_max_hours'],
  },
  {
    id: 'instalacao',
    title: 'Instalação de agentes',
    summary: 'Valem para os tokens de registro criados daqui em diante, de hosts Linux e Windows.',
    scope: 'agents',
    keys: ['enrollment_token_max_days'],
  },
];

function SettingEditor({
  setting,
  draft,
  canEdit,
  onChange,
}: {
  setting: TenantSetting;
  draft: { value: SettingValue; reset: boolean } | undefined;
  canEdit: boolean;
  onChange: (next: { value: SettingValue; reset: boolean } | undefined) => void;
}) {
  const meta = SETTING_META[setting.key];
  const name = useId();
  const shown = draft ? draft.value : setting.value;
  const weaker = isWeaker(setting, shown);
  const outside = !setting.choices.includes(setting.value);
  // Back to what is saved: no pending change.
  const pick = (value: SettingValue) => onChange(value === setting.value ? undefined : { value, reset: false });
  const followsDefault = draft ? draft.reset : !setting.explicit;

  return (
    <div className={`setting-editor${weaker ? ' is-weaker' : ''}${draft ? ' is-dirty' : ''}`}>
      <div className="setting-editor-head">
        <div>
          <h3 id={`${name}-title`}>{meta.title}</h3>
          <p className="setting-editor-desc">{meta.description}</p>
        </div>
        <div className="setting-editor-badges">
          <PostureBadge weaker={weaker} />
          {draft ? <Badge tone="info">Não salvo</Badge> : null}
        </div>
      </div>
      <fieldset className="choice-cards" aria-labelledby={`${name}-title`} disabled={!canEdit}>
        {setting.choices.map((choice) => {
          const recommended = choice === setting.recommended;
          return (
            <label key={String(choice)} className={`choice-card${shown === choice ? ' is-selected' : ''}`}>
              <input type="radio" name={name} checked={shown === choice} onChange={() => pick(choice)} />
              <span className="choice-card-label">{meta.format(choice)}</span>
              {recommended ? (
                <span className="choice-card-tag">
                  <Icon name="shieldCheck" size={12} /> Recomendado
                </span>
              ) : null}
            </label>
          );
        })}
      </fieldset>
      {outside && !draft ? (
        <p className="setting-editor-note warn">
          <Icon name="warning" size={14} /> Em uso: <strong>{meta.format(setting.value)}</strong>, definido por um
          administrador da plataforma. Escolha uma opção acima para torná-lo obrigatório.
        </p>
      ) : null}
      {weaker ? (
        <p className="setting-editor-note warn">
          <Icon name="warning" size={14} /> {meta.risk}
        </p>
      ) : null}
      <div className="setting-editor-foot">
        <span className="muted small">
          <Icon name="info" size={12} /> Por que o recomendado: {meta.why}
        </span>
        <span className="setting-editor-origin">
          {followsDefault ? (
            <span className="muted small">Segue o padrão recomendado</span>
          ) : setting.explicit && !draft ? (
            <span className="muted small">
              Personalizado em <Time value={setting.updated_at} />
            </span>
          ) : null}
          {canEdit && !followsDefault ? (
            <button
              type="button"
              className="btn btn-small btn-ghost"
              onClick={() => onChange(setting.explicit ? { value: setting.recommended, reset: true } : undefined)}
            >
              <Icon name="refresh" size={12} /> Usar o recomendado
            </button>
          ) : null}
        </span>
      </div>
    </div>
  );
}

function WeakenDialog({
  weakened,
  settings,
  onCancel,
  onConfirm,
}: {
  weakened: { key: TenantSettingKey; value: SettingValue }[];
  settings: Record<TenantSettingKey, TenantSetting>;
  onCancel: () => void;
  onConfirm: (reason: string) => Promise<void>;
}) {
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const ok = reason.trim().length >= 10;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ok) return;
    setBusy(true);
    setError(null);
    try {
      await onConfirm(reason.trim());
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  return (
    <Modal title="Reduzir a proteção da organização?" onClose={() => (busy ? undefined : onCancel())}>
      <form className="stack" onSubmit={submit}>
        <div className="modal-text">
          <p>Estas mudanças deixam a organização abaixo do valor recomendado:</p>
          <ul className="weaken-list">
            {weakened.map(({ key, value }) => {
              const meta = SETTING_META[key];
              return (
                <li key={key}>
                  <strong>{meta.title}</strong>: {meta.format(settings[key].value)} → {meta.format(value)}
                  <span className="muted small">{meta.risk}</span>
                </li>
              );
            })}
          </ul>
        </div>
        <Field label="Motivo (fica na trilha de auditoria)" hint="Mínimo de 10 caracteres." required>
          <textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required />
        </Field>
        <InlineError error={error} />
        <div className="modal-actions">
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>
            Voltar
          </button>
          <button type="submit" className="btn btn-danger" disabled={busy || !ok}>
            {busy ? 'Salvando…' : 'Reduzir mesmo assim'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function Editor({ data, onSaved }: { data: SettingsResponse; onSaved: (next: SettingsResponse) => void }) {
  const auth = useAuth();
  const notify = useNotify();
  const canEdit = auth.can('admin');
  const [draft, setDraft] = useState<Draft>({});
  const unsaved = Object.keys(draft).length > 0;
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const byKey = useMemo(
    () => Object.fromEntries(data.settings.map((s) => [s.key, s])) as Record<TenantSettingKey, TenantSetting>,
    [data],
  );
  const pending = Object.entries(draft) as [TenantSettingKey, { value: SettingValue; reset: boolean }][];
  const weakened = pending
    .filter(([key, d]) => !d.reset && isWeaker(byKey[key], d.value) && d.value !== byKey[key].value)
    .map(([key, d]) => ({ key, value: d.value }));

  const save = async (reason?: string) => {
    const changes: Partial<Record<TenantSettingKey, SettingValue>> = {};
    const reset: TenantSettingKey[] = [];
    for (const [key, d] of pending) {
      if (d.reset) reset.push(key);
      else changes[key] = d.value;
    }
    const next = await settingsApi.patch({ changes, reset, ...(reason ? { reason } : {}) });
    setDraft({});
    setConfirming(false);
    onSaved(next);
    notify('success', pending.length === 1 ? 'Configuração salva.' : `${pending.length} configurações salvas.`);
    // A stricter MFA policy may now require this account to enroll: the console follows.
    if (draft.mfa_min_role) void auth.reloadUser().catch(() => undefined);
  };

  const onSave = async () => {
    if (weakened.length) {
      setConfirming(true);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await save();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <NavigationGuard when={unsaved && canEdit} title="Sair sem salvar as configurações?" leaveLabel="Sair sem salvar">
        <p>As alterações de segurança ainda não foram salvas e serão perdidas ao sair desta página.</p>
      </NavigationGuard>
      {!canEdit ? (
        <div className="settings-callout info" role="note">
          <Icon name="lock" size={18} />
          <div>Somente administradores alteram estas configurações. Você está vendo os valores em uso.</div>
        </div>
      ) : null}
      {SECTIONS.map((section) => (
        <section key={section.id} className="settings-section" aria-labelledby={`sec-${section.id}`}>
          <header className="settings-section-head">
            <div>
              <h2 id={`sec-${section.id}`}>{section.title}</h2>
              <p className="muted">{section.summary}</p>
            </div>
            <ScopeBadge scope={section.scope} />
          </header>
          <div className="settings-section-body">
            {section.keys.map((key) =>
              byKey[key] ? (
                <SettingEditor
                  key={key}
                  setting={byKey[key]}
                  draft={draft[key]}
                  canEdit={canEdit}
                  onChange={(next) =>
                    setDraft((d) => {
                      const copy = { ...d };
                      if (next) copy[key] = next;
                      else delete copy[key];
                      return copy;
                    })
                  }
                />
              ) : null,
            )}
          </div>
        </section>
      ))}
      <section className="settings-section" aria-labelledby="sec-servidor">
        <header className="settings-section-head">
          <div>
            <h2 id="sec-servidor">Definido pela instalação</h2>
            <p className="muted">Valem para todas as organizações desta instalação e mudam só no servidor (deploy/.env).</p>
          </div>
          <ScopeBadge scope="platform" />
        </header>
        <dl className="fixed-facts">
          <div>
            <dt>Política de senha</dt>
            <dd>
              {data.server.password_min_length} a 256 caracteres, {data.server.password_min_classes} tipos entre minúsculas,
              maiúsculas, dígitos e símbolos; sem o nome de usuário
            </dd>
          </div>
          <div>
            <dt>Bloqueio por tentativas</dt>
            <dd>
              {data.server.login_max_failures} senhas erradas bloqueiam por {data.server.login_lockout_minutes} min
            </dd>
          </div>
          <div>
            <dt>Renovação do acesso</dt>
            <dd>a cada {data.server.access_token_minutes} min de uso</dd>
          </div>
          <div>
            <dt>Teto da sessão</dt>
            <dd>{data.server.session_ceiling_hours} h (nenhuma organização passa disto)</dd>
          </div>
        </dl>
      </section>
      {pending.length ? (
        <div className="settings-savebar" role="region" aria-label="Alterações não salvas">
          <span>
            <Icon name="info" size={14} /> {pending.length === 1 ? '1 alteração não salva' : `${pending.length} alterações não salvas`}
            {weakened.length ? <Badge tone="warning">Reduz a proteção</Badge> : null}
          </span>
          <InlineError error={error} />
          <span className="settings-savebar-actions">
            <button type="button" className="btn" onClick={() => setDraft({})} disabled={busy}>
              Descartar
            </button>
            <Button variant="primary" onClick={() => void onSave()} disabled={busy}>
              {busy ? 'Salvando…' : 'Salvar alterações'}
            </Button>
          </span>
        </div>
      ) : null}
      {confirming ? (
        <WeakenDialog weakened={weakened} settings={byKey} onCancel={() => setConfirming(false)} onConfirm={save} />
      ) : null}
    </>
  );
}

/** Configurações › Segurança da organização: the tenant settings an administrator changes (secure by default). */
export function SecuritySettingsPage() {
  usePageTitle('Segurança da organização');
  const state = useAsync((signal) => settingsApi.get(signal), []);
  return (
    <>
      <PageHeader
        icon="lock"
        title="Segurança da organização"
        subtitle="Segundo fator, sessões do console e tokens de instalação. Os valores recomendados já vêm ativados; mudar para menos protegido pede confirmação e um motivo."
        breadcrumbs={[{ label: 'Configurações', to: SETTINGS_PATH }, { label: 'Segurança da organização' }]}
      />
      {state.error && !state.data ? (
        <ErrorBox error={state.error} onRetry={state.reload} />
      ) : !state.data ? (
        <Loading text="Carregando as configurações…" kind="card" />
      ) : (
        <Editor data={state.data} onSaved={(next) => state.setData(() => next)} />
      )}
    </>
  );
}
