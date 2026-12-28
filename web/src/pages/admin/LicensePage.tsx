import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { AdminSections, type AdminSection } from '../../components/AdminSections';
import { isApiError } from '../../api/client';
import { licenseApi, type LicensePreview, type LicenseState, type LicenseStatus, type LicenseUsage, type SeatMode } from '../../api/license';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Icon } from '../../components/icons';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Badge, Button, Card, Field, InlineError, KeyValue, Loadable, Mono, PageHeader, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatNumber } from '../../lib/format';
import { AirgapCard, BundleCard, InstallationCard, MaintenanceCard, UsageReportCard } from './LicenseOffline';
import { LicenseSyncCard, SyncChoice, SyncSummary } from './LicenseSync';
import { admissionText, FLEET_PROTECTED, STATE_ROWS } from './seatText';
import './license.css';

export const SEGARK_URL = 'https://www.segark.com';
export const PRICE_TEXT = 'Até 50 endpoints incluídos. Capacidade adicional mensal ou anual.';
const EDR_CAPACITY_URL = `${SEGARK_URL}/pt-br/portal/edr/capacity`;
const EDR_INSTALLATIONS_URL = `${SEGARK_URL}/pt-br/portal/edr/installations`;

export const LICENSE_STATE: Record<LicenseState, { label: string; tone: Tone }> = {
  valid: { label: 'Ativa', tone: 'success' },
  grace: { label: 'Em carência', tone: 'warning' },
  expired: { label: 'Expirada', tone: 'danger' },
  invalid: { label: 'Inválida', tone: 'danger' },
  none: { label: 'Sem licença', tone: 'neutral' },
};

const PLAN_LABEL: Record<string, string> = {
  free: 'Gratuito',
  edr_free: 'Gratuito',
  paid: 'Licenciado',
  trial: 'Avaliação',
  community: 'Comunidade',
  starter: 'Starter',
  business: 'Business',
  enterprise: 'Enterprise',
  mssp: 'MSSP',
};

export function planLabel(plan: string): string {
  return PLAN_LABEL[plan] ?? plan.replace(/[_-]+/g, ' ').replace(/^./, (c) => c.toUpperCase());
}

const FEATURE_LABEL: Record<string, string> = {
  linux_agent: 'Agente Linux',
  windows_agent: 'Agente Windows',
  av_content: 'Conteúdo antimalware (assinaturas e atualizações)',
  intel: 'Inteligência de ameaças SEGARK',
  reputation: 'Reputação de arquivos na nuvem',
  cloud_reputation: 'Reputação de arquivos na nuvem',
  pua: 'Detecção de aplicativos potencialmente indesejados (PUA)',
  live_response: 'Live Response',
  live_discover: 'Consultas ao vivo (Live Discover)',
  ransomguard: 'Proteção contra ransomware',
  mdr: 'Serviço gerenciado (MDR)',
  trial: 'Licença de avaliação',
};

export function featureLabel(code: string): string {
  return FEATURE_LABEL[code] ?? code;
}

const LICENSE_ERROR: Record<string, string> = {
  license_stale_revision: 'Já foi importada uma revisão mais nova desta licença. Esta é antiga e não substitui nada.',
  license_bound_elsewhere:
    'Esta licença pertence a outra instalação. Gere o pedido nesta instalação e peça uma licença emitida para ela. Nada foi alterado.',
  license_absent: 'Cole o token da licença (um texto longo que começa com “eyJ”).',
  license_malformed: 'O texto colado não é uma licença: confira se copiou o token inteiro, sem cortes.',
  license_algorithm: 'Licença recusada: ela não foi assinada com o algoritmo EdDSA da SEGARK.',
  license_unknown_kid:
    'Licença recusada: foi assinada por uma chave que esta plataforma não reconhece. Confira se a licença é da SEGARK.',
  license_expired: 'Esta licença expirou e o período de carência já terminou. Peça uma licença nova à SEGARK.',
  license_not_yet_valid: 'Esta licença ainda não começou a valer. Confira também o relógio do servidor.',
  license_invalid: 'Licença recusada: a assinatura ou o conteúdo não conferem.',
};

function licenseError(err: unknown): string | null {
  if (isApiError(err, 400) && err.code in LICENSE_ERROR) return LICENSE_ERROR[err.code];
  return null;
}

const DATE = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'long' });

function day(value: string | null): string {
  return value ? DATE.format(new Date(value)) : '—';
}

function daysText(n: number): string {
  return n === 1 ? '1 dia' : `${formatNumber(n)} dias`;
}

export function StateChip({ state }: { state: LicenseState }) {
  const s = LICENSE_STATE[state];
  return <Badge tone={s.tone}>{s.label}</Badge>;
}

/** What needs attention, in one sentence (the page and the console-wide notice share it). */
function attentionText(l: LicenseStatus): string | null {
  const parts: string[] = [];
  if (l.over_limit && l.seat.admission.state !== 'full') {
    parts.push(
      `Esta instalação tem ${formatNumber(l.used)} agentes para ${formatNumber(l.seats)} cobertos pela licença. ` +
        'Nenhum agente é bloqueado e a proteção continua ativa, mas é preciso regularizar a licença.',
    );
  }
  if (l.state === 'none' && l.seat.cause !== 'absent') {
    parts.push(
      'Esta instalação ainda não tem licença SEGARK. Toda instalação precisa de uma, inclusive a gratuita (até 50 agentes): ' +
        'é ela que libera o download e a atualização do agente.',
    );
  } else if (l.state === 'grace' && l.seat.admission.state !== 'grace') {
    parts.push(`A licença expirou e está em período de carência até ${day(l.grace_until)}. Renove para não interromper as atualizações do agente.`);
  } else if (l.banner === 'bound_elsewhere' && l.seat.cause !== 'bound_elsewhere') {
    parts.push(
      'A licença instalada foi emitida para outra instalação: ela não abre vagas novas aqui. Os agentes já matriculados continuam protegidos. Gere o pedido desta instalação e importe a licença reemitida.',
    );
  } else if (l.state === 'expired' && (l.maintenance?.valid || l.seat.cause !== 'expired')) {
    parts.push(l.maintenance?.valid
      ? `A licença expirou. A credencial de manutenção permite receber versões e conteúdo estáveis até ${day(l.maintenance.window_ends_at ?? null)}.`
      : 'A licença expirou. Os agentes continuam protegendo. Renove a licença para retomar as atualizações.');
  } else if (l.state === 'invalid' && l.seat.admission.state === 'open') {
    parts.push('A licença instalada não pôde ser verificada. Os agentes continuam protegendo; instale uma licença válida para voltar a receber atualizações.');
  }
  return parts.length ? parts.join(' ') : null;
}

const USAGE_TEXT: Record<LicenseUsage, string> = {
  ok: 'Dentro do limite',
  warning: 'Perto do limite',
  critical: 'Acima do limite',
};

function UsageCard({ l }: { l: LicenseStatus }) {
  const pct = l.seats > 0 ? Math.round((l.used / l.seats) * 100) : 0;
  const width = Math.min(100, pct);
  const reserved = l.seat.blocked + l.seat.deregister_pending;
  const reservedWidth = l.seats > 0 ? Math.min(width, reserved / l.seats * 100) : 0;
  return (
    <Card title="Capacidade desta instalação">
      <div className={`license-usage license-usage-${l.usage}`}>
        <p className="license-usage-figure">
          <strong>{formatNumber(l.used)}</strong> de {formatNumber(l.seats)} agentes
        </p>
        <div
          className="license-meter"
          role="meter"
          aria-label="Agentes em uso"
          aria-valuemin={0}
          aria-valuemax={Math.max(1, l.seats)}
          aria-valuenow={Math.min(l.used, l.seats)}
          aria-valuetext={`${l.used} de ${l.seats} endpoints${l.used > l.seats ? `, ${l.used - l.seats} acima da capacidade` : l.seats ? ` (${pct}%)` : ' disponíveis'}`}
        >
          <span className="license-meter-fill" style={{ width: `${width}%` }}>
            {reservedWidth > 0 ? <span className="license-meter-reserved" style={{ width: `${100 * reservedWidth / width}%` }} /> : null}
          </span>
          <span className="license-meter-mark" style={{ left: '80%' }} aria-hidden="true" />
        </div>
        <div className="license-usage-legend">
          <span className="license-usage-state">
            <span className="license-dot" aria-hidden="true" />
            {USAGE_TEXT[l.usage]} · {pct}%
          </span>
          <span className="muted small">
            {l.over_limit
              ? `${formatNumber(l.used - l.seats)} acima do limite`
              : `${formatNumber(l.seats - l.used)} disponíveis`}
          </span>
        </div>
        {l.over_limit && l.over_limit_since ? (
          <p className="muted small">
            Acima do limite desde <Time value={l.over_limit_since} />.
          </p>
        ) : null}
        {reserved > 0 ? (
          <p className="muted small">
            <span className="license-reserved-key" aria-hidden="true" /> {formatNumber(reserved)} vagas ocupadas por endpoints
            bloqueados ou com desregistro pendente.
          </p>
        ) : null}
        {l.seat.admission.state === 'open' ? <div>
          <Link className="btn" to="/install">Implantar agente</Link>
        </div> : null}
      </div>
    </Card>
  );
}

/** The table of visible states: what a new endpoint meets, and what happens to the fleet. The current row is marked. */
function StatesCard({ l }: { l: LicenseStatus }) {
  return (
    <Card title="Estados de admissão" subtitle="O que acontece com a matrícula de um novo endpoint em cada estado da licença">
      <table className="license-states" aria-label="Estados de admissão">
        <thead>
          <tr>
            <th scope="col">Estado</th>
            <th scope="col">Matrícula nova</th>
            <th scope="col">Frota e ação do administrador</th>
          </tr>
        </thead>
        <tbody>
          {l.seat.states.map((row) => (
            <tr key={row.id} aria-current={row.current ? 'true' : undefined} className={row.current ? 'license-state-current' : undefined}>
              <th scope="row">
                {STATE_ROWS[row.id].when}
                {row.current ? <Badge tone="info">Estado atual</Badge> : null}
              </th>
              <td>{STATE_ROWS[row.id].enrollment}</td>
              <td>{STATE_ROWS[row.id].fleet}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted small">{FLEET_PROTECTED} Expiração, ausência de licença, relógio errado ou redução de capacidade nunca desligam, revogam ou bloqueiam um agente já matriculado.</p>
    </Card>
  );
}

function EnforcementCard({ l, onChange }: { l: LicenseStatus; onChange: (next: LicenseStatus) => void }) {
  const notify = useNotify();
  const [busy, setBusy] = useState(false);
  const e = l.seat.enforcement;
  const postpone = async (days: number) => {
    setBusy(true);
    try {
      onChange(await licenseApi.postpone(days));
      notify('success', `Recusa adiada em ${days} dias.`);
    } catch (err) {
      notify('error', isApiError(err) ? err.message : 'Não foi possível adiar.');
    } finally {
      setBusy(false);
    }
  };
  const apply = async (mode: SeatMode, days?: number) => {
    setBusy(true);
    try {
      const when = days ? new Date(Date.now() + days * 86400_000).toISOString() : null;
      onChange(await licenseApi.setEnforcement(mode, when));
      notify('success', mode === 'enforce' ? 'Recusa de novas matrículas ativada.' : days ? `Recusa agendada para daqui a ${days} dias.` : 'Modo de observação ativado.');
    } catch (err) {
      notify('error', isApiError(err) ? err.message : 'Não foi possível alterar o modo.');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card
      title="Recusa de novas matrículas"
      subtitle="Só decide a matrícula de um novo endpoint; nunca toca um agente já matriculado"
      className="license-enforcement"
    >
      <p>
        <Badge tone={e.effective === 'enforce' ? 'warning' : 'info'}>
          {e.effective === 'enforce' ? 'Recusa ativa' : 'Modo de observação'}
        </Badge>{' '}
        {e.effective === 'observe'
          ? e.days_until_enforce !== null
            ? `A recusa começa em ${e.days_until_enforce === 1 ? '1 dia' : `${formatNumber(e.days_until_enforce)} dias`}. Até lá nada é recusado: o que seria recusado fica registrado.`
            : 'Nada é recusado: o que seria recusado fica registrado na auditoria e aqui.'
          : 'Uma nova matrícula acima da capacidade é recusada (HTTP 409); o link de instalação continua válido.'}
      </p>
      <KeyValue
        items={[
          ['Grupo da instalação', e.cohort === 'legacy' ? 'Já tinha agentes quando foi atualizada (janela de observação)' : 'Instalação nova'],
          ['Endpoints na atualização', e.baseline_devices !== null ? formatNumber(e.baseline_devices) : null],
          [
            'Seriam recusadas (observação)',
            <span key="o">
              {formatNumber(e.would_refuse_total)}
              {e.would_refuse_last_at ? <> · última <Time value={e.would_refuse_last_at} /></> : null}
            </span>,
          ],
          [
            'Recusadas',
            <span key="r">
              {formatNumber(e.refused_total)}
              {e.refused_last_at ? <> · última <Time value={e.refused_last_at} /></> : null}
            </span>,
          ],
          ['Contagem anterior', `${formatNumber(l.seat.used_before_0046)} ativos (a nova inclui bloqueados: ${formatNumber(l.seat.used)})`],
        ]}
      />
      <div className="license-enforcement-actions">
        {e.mode === 'enforce' || e.days_until_enforce !== null ? (
          <Button disabled={busy} onClick={() => void apply('observe')}>
            Voltar para observação
          </Button>
        ) : null}
        {e.effective === 'observe' && e.days_until_enforce !== null ? (
          <Button disabled={busy} onClick={() => void postpone(30)}>
            Adiar a recusa em 30 dias
          </Button>
        ) : null}
        {e.effective === 'observe' ? (
          <>
            <Button disabled={busy} onClick={() => void apply('observe', 30)}>
              Agendar recusa em 30 dias
            </Button>
            <ConfirmButton
              label="Ativar recusa agora"
              title="Ativar a recusa de novas matrículas?"
              tone="danger"
              description={
                <p>
                  Novos endpoints acima da capacidade passam a ser recusados na matrícula. Os agentes já matriculados não
                  são afetados e o link de instalação recusado continua válido. Você pode voltar para a observação a qualquer momento.
                </p>
              }
              onConfirm={() => licenseApi.setEnforcement('enforce')}
              onDone={(next) => onChange(next as LicenseStatus)}
            />
          </>
        ) : null}
      </div>
    </Card>
  );
}

function SummaryCard({ l }: { l: LicenseStatus }) {
  const expiry =
    l.expires_at && l.state !== 'invalid' ? (
      <span>
        {day(l.expires_at)}
        {l.state === 'valid' && l.days_left !== null ? (
          <span className={l.days_left <= 15 ? 'license-days license-days-soon' : 'license-days'}>
            {' '}
            ({daysText(l.days_left)} restantes)
          </span>
        ) : null}
      </span>
    ) : null;
  return (
    <Card title="Resumo" className="license-summary">
      <div className="license-badges">
        <span className={`license-plan${l.plan === 'free' || l.plan === 'edr_free' ? ' license-plan-free' : ''}`}>
          {l.state === 'none' ? 'Sem licença' : planLabel(l.plan)}
        </span>
        <StateChip state={l.state} />
      </div>
      <KeyValue
        items={[
          ['Agentes cobertos', `${formatNumber(l.seats)}${l.license_seats && l.license_seats < l.seats ? ` (licença: ${formatNumber(l.license_seats)}; vale o mínimo gratuito)` : ''}`],
          ['Validade', expiry],
          ...(l.sync && l.state !== 'none'
            ? [['Portal SEGARK', <SyncSummary key="sync" sync={l.sync} />] as [ReactNode, ReactNode]]
            : []),
          [
            'Carência',
            l.state === 'grace' && l.grace_until ? (
              <span key="g">
                até {day(l.grace_until)} ({daysText(l.days_left ?? 0)})
              </span>
            ) : l.grace_days ? (
              `${daysText(l.grace_days)} após o vencimento`
            ) : null,
          ],
        ]}
      />
    </Card>
  );
}

function LicenseDetails({ l, actions }: { l: LicenseStatus; actions?: ReactNode }) {
  return (
    <Card title="Identificação da licença" actions={actions}>
      <KeyValue items={[
        ['Cliente', l.subject ?? (l.state === 'none' ? 'Nenhuma licença instalada' : null)],
        ['Impressão digital', l.fingerprint ? <Mono key="f">{l.fingerprint}</Mono> : null],
        ['ID da licença', l.jti ? <Mono key="j">{l.jti}</Mono> : null],
        ['Chave do emissor', l.kid ? <Mono key="k">{l.kid}</Mono> : null],
        ['Instalada', l.installed_at ? <span key="i"><Time value={l.installed_at} />{l.installed_by ? ` por ${l.installed_by}` : ''}</span> : null],
      ]} />
      {l.state === 'invalid' ? (
        <p className="inline-error" role="status">
          A licença instalada não pôde ser verificada{l.error ? ` (${l.error})` : ''}. Adicione uma licença válida ou remova esta.
        </p>
      ) : null}
    </Card>
  );
}

function FeaturesCard({ l }: { l: LicenseStatus }) {
  return (
    <Card title="Recursos incluídos">
      {l.features.length ? (
        <ul className="license-features">
          {l.features.map((f) => (
            <li key={f}>
              <Icon name="success" />
              <span>{featureLabel(f)}</span>
              {FEATURE_LABEL[f] ? null : <span className="muted small"> ({f})</span>}
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">
          {l.state === 'none'
            ? 'Sem licença, a plataforma não baixa nem atualiza o agente. A licença gratuita (até 50 agentes) inclui o agente e o conteúdo antimalware; a inteligência de ameaças da SEGARK vem com os planos pagos.'
            : 'Esta licença não lista recursos adicionais.'}
        </p>
      )}
    </Card>
  );
}

function PricingCard({ l }: { l: LicenseStatus }) {
  return (
    <Card title="Licença e preços">
      <div className="license-pricing">
        <p className="license-price">
          <strong>{PRICE_TEXT}</strong>
        </p>
        <p className="muted small">
          Toda instalação precisa de uma licença SEGARK, inclusive a gratuita.{' '}
          <a href={l.signup_url || SEGARK_URL} target="_blank" rel="noopener noreferrer">
            Crie a conta e tire a licença gratuita <Icon name="external" size={12} />
          </a>
          . Uso como serviço gerenciado para terceiros (MSSP) exige uma licença de parceiro.
        </p>
        <p className="muted small">
          <a href={EDR_CAPACITY_URL} target="_blank" rel="noopener noreferrer">
            Ver opções de capacidade <Icon name="external" size={12} />
          </a>
          {' · '}
          <a href={EDR_INSTALLATIONS_URL} target="_blank" rel="noopener noreferrer">
            Gerenciar instalações e baixar pacote <Icon name="external" size={12} />
          </a>
        </p>
        <p className="muted small">
          A licença também autentica o download das versões do agente (dl.segark.com) e a inteligência de ameaças. O
          download do servidor de distribuição SEGARK usa sempre a licença salva aqui; nenhuma cópia dela vai no
          arquivo deploy/.env.
          {l.env_tokens.release_index
            ? ' Nesta instalação, o deploy/.env define OPENEDR_AGENT_RELEASE_INDEX_TOKEN: ela vale só para índices de terceiros e é ignorada para o servidor de distribuição SEGARK.'
            : ''}
          {l.env_tokens.intel
            ? ' Nesta instalação, o arquivo deploy/.env define um token próprio para o exportador de inteligência; ele tem precedência sobre a licença salva aqui.'
            : ''}
        </p>
      </div>
    </Card>
  );
}

function Preview({ p }: { p: LicensePreview }) {
  return (
    <div className="license-preview" aria-label="Pré-visualização da licença">
      <div className="license-badges">
        <span className="license-plan">{planLabel(p.plan)}</span>
        <StateChip state={p.state} />
      </div>
      <KeyValue
        items={[
          ['Cliente', p.subject],
          ['Agentes', p.license_seats ? formatNumber(p.license_seats) : `não informado (vale o mínimo de ${formatNumber(p.seats)})`],
          ['Validade', day(p.expires_at)],
          ['Carência', p.grace_days ? daysText(p.grace_days) : 'sem carência'],
          ['Recursos', p.features.length ? p.features.map(featureLabel).join(', ') : null],
          ['Impressão digital', <Mono key="f">{p.fingerprint}</Mono>],
        ]}
      />
      {p.state === 'grace' ? (
        <p className="inline-error" role="status">
          Esta licença já venceu e está em período de carência até {day(p.grace_until)}.
        </p>
      ) : null}
    </div>
  );
}

function LicenseDialog({ replacing, sync, onClose, onSaved }: { replacing: boolean; sync?: LicenseStatus['sync']; onClose: () => void; onSaved: (l: LicenseStatus) => void }) {
  const [token, setToken] = useState('');
  const [connected, setConnected] = useState(sync?.default_enabled ?? false);
  const [preview, setPreview] = useState<LicensePreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const validate = async (e: FormEvent) => {
    e.preventDefault();
    if (!token.trim()) return;
    setBusy(true);
    setError(null);
    setPreview(null);
    try {
      setPreview((await licenseApi.preview(token.trim())).preview);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      onSaved(await licenseApi.install(token.trim(), sync ? connected : undefined));
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  const known = licenseError(error);
  return (
    <Modal title={replacing ? 'Atualizar licença' : 'Adicionar licença'} onClose={() => (busy ? undefined : onClose())}>
      <form className="stack" onSubmit={validate}>
        <Field
          label="Token da licença"
          hint="Cole a licença recebida da SEGARK. Ela é validada aqui (assinatura e validade) antes de ser salva e nunca é exibida de volta."
        >
          <textarea
            className="license-token mono"
            rows={4}
            disabled={busy}
            aria-invalid={!!known}
            value={token}
            spellCheck={false}
            autoComplete="off"
            placeholder="eyJhbGciOiJFZERTQSIs…"
            onChange={(e) => {
              setToken(e.target.value);
              setPreview(null);
              setError(null);
            }}
          />
        </Field>
        {known ? (
          <div className="inline-error" role="alert">
            {known}
          </div>
        ) : (
          <InlineError error={error} />
        )}
        {preview ? <Preview p={preview} /> : null}
        {sync ? <SyncChoice sync={sync} value={connected} disabled={busy} onChange={setConnected} /> : null}
        {preview && replacing ? <p className="muted small">A licença atual será substituída por esta.</p> : null}
        <div className="modal-actions">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancelar
          </button>
          {preview ? (
            <button type="button" className="btn btn-primary" onClick={() => void save()} disabled={busy}>
              {busy ? 'Aguarde…' : 'Salvar licença'}
            </button>
          ) : (
            <button type="submit" className="btn btn-primary" disabled={busy || !token.trim()}>
              {busy ? 'Validando…' : 'Validar'}
            </button>
          )}
        </div>
      </form>
    </Modal>
  );
}

/** Administração → Licença: the SEGARK license, agents against seats, and the free tier. */
const SECTIONS: AdminSection[] = [
  { id: 'overview', label: 'Visão geral', icon: 'license' },
  { id: 'admission', label: 'Admissão', icon: 'devices' },
  { id: 'management', label: 'Gestão da licença', icon: 'settings' },
  { id: 'offline', label: 'Operações offline', icon: 'download' },
];

export function LicensePage() {
  usePageTitle('Licença');
  const [params] = useSearchParams();
  const notify = useNotify();
  const status = useAsync((signal) => licenseApi.status(signal), []);
  const [dialog, setDialog] = useState(false);
  const l = status.data;
  const installed = !!l && l.state !== 'none';
  const { reload } = status;
  useEffect(() => {
    if (!l?.sync?.enabled || dialog) return;
    const { running, next_at: next } = l.sync;
    const delay = running || !next ? 5000 : Math.max(5000, Math.min(60_000, Date.parse(next) - Date.now() + 2000));
    const handle = window.setInterval(reload, delay);
    return () => window.clearInterval(handle);
  }, [l?.sync, dialog, reload]);
  const current = SECTIONS.find((item) => item.id === params.get('section')) ?? SECTIONS[0];
  const section = current.id;
  const update = (next: LicenseStatus) => status.setData(() => next);

  return (
    <>
      <PageHeader title="Licença" icon="license"
        breadcrumbs={[{ label: 'Licença', to: '/license' }, { label: current.label }]}
        backTo={current === SECTIONS[0] ? false : '/license'}
        actions={l ? <Button variant="primary" onClick={() => setDialog(true)}>
          {installed ? 'Atualizar licença' : 'Adicionar licença'}
        </Button> : null} />
      <AdminSections label="Seções da licença" path="/license" sections={SECTIONS} active={section}>
        <Loadable state={status} loadingText="Carregando a licença…">
          {(data) => {
            const attention = attentionText(data);
            const admission = data.seat.admission.state !== 'open' ? admissionText(data) : null;
            return (
              <>
                {admission ? (
                  <div className={`state ${data.seat.admission.state === 'grace' ? 'state-warning' : 'state-error'} license-alert`}
                    role="status" data-testid="admission-alert">
                    <Icon name="warning" /> <span>{admission}</span>
                  </div>
                ) : null}
                {attention ? (
                  <div className={`state ${data.over_limit || data.state !== 'grace' ? 'state-error' : 'state-warning'} license-alert`} role="status">
                    <Icon name="warning" /> <span>{attention}</span>
                  </div>
                ) : null}
                {section === 'overview' ? (
                  <>
                    <div className="license-overview"><UsageCard l={data} /><SummaryCard l={data} /></div>
                    <FeaturesCard l={data} />
                    {data.state === 'none' ? <p><a href={data.signup_url || SEGARK_URL} target="_blank" rel="noopener noreferrer">
                      Crie a conta e tire a licença gratuita <Icon name="external" size={12} />
                    </a></p> : null}
                  </>
                ) : null}
                {section === 'admission' ? (
                  <>
                    <EnforcementCard l={data} onChange={update} />
                    <details className="details license-admission-guide">
                      <summary>Consultar todos os estados de admissão</summary>
                      <StatesCard l={data} />
                    </details>
                  </>
                ) : null}
                {section === 'management' ? (
                  <>
                    <LicenseSyncCard license={data} onChange={update} />
                    <LicenseDetails l={data} actions={installed ? (
                      <ConfirmButton
                        label="Remover licença"
                        title="Remover a licença desta instalação?"
                        tone="danger"
                        typeToConfirm="REMOVER"
                        description="A proteção dos agentes continua ativa. O download, as atualizações e a inteligência da SEGARK ficam suspensos até a instalação de uma nova licença."
                        onConfirm={() => licenseApi.remove()}
                        onDone={(next) => {
                          notify('success', 'Licença removida.');
                          update(next as LicenseStatus);
                        }}
                      />
                    ) : null} />
                    <MaintenanceCard l={data} onChange={update} />
                    <PricingCard l={data} />
                  </>
                ) : null}
                {section === 'offline' ? (
                  <>
                    <InstallationCard l={data} />
                    <BundleCard onImported={update} />
                    <UsageReportCard />
                    <AirgapCard onDone={status.reload} />
                  </>
                ) : null}
              </>
            );
          }}
        </Loadable>
      </AdminSections>
      {dialog && l ? (
        <LicenseDialog replacing={installed} sync={l.sync} onClose={() => setDialog(false)} onSaved={(next) => {
          setDialog(false);
          notify('success', 'Licença salva.');
          update(next);
        }} />
      ) : null}
    </>
  );
}
