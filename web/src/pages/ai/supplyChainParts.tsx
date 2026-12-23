import { useId, type ReactNode } from 'react';
import { Link } from 'react-router';
import type { AiRisk, Provenance } from '../../api/ai';
import { supplyChainApi } from '../../api/aiSupplyChain';
import { CopyButton } from '../../components/CopyButton';
import { Icon } from '../../components/icons';
import { Badge, KeyValue, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { aiHref } from '../../lib/routes';
import {
  ANALYSIS_LABEL,
  ANALYSIS_WHY,
  ASPECT_UNKNOWN,
  ASSESSMENT_STATUS_LABEL,
  ASSESSMENT_STATUS_TONE,
  IDENTITY_LABEL,
  IDENTITY_TONE,
  IDENTITY_WHY,
  INTEGRITY_LABEL,
  ORIGIN_LABEL,
  RISK_LABEL,
  RISK_TONE,
  TRIGGER_LABEL,
  analysisIncomplete,
  aspectLabel,
  signalLabel,
} from './aiLabels';

/**
 * Peças da cadeia de suprimentos de IA (fase 5) usadas no inventário, nas mudanças e nas reavaliações: a garantia da
 * identidade, o sha256, os sinais, o estado da análise e a procedência. Tudo é opcional: o agente anterior não manda.
 */

export function RiskText({ risk }: { risk: AiRisk | string }) {
  if (!risk) return <span className="muted">não classificado</span>;
  const label = RISK_LABEL[risk as Exclude<AiRisk, ''>] ?? risk;
  const tone = RISK_TONE[risk as AiRisk];
  return tone ? <Badge tone={tone}>Risco {label.toLowerCase()}</Badge> : <span>{label}</span>;
}

/** "Identidade verificada", "Identidade só pelo nome"... (`plain`: só o rótulo, quando a chave já diz o que é). */
export function IdentityBadge({ identity, plain }: { identity: string | undefined | null; plain?: boolean }) {
  if (!identity) return null;
  const label = IDENTITY_LABEL[identity] ?? identity;
  return (
    <Badge tone={IDENTITY_TONE[identity] ?? 'neutral'} title={IDENTITY_WHY[identity]}>
      {plain ? label : `Identidade ${label.toLowerCase()}`}
    </Badge>
  );
}

/** A análise não leu tudo: sempre visível (nunca "sem risco" por omissão). */
export function AnalysisFlag({ analysis }: { analysis: string | undefined | null }) {
  if (!analysisIncomplete(analysis)) return null;
  const label = ANALYSIS_LABEL[analysis!] ?? analysis;
  return (
    <span className="ai-source-flag" title={ANALYSIS_WHY[analysis!]}>
      <Icon name="warning" size={12} /> Análise: {String(label).toLowerCase()}
    </span>
  );
}

/** O aviso longo da análise incompleta (painéis). */
export function AnalysisNote({ analysis }: { analysis: string | undefined | null }) {
  if (!analysisIncomplete(analysis)) return null;
  return (
    <p className="state state-warning" role="note">
      <strong>Análise {(ANALYSIS_LABEL[analysis!] ?? analysis!).toLowerCase()}.</strong> {ANALYSIS_WHY[analysis!] ?? ''} A ausência de
      um sinal não quer dizer que o ativo não tem risco.
    </p>
  );
}

export function AnalysisText({ analysis }: { analysis: string | undefined | null }) {
  if (!analysis) return null;
  const label = ANALYSIS_LABEL[analysis] ?? analysis;
  return analysisIncomplete(analysis) ? <Badge tone="warning">{label}</Badge> : <span>{label}</span>;
}

export function SignalList({ signals, label = 'Sinais' }: { signals: string[] | undefined | null; label?: string }) {
  if (!signals || signals.length === 0) return null;
  return (
    <ul className="ai-signals" aria-label={label}>
      {signals.map((s) => (
        <li key={s} title={s}>
          {signalLabel(s)}
        </li>
      ))}
    </ul>
  );
}

const short = (v: string, n = 16) => (v.length > n ? `${v.slice(0, n)}…` : v);

/** O sha256, curto (o valor inteiro no título e no botão de copiar). */
export function Sha256({ value, copy }: { value: string | null | undefined; copy?: boolean }) {
  if (!value) return null;
  return (
    <span className="ai-hash">
      <Mono title={value}>{short(value)}</Mono>
      {copy ? <CopyButton value={value} label="Copiar o SHA-256" className="btn btn-small" /> : null}
    </span>
  );
}

/** O que mudou; lista vazia = a mudança existe e o motivo é desconhecido. */
export function AspectText({ aspects }: { aspects: string[] | undefined }) {
  if (aspects === undefined) return null;
  return aspects.length ? <>{aspects.map(aspectLabel).join(', ')}</> : <span className="muted">{ASPECT_UNKNOWN}</span>;
}

function ListOrNull({ items, mono }: { items: ReactNode[]; mono?: boolean }) {
  if (items.length === 0) return null;
  return (
    <ul className={`ai-plain-list${mono ? ' mono' : ''}`}>
      {items.map((i, n) => (
        <li key={n}>{i}</li>
      ))}
    </ul>
  );
}

/** A procedência (`provenance/1`): só as linhas que a origem declarou, e a assinatura sempre "não verificada". */
export function ProvenanceSection({ p }: { p: Provenance | null | undefined }) {
  const id = useId();
  if (!p) return null;
  const rows: [ReactNode, ReactNode][] = [
    ['Origem', p.origin ? ORIGIN_LABEL[p.origin] ?? p.origin : null],
    ['Editor', p.publisher || null],
    ['Pacote', p.package ? <Mono key="pk">{p.package}</Mono> : null],
    ['Versão', p.version ? <Mono key="v">{p.version}</Mono> : null],
    ['Repositório', p.repository ? <Mono key="r">{p.repository}</Mono> : null],
    ['Revisão', p.revision ? <Mono key="rv" title={p.revision}>{short(p.revision, 12)}</Mono> : null],
    ['Integridade', p.integrity ? INTEGRITY_LABEL[p.integrity] ?? p.integrity : null],
    ['Digest declarado', p.declared_sha256 ? <Sha256 key="d" value={p.declared_sha256} /> : null],
    ['Garantia', p.assurance ? <IdentityBadge key="a" identity={p.assurance} plain /> : null],
    [
      'Dependências declaradas',
      p.dependencies && p.dependencies.length ? (
        <ListOrNull key="dp" mono items={p.dependencies.map((d) => `${d.name}${d.version ? `@${d.version}` : ''}`)} />
      ) : null,
    ],
    ['Permissões', p.permissions && p.permissions.length ? <ListOrNull key="pm" mono items={p.permissions} /> : null],
    ['Evidência', p.evidence && p.evidence.length ? p.evidence.join(', ') : null],
    ['Regras', p.rules ? <Mono key="ru">{p.rules}</Mono> : null],
  ];
  return (
    <section className="ai-panel-section" aria-labelledby={id}>
      <h3 id={id} className="ai-section-title">
        Procedência
      </h3>
      <KeyValue items={[...rows.filter(([, v]) => v !== null && v !== undefined && v !== ''), ['Assinatura', 'não verificada']]} />
      <p className="muted small">
        Só as dependências declaradas na configuração; a árvore de dependências do pacote não é resolvida. A assinatura do pacote não é
        conferida.
      </p>
    </section>
  );
}

/** As avaliações de um ativo (painel do inventário), com o caminho para a aba da cadeia de suprimentos. */
export function AssetAssessments({ deviceId, subjectKey }: { deviceId: string; subjectKey: string }) {
  const page = useAsync((signal) => supplyChainApi.assessments({ device_id: deviceId, subject_key: subjectKey, limit: 10 }, signal), [deviceId, subjectKey]);
  const href = aiHref('cadeia', { device_id: deviceId, subject_key: subjectKey });
  const id = useId();
  return (
    <section className="ai-panel-section" aria-labelledby={id}>
      <h3 id={id} className="ai-section-title">
        Avaliações
      </h3>
      <Loadable state={page} skeleton="lines">
        {(d) =>
          !d.available && d.items.length === 0 ? (
            <p className="muted small">O Data Lake está indisponível agora; as avaliações aparecem quando ele voltar.</p>
          ) : d.items.length === 0 ? (
            <p className="muted small">Nenhuma reavaliação deste ativo: ela abre quando a dependência, o conteúdo, os sinais ou as permissões mudam.</p>
          ) : (
            <ul className="ai-plain-list ai-assess-list">
              {d.items.map((a) => (
                <li key={a.id}>
                  <Link to={aiHref('cadeia', { aval: a.id, device_id: deviceId, subject_key: subjectKey })}>
                    <Badge tone={ASSESSMENT_STATUS_TONE[a.status] ?? 'neutral'}>{ASSESSMENT_STATUS_LABEL[a.status] ?? a.status}</Badge>{' '}
                    {TRIGGER_LABEL[a.trigger] ?? a.trigger}
                  </Link>{' '}
                  <span className="muted small">
                    <Time value={a.opened_at} />
                    {a.changed.length ? ` · ${a.changed.map(aspectLabel).join(', ')}` : ''}
                  </span>
                </li>
              ))}
            </ul>
          )
        }
      </Loadable>
      <p className="small">
        <Link to={href}>Abrir na cadeia de suprimentos</Link>
      </p>
    </section>
  );
}
