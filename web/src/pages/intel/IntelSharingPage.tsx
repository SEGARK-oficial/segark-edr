import { useState } from 'react';
import { ScopeBadge } from '../../components/ScopeBadge';
import { intelApi, type IntelLevel, type IntelSharing, type IntelTerms } from '../../api/intel';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Badge, Card, KeyValue, Loadable, Mono, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';

const ERASURE_TEXT: Record<IntelSharing['erasure_state'], string> = {
  none: '—',
  pending: 'Pedido de apagamento enviado; aguardando confirmação da SEGARK',
  done: 'Apagamento confirmado pela SEGARK',
  failed: 'O apagamento ainda não foi confirmado; a plataforma tenta de novo sozinha',
};

function StatusCard({ sharing, terms }: { sharing: IntelSharing; terms: IntelTerms }) {
  const levelName = terms.levels.find((l) => l.level === sharing.level)?.name ?? String(sharing.level);
  return (
    <Card title="Situação">
      <KeyValue
        items={[
          ['Nível atual', <Badge key="l" tone={sharing.level ? 'info' : 'neutral'}>{`${sharing.level}: ${levelName}`}</Badge>],
          ['Termos aceitos', sharing.terms_version ? <Mono key="t">{sharing.terms_version}</Mono> : '—'],
          ['Aceito por', sharing.accepted_by?.username ?? '—'],
          ['Aceito em', <Time key="a" value={sharing.accepted_at} />],
          ['Revogado em', <Time key="r" value={sharing.revoked_at} />],
          ['Último envio sem erro', <Time key="e" value={sharing.last_export_at} />],
          ['Último erro de envio', sharing.last_export_error ?? '—'],
          ['Apagamento na SEGARK', ERASURE_TEXT[sharing.erasure_state]],
          [
            'Lotes (30 dias)',
            `${sharing.batches_30d.sent ?? 0} enviados, ${(sharing.batches_30d.pending ?? 0) + (sharing.batches_30d.failed ?? 0)} aguardando, ${sharing.batches_30d.discarded ?? 0} descartados`,
          ],
        ]}
      />
      {sharing.terms_outdated ? (
        <p className="inline-error" role="status">
          Há uma versão nova dos termos ({sharing.current_terms_version}). O envio continua sob a versão aceita até um
          administrador aceitar a nova.
        </p>
      ) : null}
      {!sharing.configured ? (
        <p className="muted small">
          Esta instalação ainda não está configurada para compartilhar (faltam: {sharing.missing.join(', ')}). Os termos
          podem ser lidos, mas o aceite fica indisponível até o operador configurar.
        </p>
      ) : null}
    </Card>
  );
}

function TermsCard({ terms }: { terms: IntelTerms }) {
  return (
    <Card title={terms.title} subtitle={`Versão ${terms.version}`}>
      <div className="stack">
        {terms.sections.map((s) => (
          <section key={s.heading}>
            <h3>{s.heading}</h3>
            <p>{s.body}</p>
          </section>
        ))}
      </div>
    </Card>
  );
}

function AcceptCard({ sharing, terms, onChange }: { sharing: IntelSharing; terms: IntelTerms; onChange: () => void }) {
  const notify = useNotify();
  const [level, setLevel] = useState<IntelLevel>(sharing.level || 1);
  const [read, setRead] = useState(false);
  const blocked = !sharing.configured || sharing.erasure_state === 'pending' || sharing.erasure_state === 'failed';
  const chosen = terms.levels.find((l) => l.level === level);
  return (
    <Card title={sharing.level ? 'Mudar o nível ou revogar' : 'Aceitar e escolher o nível'}>
      <fieldset className="stack">
        <legend className="small">Nível de compartilhamento</legend>
        {terms.levels
          .filter((l) => l.level > 0)
          .map((l) => (
            <label key={l.level} className="checkbox">
              <input
                type="radio"
                name="intel-level"
                value={l.level}
                checked={level === l.level}
                onChange={() => setLevel(l.level)}
              />
              <span>
                <strong>
                  {l.level}: {l.name}
                </strong>
                <span className="muted small"> {l.summary}</span>
              </span>
            </label>
          ))}
      </fieldset>
      <label className="checkbox">
        <input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} />
        <span>Li os termos da versão {terms.version} e aceito em nome deste cliente.</span>
      </label>
      <div className="row">
        <ConfirmButton
          label={sharing.level ? 'Salvar nível' : 'Aceitar e ativar'}
          title={`Compartilhar no nível ${level}?`}
          tone="primary"
          disabled={!read || blocked || (level === sharing.level && !sharing.terms_outdated)}
          disabledReason={
            blocked
              ? 'Indisponível: instalação não configurada ou apagamento anterior ainda não confirmado.'
              : 'Leia e marque o aceite dos termos; escolha um nível diferente do atual.'
          }
          description={<p>{chosen?.summary}</p>}
          onConfirm={() => intelApi.accept(level, terms.version)}
          onDone={() => {
            notify('success', 'Consentimento registrado. O próximo ciclo do exportador já usa este nível.');
            setRead(false);
            onChange();
          }}
        />
        {sharing.level ? (
          <ConfirmButton
            label="Revogar"
            title="Revogar o compartilhamento e pedir o apagamento?"
            tone="danger"
            typeToConfirm="REVOGAR"
            description={
              <p>
                O envio para agora, o que não foi enviado é descartado e a SEGARK recebe o pedido de apagamento: os
                metadados deste cliente são apagados e as amostras já recebidas são desvinculadas (continuam na coleção
                de análise da SEGARK, sem ligação com este cliente). A reputação volta a usar só as listas e a frota
                deste cliente.
              </p>
            }
            onConfirm={() => intelApi.revoke()}
            onDone={() => {
              notify('success', 'Compartilhamento revogado.');
              onChange();
            }}
          />
        ) : null}
      </div>
    </Card>
  );
}

/** Configurações → Compartilhar inteligência com a SEGARK (admin changes; analysts read). */
export function IntelSharingPage() {
  usePageTitle('Compartilhar inteligência');
  const auth = useAuth();
  const terms = useAsync((signal) => intelApi.terms(signal), []);
  const sharing = useAsync((signal) => intelApi.sharing(signal), []);
  return (
    <>
      <PageHeader
        title="Compartilhar inteligência com a SEGARK"
        subtitle="Opcional e revogável. Desligado, nada sai desta plataforma."
        icon="reputation"
        breadcrumbs={[{ label: 'Configurações', to: '/settings' }, { label: 'Compartilhar inteligência' }]}
        meta={<ScopeBadge scope="organization" />}
      />
      <Loadable state={terms}>
        {(t) => (
          <Loadable state={sharing}>
            {(s) => (
              <div className="stack">
                <StatusCard sharing={s} terms={t} />
                <TermsCard terms={t} />
                {auth.can('admin') ? <AcceptCard sharing={s} terms={t} onChange={sharing.reload} /> : null}
              </div>
            )}
          </Loadable>
        )}
      </Loadable>
    </>
  );
}

/** Level 3: "Enviar para análise" on an alert that names a file (shown only when sharing is at level 3). */
export function SendForAnalysis({ alertId }: { alertId: string }) {
  const auth = useAuth();
  const notify = useNotify();
  const subs = useAsync((signal) => intelApi.submissions(alertId, signal), [alertId]);
  if (!subs.data || subs.data.level < 3) return null;
  const current = subs.data.items[0];
  const STATE: Record<string, string> = {
    queued: 'Na fila para envio',
    sent: 'Enviado à SEGARK',
    failed: 'Falhou',
    discarded: 'Descartado',
  };
  return (
    <div className="stack">
      {current ? (
        <p className="small">
          Análise na SEGARK: <Badge tone={current.state === 'sent' ? 'success' : 'neutral'}>{STATE[current.state]}</Badge>
          {current.error ? <span className="muted"> ({current.error})</span> : null}
        </p>
      ) : null}
      {auth.can('responder') && (!current || current.state === 'failed' || current.state === 'discarded') ? (
        <ConfirmButton
          label="Enviar para análise"
          title="Enviar este arquivo para análise na SEGARK?"
          small
          description={
            <p>
              Só arquivos já coletados para a plataforma (Coletar arquivo ou da quarentena), executáveis ou scripts de até
              32 MiB. Documentos nunca são enviados.
            </p>
          }
          onConfirm={() => intelApi.submit(alertId)}
          onDone={() => {
            notify('success', 'Arquivo na fila de envio para análise.');
            subs.reload();
          }}
        />
      ) : null}
    </div>
  );
}
