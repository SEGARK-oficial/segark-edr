import { useId } from 'react';
import { Link } from 'react-router';
import { licenseApi, type LicenseStatus, type LicenseSync } from '../../api/license';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Card, KeyValue, Time } from '../../components/ui';

const CONNECTED = 'O portal vincula esta instalação à sua conta, valida a licença e atualiza a capacidade a cada 6 horas. Recebe a identificação da instalação e da licença, a chave pública, a versão e contagens de endpoints. Nomes, usuários e eventos ficam aqui.';
const LOCAL = 'A licença é verificada localmente. Use Operações offline para renovar ou enviar um relatório por arquivo.';

const ERRORS: Record<string, string> = {
  refused: 'O portal recusou a licença. Confira a situação da assinatura e a validade no portal.',
  conflict: 'O vínculo ou a sequência do relatório diverge do portal. Confira a instalação cadastrada antes de substituir a licença.',
  invalid_bundle: 'A atualização não passou na verificação local. Confira as chaves do emissor e o relógio do servidor.',
  network: 'Não foi possível acessar www.segark.com. Verifique a saída HTTPS do servidor.',
  identity: 'Não foi possível usar a chave da instalação. Confira a configuração do servidor.',
  local_license: 'A licença local não permite sincronização. Confira a validade e instale uma licença SEGARK EDR atual.',
  rate_limit: 'O portal pediu uma pausa. A sincronização será retomada automaticamente.',
  invalid_response: 'O portal não confirmou os dados esperados. A sincronização será repetida.',
  missing_report: 'O relatório pendente não está no histórico local. Confira a restauração do banco com o suporte.',
};

function SyncState({ sync }: { sync: LicenseSync }) {
  if (!sync.allowed) return <>Desativada no servidor</>;
  if (!sync.enabled) return <>Somente local</>;
  if (sync.overdue) return <>Sincronização atrasada</>;
  if (sync.running) return <>Sincronizando…</>;
  if (sync.error) return <>{sync.pending_seq ? 'Relatório pendente' : 'Falha na validação'}</>;
  if (!sync.sent_at) return <>Aguardando o primeiro envio</>;
  return <>Sincronizada</>;
}

export function SyncSummary({ sync }: { sync: LicenseSync }) {
  return (
    <span role="status">
      <Link to="/license?section=management"><SyncState sync={sync} /></Link>
    </span>
  );
}

export function SyncChoice({ sync, value, disabled, onChange }: {
  sync: LicenseSync;
  value: boolean;
  disabled: boolean;
  onChange: (checked: boolean) => void;
}) {
  const hint = useId();
  if (!sync.allowed) return <p>O servidor desativou a sincronização de licença. {LOCAL}</p>;
  return (
    <div className="license-sync-choice">
      <label className="checkbox">
        <input type="checkbox" checked={value} disabled={disabled} aria-describedby={hint}
          onChange={(e) => onChange(e.currentTarget.checked)} />
        Sincronizar a licença com o portal SEGARK
      </label>
      <p id={hint} className="muted small">{value ? CONNECTED : LOCAL}</p>
    </div>
  );
}

export function LicenseSyncCard({ license, onChange }: { license: LicenseStatus; onChange: (next: LicenseStatus) => void }) {
  const notify = useNotify();
  const sync = license.sync;
  if (!sync || license.state === 'none') return null;
  const action = sync.enabled ? 'Desativar sincronização' : 'Ativar sincronização';
  return (
    <Card title="Sincronização com o portal" className="license-sync"
      actions={sync.allowed && (sync.enabled || (license.licensed && license.jti)) ? (
        <ConfirmButton label={action} title={action + ' nesta instalação?'} confirmLabel={action}
          description={sync.enabled
            ? 'Os próximos envios e as atualizações automáticas da licença serão cancelados. Os agentes continuam protegidos. Você pode reativar a sincronização aqui.'
            : CONNECTED}
          onConfirm={() => licenseApi.setSync(!sync.enabled)}
          onDone={(result) => {
            onChange(result as LicenseStatus);
            notify('success', sync.enabled ? 'Sincronização desativada.' : 'Sincronização agendada.');
          }} />
      ) : null}
    >
      <p role="status"><strong><SyncState sync={sync} /></strong></p>
      {sync.enabled ? (
        <>
          <KeyValue items={[
            ['Última validação no portal', <Time key="validation" value={sync.validated_at} fallback="Ainda não confirmada" />],
            ['Último envio de uso confirmado', <Time key="report" value={sync.sent_at} fallback="Nenhum" />],
            ['Próxima tentativa', sync.running ? 'Em andamento' : <Time key="next" value={sync.next_at} />],
          ]} />
          {sync.error || sync.overdue ? (
            <p className="inline-error" role="status">
              {sync.overdue ? 'Confira se o serviço da API está em execução.' :
                ERRORS[sync.error ?? ''] ?? 'Portal indisponível. Uma nova tentativa foi agendada.'}
              {sync.pending_seq ? ` O relatório nº ${sync.pending_seq} aguarda confirmação.` : ''}
              {' '}Os agentes instalados continuam protegidos.
            </p>
          ) : null}
          <p className="muted small">Validação e envio de contagens a cada 6 horas. Horários locais do navegador.</p>
        </>
      ) : (
        <p>Validação local, sem envio automático de uso. Para renovar por arquivo, abra{' '}
          <Link to="/license?section=offline">Operações offline</Link>.</p>
      )}
    </Card>
  );
}
