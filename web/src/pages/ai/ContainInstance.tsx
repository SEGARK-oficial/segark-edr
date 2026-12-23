import { Link, useNavigate } from 'react-router';
import { aiApi, type ContainmentOrder } from '../../api/ai';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { roleHint } from '../../components/RoleGate';
import { Mono } from '../../components/ui';
import { containmentHref, newResponseHref } from '../../lib/routes';
import { parseInstance } from './aiLabels';

/**
 * "Conter a instância…": the first step of the AI instance containment, from a detection that names one
 * (`ai_instance`, rules `by: mark_origin`). It only prepares: the agent simulates (`dryRun`) and returns the plan;
 * nothing is done on the host until a second operator authorizes it on the order's page.
 */
export function ContainInstanceButton({
  deviceId,
  detectionId,
  instance,
  hostname,
  ruleTitle,
  small,
}: {
  deviceId: string;
  detectionId: string;
  instance: string;
  hostname?: string | null;
  ruleTitle?: string;
  small?: boolean;
}) {
  const auth = useAuth();
  const navigate = useNavigate();
  const parsed = parseInstance(instance);
  if (!parsed || !detectionId) return null;
  if (!auth.can('responder')) {
    return <span className="muted small">{roleHint('responder', 'para conter a instância')}</span>;
  }
  return (
    <ConfirmButton
      label="Conter a instância…"
      small={small}
      quietTrigger
      tone="primary"
      title="Preparar a contenção da instância de IA"
      confirmLabel="Simular no host"
      description={
        <>
          <p>
            Alvo: a instância do agente de IA com raiz no <strong>PID {parsed.pid}</strong>
            {hostname ? (
              <>
                {' '}
                em <strong>{hostname}</strong>
              </>
            ) : null}
            {ruleTitle ? <>, apontada pela regra “{ruleTitle}”</> : null}. <Mono title="Identidade da raiz: boot, PID e início">{instance}</Mono>
          </p>
          <p>
            Este passo só simula: o agente devolve o plano (os processos da árvore, o app e o que fica protegido) e nada é
            encerrado. Depois, um segundo operador autoriza e só então a ordem é executada.
          </p>
        </>
      }
      reason={{ label: 'Motivo (vai para a auditoria e para o autorizador)', minLength: 4, maxLength: 500, placeholder: 'Ex.: IR-2026-014, exfiltração pelo agente' }}
      onConfirm={(reason) => aiApi.prepare({ device_id: deviceId, detection_id: detectionId, reason })}
      onDone={(result) => navigate(containmentHref((result as ContainmentOrder).id))}
    />
  );
}

/**
 * "Resposta coordenada…": prepara a ordem central (fase 3C) que contém o agente no gateway, no endpoint e na
 * identidade, a partir desta detecção ou desta identidade. Só para quem pode responder; leva à preparação, que só
 * simula.
 */
export function CoordinatedResponseLink({
  from,
  small,
}: {
  from: Parameters<typeof newResponseHref>[0];
  small?: boolean;
}) {
  const auth = useAuth();
  if (!auth.can('responder')) return null;
  return (
    <Link className={small ? 'btn btn-small' : 'btn'} to={newResponseHref(from)}>
      Resposta coordenada…
    </Link>
  );
}
