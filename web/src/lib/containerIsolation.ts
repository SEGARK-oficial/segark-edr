/**
 * Network isolation of ONE container (agent contract `sensor_wire::container_isolation`): the texts and the
 * payload rules the console shares between the alert card, the device's "Contêineres" tab and the action menu.
 * The agent and the API apply the real rules; this only catches the obvious before sending.
 */
import { checkExclusion, EXCLUSION_RULE } from '../pages/response/ResponseActionsPanel';
import { lines } from './format';

/** The same exception rule as the host isolation (backend `exclusion_cidr_error`). */
export const CONTAINER_EXCLUSION_RULE = EXCLUSION_RULE;

export const CONTAINER_ISOLATION_WARNING =
  'O contêiner perde a rede (exceto loopback e as exceções). O host e os outros contêineres não são afetados. ' +
  'No Kubernetes o orquestrador pode recriar o pod, e a réplica nova não herda o isolamento.';
export const CONTAINER_CONFIRM_NOTE = 'O estado só muda depois que o agente confirmar.';

const OCI_RE = /^[0-9a-f]{12,64}$/;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;

/** The agent's `parse_selector`: an OCI id (12 to 64 lowercase hex) or an LXC/nspawn name; short hex is refused. */
export function containerIdError(id: string): string | null {
  if (!id) return 'Informe o id do contêiner.';
  if (OCI_RE.test(id)) return null;
  if (!NAME_RE.test(id)) return 'Use o id do contêiner (12 a 64 hexadecimais) ou o nome (letras, dígitos, _ . -).';
  if (/^[0-9a-f]+$/.test(id)) return 'Id curto demais: use ao menos os 12 primeiros caracteres.';
  return null;
}

/** Payload of an isolation (the platform stamps `expiresAt` from `durationSeconds` with its own clock). */
export function buildContainerIsolation(
  containerId: string,
  exclusionsText: string,
  duration: string,
): { payload: Record<string, unknown> } | { error: string } {
  const id = containerId.trim();
  const idError = containerIdError(id);
  if (idError) return { error: idError };
  const exclusions = lines(exclusionsText);
  if (exclusions.length > 64) return { error: 'No máximo 64 exceções.' };
  for (const e of exclusions) {
    const problem = checkExclusion(e);
    if (problem) return { error: problem.replace('Exclusão', 'Exceção') };
  }
  return {
    payload: {
      containerId: id,
      enabled: true,
      ...(exclusions.length ? { exclusions } : {}),
      ...(duration ? { durationSeconds: Number(duration) } : {}),
    },
  };
}

/** Payload of a release: only the id (the agent refuses exceptions or a deadline on it). */
export function buildContainerRelease(containerId: string): { payload: Record<string, unknown> } | { error: string } {
  const id = containerId.trim();
  const idError = containerIdError(id);
  return idError ? { error: idError } : { payload: { containerId: id, enabled: false } };
}
