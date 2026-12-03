/**
 * In-app addresses of the pages reached in context (device, logs), built in one place so that every
 * link follows the same layout. Everything starts from the device or the detection: the console has no
 * standalone screens for processes, response actions or Live Response: the process tree is a tab of
 * the device, Live Response starts from the device, and the recorded actions, terminal sessions and audit trail live together in "Auditoria e histórico".
 */

const enc = encodeURIComponent;

export const deviceHref = (deviceId: string) => `/devices/${enc(deviceId)}`;

/** The device's "Contêineres" tab. */
export const deviceContainersHref = (deviceId: string) =>
  `${deviceHref(deviceId)}?tab=containers`;

/** The fleet's containers of one image (`null`: the unknown image, `image=-`), in the "Contêineres" page. */
export function imageContainersHref(
  image: string | null,
  days?: number,
): string {
  const p = new URLSearchParams({ image: image || "-" });
  if (days && days !== 7) p.set("days", String(days));
  return `/containers?${p.toString()}`;
}

/** The "Imagens" tab of the "Contêineres" page searching for one image. */
export const imageSearchHref = (image: string) =>
  `/containers?${new URLSearchParams({ tab: "images", q: image }).toString()}`;

export interface ProcessTreeTarget {
  pid?: string | null;
  /** Exact process (contract deteccao-contexto); with `alert`, the alert's lineage is the ancestry. */
  guid?: string | null;
  alert?: string | null;
  /** PIDs are reused: the moment picks the right instance. */
  at?: string | null;
}

/** The query of the device's "Processos" tab (`tab=processes`) for one process. */
export function processTreeParams(target: ProcessTreeTarget): URLSearchParams {
  const p = new URLSearchParams({ tab: "processes" });
  if (target.pid) p.set("pid", target.pid);
  if (target.guid) p.set("guid", target.guid);
  if (target.guid && target.alert) p.set("alert", target.alert);
  if (target.at) p.set("at", target.at);
  return p;
}

/** The process tree of one process, in the device's "Processos" tab. */
export const processTreeHref = (deviceId: string, target: ProcessTreeTarget) =>
  `${deviceHref(deviceId)}?${processTreeParams(target).toString()}`;

/** "Cadeia de processos pais de um PID" (Consultas ao vivo) for one PID: the host's process table now, up to the
 *  root. The PID may already belong to another process: the analyst compares the start with the one expected. */
export function liveAncestryHref(
  pid: number | string,
  os: "linux" | "windows",
): string {
  const p = new URLSearchParams({ "v.pid": String(pid), os });
  return `/investigation/live-discover/query/${enc("hunt:triage_process_ancestry")}?${p.toString()}`;
}

/** História do incidente from a detection (its actor process, the alert's lineage and chain). */
export const alertStoryHref = (alertId: string) =>
  `/alerts/${enc(alertId)}/story`;

/** História do incidente from one process of a device (exact, by guid). */
export function processStoryHref(
  deviceId: string,
  target: { guid: string; alert?: string | null; at?: string | null },
): string {
  const p = new URLSearchParams({ guid: target.guid });
  if (target.alert) p.set("alert", target.alert);
  if (target.at) p.set("at", target.at);
  return `${deviceHref(deviceId)}/story?${p.toString()}`;
}

/** The Live Response console of a device (reached from the device page). */
export const liveResponseHref = (deviceId: string) =>
  `${deviceHref(deviceId)}/live-response`;

/** The action and session tabs of "Auditoria e histórico". */
export const RESPONSE_PATH = "/response";
/** The audit trail tab of "Auditoria e histórico" (administrators). */
export const AUDIT_PATH = "/audit";
export const LOGS_LABEL = "Auditoria e histórico";
/** "Excluídos" (Administração): deleted detections, cases and devices, restorable within the retention, and the
 *  deletions waiting for a second administrator. */
export const TRASH_PATH = "/trash";

export type ResponseTab = "actions" | "sessions";
export type LogsTab = "audit" | ResponseTab;

/** An operational history tab, with its filters (e.g. `device_id`). */
export function responseHref(
  tab: ResponseTab,
  filters: Record<string, string | null | undefined> = {},
): string {
  const p = new URLSearchParams({ tab });
  for (const [k, v] of Object.entries(filters)) if (v) p.set(k, v);
  return `${RESPONSE_PATH}?${p.toString()}`;
}

/** A history tab with its filters. Each old address remains a valid entry point. */
export function logsHref(
  tab: LogsTab,
  filters: Record<string, string | null | undefined> = {},
): string {
  if (tab !== "audit") return responseHref(tab, filters);
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(filters)) if (v) p.set(k, v);
  const query = p.toString();
  return query ? `${AUDIT_PATH}?${query}` : AUDIT_PATH;
}

/** The detail of one remote action. */
export const actionHref = (actionId: string) =>
  `${RESPONSE_PATH}/actions/${enc(actionId)}`;
