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

/** Policies live in two places, like the endpoint/server split of the other consoles: one list per device type. */
export type PolicyDeviceClass = "server" | "workstation";
const POLICY_CLASS_SEGMENT: Record<PolicyDeviceClass, string> = { server: "servers", workstation: "workstations" };

/** The list of one device type, optionally on one policy type tab. */
export function policyListHref(deviceType: PolicyDeviceClass, type?: string): string {
  const base = `/policies/${POLICY_CLASS_SEGMENT[deviceType]}`;
  return type && type !== "threat_protection" ? `${base}?type=${enc(type)}` : base;
}

/** One policy, under the list of its device type (`/policies/:id` redirects here once the policy is loaded). */
export const policyHref = (id: string, deviceType: PolicyDeviceClass = "server") =>
  `/policies/${POLICY_CLASS_SEGMENT[deviceType]}/${enc(id)}`;

export function policyClassFromSegment(segment: string | undefined): PolicyDeviceClass | null {
  return segment === "servers" ? "server" : segment === "workstations" ? "workstation" : null;
}

/** "Grupos de dispositivos" (Endpoints): the groups that policies target. */
export const GROUPS_PATH = "/groups";
/** Policy settings (the second administrator's approval). */
export const POLICY_SETTINGS_PATH = "/policies/settings";
/** The fleet's USB and peripherals: devices seen, events, exceptions. */
export const DEVICE_CONTROL_PATH = "/device-control";
/** The fleet's disk encryption: state per device and recovery keys. */
export const ENCRYPTION_PATH = "/encryption";

/** The AI area ("Governança de IA"): its five destinations and their tabs live in lib/aiRoutes.ts. */
export const AI_PATH = "/ai";
export { aiHref } from "./aiRoutes";
/** One AI instance containment order (its five steps). */
export const containmentHref = (orderId: string) => `${AI_PATH}/containments/${enc(orderId)}`;
/** The coordinated response orders (fase 3C): the list, latency and the automation state. */
export const responseOrdersHref = () => `${AI_PATH}/resposta?tab=coordenada`;
/** One coordinated response order (its five steps and the receipt per layer). */
export const responseOrderHref = (id: string) => `${AI_PATH}/resposta/${enc(id)}`;
/** Prepare a coordinated response from a detection on a host, or from an identity (principal or agent). */
export function newResponseHref(
  from:
    | { device: string; detection: string; instance?: string | null; host?: string | null }
    | { principal: string }
    | { agent: string },
): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(from)) if (v) p.set(k, String(v));
  return `${AI_PATH}/resposta/nova?${p.toString()}`;
}
/** One AI agent or non-human identity read from a provider (fase 3B): its authority, states and risk. */
export const identityHref = (kind: string, id: string) => `${AI_PATH}/identities/${enc(kind)}/${enc(id)}`;
/** The device's "IA e aplicativos" tab. */
export const deviceAiHref = (deviceId: string) => `${deviceHref(deviceId)}?tab=ai`;

/** Sessões de IA (investigação de conversas com IA): a lista, com os filtros na URL (`tab`, `days`, `user`, `risk`…). */
export const conversationsHref = (filters: Record<string, string | null | undefined> = {}) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(filters)) if (v) p.set(k, v);
  const q = p.toString();
  return q ? `${AI_PATH}/conversas?${q}` : `${AI_PATH}/conversas`;
};
/** Uma sessão de IA; `event` (`?evento=`) foca a mensagem na aba Conversa. */
export const conversationHref = (key: string, tab?: string, event?: string) => {
  const p = new URLSearchParams();
  if (tab) p.set("tab", tab);
  if (event) p.set("evento", event);
  const q = p.toString();
  return `${AI_PATH}/conversas/${enc(key)}${q ? `?${q}` : ""}`;
};
