/**
 * What the console shows depends on the device's operating system: the Linux sensor (eBPF, fanotify, BPF-LSM,
 * netfilter, systemd units, log sources) and the Windows agent (ETW, AMSI, minifilter/WFP drivers, Windows Firewall,
 * MSI, registry, Windows Server FIM) report different things. Every screen asks here instead of comparing
 * `device.os` by itself, so a card, a field, an action or a text of one system never shows on the other.
 *
 * `device.os` comes from the API (`linux` | `windows`, default `linux`: docs/features/windows-agent.md §1). An
 * alert carries `device_os` (the device's platform); an older API without it is inferred from the detection's
 * context (a Windows SID or integrity level, a `win:` process GUID) or stays unknown.
 */
import type { HealthCheck } from '../api/console';
import type { AlertContext } from '../api/types';
import { networkBlockUnavailable } from './networkBlock';

export type DeviceOs = 'linux' | 'windows';

/** The device's platform; a device without `os` is a Linux sensor (the API default and every older agent). */
export function deviceOs(device: { os?: string | null } | null | undefined): DeviceOs {
  return device?.os === 'windows' ? 'windows' : 'linux';
}

/** A platform value as received (`linux`, `windows`), or null when absent or unknown. */
export function parseOs(value: unknown): DeviceOs | null {
  return value === 'windows' || value === 'linux' ? value : null;
}

export function isWindows(device: { os?: string | null } | null | undefined): boolean {
  return deviceOs(device) === 'windows';
}

export function isLinux(device: { os?: string | null } | null | undefined): boolean {
  return deviceOs(device) === 'linux';
}

export const OS_LABEL: Record<DeviceOs, string> = { linux: 'Linux', windows: 'Windows' };

/** "Linux", "Windows", or the raw value (a facet of an unexpected platform), "—" when absent. */
export function osLabel(os: string | null | undefined): string {
  if (!os) return '—';
  return OS_LABEL[os as DeviceOs] ?? os;
}

// ------------------------------------------------------------------ capabilities

/** The words and features of each platform the console uses. */
export interface OsCapabilities {
  /** Telemetry collection on the host. */
  telemetry: string;
  /** The `sensor` health check. */
  sensorCheck: string;
  /** The agent's self-protection (the `anti_tamper` check). */
  selfProtection: string;
  /** "Mais detalhes": what `kernel_version` holds. */
  kernelLabel: string;
  /** What enforces a network isolation. */
  isolationMechanism: string;
  /** Where to fix the host clock. */
  clockFix: string;
  /** The agent's own updater, when it never ran. */
  updaterNeverRan: string;
  /** `sensorMode`: installed without the kernel sensor (`--allow-degraded`, agent contract §14.2). */
  degradedSensorMode: boolean;
  /** Containers, pods and cgroups in the detection context. */
  containers: boolean;
  /** Windows Server File Integrity Monitoring (agent crate 24): the "Integridade (FIM)" tab. */
  fim: boolean;
  /** The root service sensor-responder runs the response actions (agent contract §13). */
  responderService: boolean;
  /** Scan paths in ScanNow (the Windows agent scans the whole system or the quick set by name). */
  scanPaths: boolean;
  /** `CORE/UpdateNow` (the Windows agent updates through its MSI updater; the platform refuses the action). */
  updateNow: boolean;
  /** The maintenance token: Linux uninstalls with it, Windows resets the self-protection password. */
  maintenancePurpose: 'uninstall' | 'maintenance';
}

export const OS_CAPABILITIES: Record<DeviceOs, OsCapabilities> = {
  linux: {
    telemetry: 'Telemetria eBPF',
    sensorCheck: 'Sensor eBPF',
    selfProtection: 'Autoproteção (BPF-LSM)',
    kernelLabel: 'Kernel',
    isolationMechanism: 'netfilter (nftables)',
    clockFix: 'NTP (chrony ou systemd-timesyncd)',
    updaterNeverRan: 'O atualizador do host não chegou a rodar: confira o sensor-updater.timer e o updater.json (sem "window"), ou use Atualizar agora.',
    degradedSensorMode: true,
    containers: true,
    fim: false,
    responderService: true,
    scanPaths: true,
    updateNow: true,
    maintenancePurpose: 'uninstall',
  },
  windows: {
    telemetry: 'Telemetria ETW',
    sensorCheck: 'Sensor de kernel (ETW)',
    selfProtection: 'Autoproteção (driver/PPL)',
    kernelLabel: 'Build do Windows',
    isolationMechanism: 'Firewall do Windows e driver WFP',
    clockFix: 'serviço de horário do Windows (w32time)',
    updaterNeverRan: 'O atualizador do agente não chegou a rodar: confira o serviço do agente e o atualizador MSI no host.',
    degradedSensorMode: false,
    containers: false,
    fim: true,
    responderService: false,
    scanPaths: false,
    updateNow: false,
    maintenancePurpose: 'maintenance',
  },
};

export function capabilities(device: { os?: string | null } | DeviceOs | null | undefined): OsCapabilities {
  const os = typeof device === 'string' ? device : deviceOs(device);
  return OS_CAPABILITIES[os];
}

// ------------------------------------------------------------------ health checks

/** Checks that only one platform's agent reports. The rest (presence, status, datafeed, policy, update, TLS pins,
 *  crashes, clock) apply to both. */
export const CHECK_OS: Record<string, DeviceOs> = {
  sensor: 'linux', // eBPF sensor (<sensorHealth>)
  log_sources: 'linux', // journald and log files (<logSources>)
  responder: 'linux', // root service sensor-responder (contract §13)
  services: 'linux', // systemd restarts of the sensor (contract §14.2)
  integrity: 'linux', // sensor-verify.timer against the signed manifest (contract §14.2)
  self_heal: 'linux', // root sensor-repair (agent K5)
  anti_tamper: 'linux', // BPF-LSM / fanotify (agent K5)
  windows_runtime: 'windows', // crate 23 runtime evidence
  isolation: 'windows', // <isolation> enforcement (WFP + Windows Firewall)
  fim: 'windows', // Windows Server FIM (crate 24)
};

/** Codes that only say "the agent did not report this": on the other platform, the absence is the normal case. */
function placeholderOnly(check: HealthCheck): boolean {
  return check.codes.every(
    (c) => c === 'no_data' || c === 'log_sources_off' || c.endsWith('_unreported') || c.endsWith('_not_applicable'),
  );
}

/**
 * Whether the device page shows this health check. A check of the device's own platform (or of both) always does;
 * one of the other platform only when its agent really reported it (a Windows agent that one day sends
 * `<sensorHealth>` is judged like Linux), never as an "off / not reported / not applicable" placeholder.
 */
export function checkApplies(check: HealthCheck, os: DeviceOs): boolean {
  const owner = CHECK_OS[check.key];
  if (!owner || owner === os) return true;
  return check.state !== 'off' && !placeholderOnly(check);
}

export function relevantChecks(checks: HealthCheck[] | null | undefined, os: DeviceOs): HealthCheck[] {
  return (checks ?? []).filter((c) => checkApplies(c, os));
}

// ------------------------------------------------------------------ response actions

/** Network isolation of one container (backend `container_isolation.capability_announced` + `host_support`): a
 *  Linux agent that announces `<capabilities containerIsolation="true">` on a host that did not report
 *  `<containerIsolation supported="false">` (cgroup v1, for instance). */
export function supportsContainerIsolation(device: {
  os?: string | null;
  status?: Record<string, unknown> | null;
  container_isolation?: { supported?: boolean } | null;
}): boolean {
  if (isWindows(device)) return false;
  if (device.container_isolation) return device.container_isolation.supported === true;
  const caps = (device.status?.capabilities ?? undefined) as Record<string, unknown> | undefined;
  const host = (device.status?.containerIsolation ?? undefined) as Record<string, unknown> | undefined;
  return caps?.schema === '1' && caps?.containerIsolation === 'true' && host?.supported !== 'false';
}

/** The response actions each platform runs (backend `actions.supported_on`, `WINDOWS_KINDS`): the Windows ones are
 *  gated by what the agent announces in `<capabilities schema="1">`. */
export function actionSupported(
  device: { os?: string | null; status?: Record<string, unknown> | null },
  key: string,
): boolean {
  if (key === 'container-isolate' || key === 'container-release') return supportsContainerIsolation(device);
  if (key === 'network-block' || key === 'network-unblock') {
    // Only where the agent announces the operation and the policy is in audit or enforce (backend 409 network_block_unavailable).
    const nb = device.status?.networkBlock;
    const status = nb && typeof nb === 'object' && !Array.isArray(nb) ? (nb as Record<string, unknown>) : null;
    return networkBlockUnavailable(status, key === 'network-block' ? 'block' : 'unblock') === null;
  }
  if (!isWindows(device)) return true;
  const caps = (device.status?.capabilities ?? undefined) as Record<string, unknown> | undefined;
  const announced = (flag: string) => caps?.schema === '1' && caps?.[flag] === 'true';
  switch (key) {
    case 'isolate':
    case 'release':
      return true;
    case 'kill':
    case 'delete':
    case 'upload':
    case 'download':
      return announced('responseV1');
    case 'scan':
      return announced('scan');
    case 'qrestore':
    case 'qdelete':
      return announced('quarantine');
    case 'livequery':
      return announced('liveQuery');
    default:
      return false;
  }
}

// ------------------------------------------------------------------ detections

/** The platform of an alert's device: the API's `device_os`, else what the detection context gives away. */
export function alertOs(alert: { device_os?: string | null; context?: AlertContext | null }): DeviceOs | null {
  const given = parseOs(alert.device_os);
  if (given) return given;
  const ctx = alert.context;
  if (!ctx) return null;
  const u = ctx.user ?? ({} as AlertContext['user']);
  if (u.user_sid || u.integrity || u.elevated || ctx.process?.guid?.startsWith('win:')) return 'windows';
  if (u.loginuid || u.tty || ctx.container || /^\//.test(ctx.process?.exe ?? '')) return 'linux';
  if (/^[A-Za-z]:\\/.test(ctx.process?.exe ?? '')) return 'windows';
  return null;
}

/** A field of one platform shows when the platform matches or is unknown (then only with data, as before). */
export function fieldApplies(owner: DeviceOs | undefined, os: DeviceOs | null): boolean {
  return !owner || !os || owner === os;
}
