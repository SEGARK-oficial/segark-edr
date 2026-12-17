/**
 * Names of the MITRE ATT&CK (Enterprise v20.1) techniques the detections cite most, so that a list shows
 * "T1059 · Command and Scripting Interpreter" instead of a bare id. The names are ATT&CK's own
 * (English). A sub-technique that is not listed falls back to its parent's name; an id that is not
 * listed stays as it is. This is a convenience map, not the catalogue: extend it as rules cite more.
 *
 * The platform speaks ATT&CK v20.1 (backend/openedr/attack.py); agents built on v18.1 still send ids
 * v19 revoked. The console shows the canonical id (`mitreCanonical`: T1562.001 → T1685) with its
 * successor's name, and says which id was received. The alerts already arrive canonical; the data
 * lake, the incident story and the behavioural observations keep what each agent sent.
 * backend/tests/test_attack.py pins NAMES, TACTICS and REVOKED to the official STIX bundle.
 */
const NAMES: Record<string, string> = {
  T1003: 'OS Credential Dumping',
  'T1003.001': 'LSASS Memory',
  T1005: 'Data from Local System',
  T1012: 'Query Registry',
  T1014: 'Rootkit',
  T1016: 'System Network Configuration Discovery',
  T1018: 'Remote System Discovery',
  T1021: 'Remote Services',
  'T1021.001': 'Remote Desktop Protocol',
  'T1021.002': 'SMB/Windows Admin Shares',
  'T1021.004': 'SSH',
  T1027: 'Obfuscated Files or Information',
  'T1027.018': 'Invisible Unicode',
  T1033: 'System Owner/User Discovery',
  T1036: 'Masquerading',
  T1041: 'Exfiltration Over C2 Channel',
  T1046: 'Network Service Discovery',
  T1047: 'Windows Management Instrumentation',
  T1048: 'Exfiltration Over Alternative Protocol',
  T1049: 'System Network Connections Discovery',
  T1053: 'Scheduled Task/Job',
  'T1053.003': 'Cron',
  'T1053.005': 'Scheduled Task',
  T1055: 'Process Injection',
  T1057: 'Process Discovery',
  T1059: 'Command and Scripting Interpreter',
  'T1059.001': 'PowerShell',
  'T1059.003': 'Windows Command Shell',
  'T1059.004': 'Unix Shell',
  'T1059.005': 'Visual Basic',
  'T1059.006': 'Python',
  'T1059.007': 'JavaScript',
  T1068: 'Exploitation for Privilege Escalation',
  T1069: 'Permission Groups Discovery',
  T1070: 'Indicator Removal',
  'T1070.003': 'Clear Command History',
  'T1070.004': 'File Deletion',
  T1071: 'Application Layer Protocol',
  'T1071.001': 'Web Protocols',
  'T1071.004': 'DNS',
  T1078: 'Valid Accounts',
  T1082: 'System Information Discovery',
  T1083: 'File and Directory Discovery',
  T1087: 'Account Discovery',
  T1090: 'Proxy',
  T1095: 'Non-Application Layer Protocol',
  T1098: 'Account Manipulation',
  T1105: 'Ingress Tool Transfer',
  T1106: 'Native API',
  T1110: 'Brute Force',
  'T1110.001': 'Password Guessing',
  'T1110.003': 'Password Spraying',
  T1112: 'Modify Registry',
  T1133: 'External Remote Services',
  T1135: 'Network Share Discovery',
  T1136: 'Create Account',
  T1140: 'Deobfuscate/Decode Files or Information',
  T1190: 'Exploit Public-Facing Application',
  T1204: 'User Execution',
  T1211: 'Exploitation for Stealth',
  T1218: 'System Binary Proxy Execution',
  T1219: 'Remote Access Tools',
  T1222: 'File and Directory Permissions Modification',
  'T1222.001': 'Windows Permissions',
  'T1222.002': 'Linux and Mac Permissions',
  T1485: 'Data Destruction',
  T1486: 'Data Encrypted for Impact',
  T1489: 'Service Stop',
  T1490: 'Inhibit System Recovery',
  T1496: 'Resource Hijacking',
  T1497: 'Virtualization/Sandbox Evasion',
  T1518: 'Software Discovery',
  T1543: 'Create or Modify System Process',
  'T1543.002': 'Systemd Service',
  'T1543.003': 'Windows Service',
  T1547: 'Boot or Logon Autostart Execution',
  'T1547.001': 'Registry Run Keys / Startup Folder',
  T1548: 'Abuse Elevation Control Mechanism',
  T1552: 'Unsecured Credentials',
  T1555: 'Credentials from Password Stores',
  T1556: 'Modify Authentication Process',
  T1560: 'Archive Collected Data',
  T1566: 'Phishing',
  T1569: 'System Services',
  'T1569.002': 'Service Execution',
  T1572: 'Protocol Tunneling',
  T1573: 'Encrypted Channel',
  T1574: 'Hijack Execution Flow',
  T1608: 'Stage Capabilities',
  'T1608.007': 'AI Result Poisoning',
  T1610: 'Deploy Container',
  T1611: 'Escape to Host',
  T1682: 'Query Public AI Services',
  T1683: 'Generate Content',
  'T1683.001': 'Written Content',
  'T1683.002': 'Audio-Visual Content',
  T1684: 'Social Engineering',
  'T1684.001': 'Impersonation',
  'T1684.002': 'Email Spoofing',
  T1685: 'Disable or Modify Tools',
  'T1685.001': 'Disable or Modify Windows Event Log',
  'T1685.002': 'Disable or Modify Cloud Log',
  'T1685.003': 'Modify or Spoof Tool UI',
  'T1685.004': 'Disable or Modify Linux Audit System Log',
  'T1685.005': 'Clear Windows Event Logs',
  'T1685.006': 'Clear Linux or Mac System Logs',
  'T1685.007': 'Impair Autonomous Defenses',
  T1686: 'Disable or Modify System Firewall',
  'T1686.001': 'Cloud Firewall',
  'T1686.002': 'Network Device Firewall',
  'T1686.003': 'Windows Host Firewall',
  T1687: 'Exploitation for Defense Impairment',
  T1688: 'Safe Mode Boot',
  T1689: 'Downgrade Attack',
  T1690: 'Prevent Command History Logging',
  T1698: 'Indirect Prompt Injection',
  T1699: 'Direct Prompt Injection',
  T1700: 'AI-Enabled Exfiltration',
};

/** The tactics of the Enterprise matrix, in its order (v19 split Defense Evasion into Stealth and Defense Impairment). */
const TACTICS: Record<string, string> = {
  TA0043: 'Reconnaissance',
  TA0042: 'Resource Development',
  TA0001: 'Initial Access',
  TA0002: 'Execution',
  TA0003: 'Persistence',
  TA0004: 'Privilege Escalation',
  TA0005: 'Stealth',
  TA0112: 'Defense Impairment',
  TA0006: 'Credential Access',
  TA0007: 'Discovery',
  TA0008: 'Lateral Movement',
  TA0009: 'Collection',
  TA0011: 'Command and Control',
  TA0010: 'Exfiltration',
  TA0040: 'Impact',
};

/** Ids active in ATT&CK v18.1 and revoked in v20.1 → the technique that replaced each one (the bundle's revoked-by). */
const REVOKED: Record<string, string> = {
  'T1070.001': 'T1685.005',
  'T1070.002': 'T1685.006',
  T1562: 'T1685',
  'T1562.001': 'T1685',
  'T1562.002': 'T1685.001',
  'T1562.003': 'T1690',
  'T1562.004': 'T1686',
  'T1562.006': 'T1685',
  'T1562.007': 'T1686.001',
  'T1562.008': 'T1685.002',
  'T1562.009': 'T1688',
  'T1562.010': 'T1689',
  'T1562.011': 'T1685.003',
  'T1562.012': 'T1685.004',
  'T1562.013': 'T1686.002',
  T1656: 'T1684.001',
  T1672: 'T1684.002',
};

/** The v20.1 id: the successor of an id revoked since v18.1; any other value as it came. */
export function mitreCanonical(id: string): string {
  return REVOKED[id.trim().toUpperCase()] ?? id;
}

/** The ids as the console shows them: canonical, in order, without repeats; `from` = the former ids received for each. */
export function mitreShown(ids: string[]): { id: string; from: string[] }[] {
  const shown = new Map<string, string[]>();
  for (const received of ids) {
    const id = mitreCanonical(received);
    const from = shown.get(id) ?? [];
    if (id !== received && !from.includes(received)) from.push(received);
    shown.set(id, from);
  }
  return [...shown].map(([id, from]) => ({ id, from }));
}

/** The technique's name (its successor's, for a revoked id), its parent's for an unlisted sub-technique, or null when neither is known. */
export function mitreName(id: string): string | null {
  const key = mitreCanonical(id).trim().toUpperCase();
  return NAMES[key] ?? NAMES[key.split('.')[0]] ?? null;
}

/** The tooltip of a technique shown canonical: its name and, when the agent sent a former id, which one. */
export function mitreTitle(id: string, from: string[] = []): string | undefined {
  const parts = [mitreName(id), from.length ? `recebido como ${from.join(', ')} (ATT&CK v18.1)` : null].filter(Boolean);
  return parts.length ? parts.join(' · ') : undefined;
}

/** The tactic's name (TA0005 is "Stealth" since v19), or null when unknown. */
export function tacticName(id: string): string | null {
  return TACTICS[id.trim().toUpperCase()] ?? null;
}
