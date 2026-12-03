import type { StoryNode } from '../../api/story';
import { basename } from './storyGraphModel';

/**
 * What an analyst checks first on a process, read from the story itself. Hints, never verdicts: each one says what was
 * seen and why it matters, and the inspector shows them apart from the detections (which are the product's verdicts).
 */

export interface Signal {
  key: string;
  tone: 'danger' | 'warning' | 'info' | 'neutral';
  label: string;
  /** What was observed and why it is worth a look. */
  detail: string;
}

/** Temporary directories: a binary running from one was dropped there, not installed. */
const TEMP_DIRS = [
  /^\/tmp\//,
  /^\/var\/tmp\//,
  /^\/dev\/shm\//,
  /^\/run\/user\//,
  /\/\.cache\//,
  /\\(temp|tmp)\\/i,
  /\\appdata\\local\\temp\\/i,
];

/** User and shared data directories (downloads, public profile, ProgramData): not where installed programs live. */
const USER_DIRS = [/\\users\\public\\/i, /\\downloads\\/i, /\/downloads\//i, /\\programdata\\/i];

const WRITABLE_DIRS = [...TEMP_DIRS, ...USER_DIRS];

/** Interpreters and system tools attackers drive with a command line (the image is legitimate; the arguments matter). */
const DUAL_USE = new Set([
  'bash', 'sh', 'dash', 'zsh', 'python', 'python3', 'perl', 'ruby', 'php', 'curl', 'wget', 'nc', 'ncat', 'netcat', 'socat',
  'base64', 'openssl', 'ssh', 'scp', 'powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe',
  'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'wmic.exe', 'msiexec.exe', 'schtasks.exe',
]); // prettier-ignore

const PRIVILEGED = new Set(['root', 'system', 'nt authority\\system', 'localsystem']);

/** "root" or "SYSTEM": the account the data names, never a claim about what it could reach. */
function privilegedName(node: StoryNode): string {
  const user = node.user.trim();
  if (node.uid === '0' || user.toLowerCase() === 'root') return 'root';
  return user.toLowerCase() === 'localsystem' ? 'SYSTEM' : user.split('\\').pop()!.toUpperCase();
}

export function isPrivileged(node: StoryNode): boolean {
  return node.uid === '0' || PRIVILEGED.has(node.user.trim().toLowerCase());
}

export function runsFromWritableDir(path: string): boolean {
  return WRITABLE_DIRS.some((re) => re.test(path));
}

/** RFC 1918 / loopback / link-local / unique-local: an address that stays inside the organisation's network. */
export function isPrivateAddress(address: string): boolean {
  const a = address.trim().toLowerCase();
  if (a === '::1' || a.startsWith('fe80:') || a.startsWith('fc') || a.startsWith('fd')) return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(a.replace(/^::ffff:/, ''));
  if (!m) return false;
  const [x, y] = [Number(m[1]), Number(m[2])];
  return x === 10 || x === 127 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 169 && y === 254);
}

export function processSignals(node: StoryNode): Signal[] {
  const out: Signal[] = [];
  const image = basename(node.path).toLowerCase();
  if (node.path && runsFromWritableDir(node.path)) {
    const temp = TEMP_DIRS.some((re) => re.test(node.path));
    out.push({
      key: 'writable-dir',
      tone: 'danger',
      label: temp ? 'Executável em diretório temporário' : 'Executável em pasta de usuário',
      detail: `A imagem está em ${node.path}. Programas instalados raramente rodam ${temp ? 'de diretórios temporários' : 'de downloads ou pastas compartilhadas'}.`,
    });
  }
  const path = node.prevalence.path;
  if (path && path.hosts === 1) {
    out.push({
      key: 'rare-image',
      tone: 'warning',
      label: 'Imagem só neste host',
      detail: 'Nenhum outro host da organização executou este caminho na janela de prevalência.',
    });
  }
  const cmdline = node.prevalence.cmdline;
  if (cmdline && cmdline.hosts === 1 && node.cmdline) {
    out.push({
      key: 'rare-cmdline',
      tone: DUAL_USE.has(image) ? 'warning' : 'info',
      label: 'Linha de comando única',
      detail: 'Esta linha de comando exata não apareceu em outro host na janela de prevalência.',
    });
  }
  if (DUAL_USE.has(image)) {
    out.push({
      key: 'dual-use',
      tone: 'info',
      label: 'Ferramenta de uso duplo',
      detail: `${basename(node.path)} é legítimo, mas muito usado em ataques: o que importa é a linha de comando e quem o chamou.`,
    });
  }
  if (isPrivileged(node)) {
    out.push({
      key: 'privileged',
      tone: 'warning',
      label: `Execução como ${privilegedName(node)}`,
      detail: `O processo rodou com a conta ${node.user || 'root'}${node.uid ? ` (uid ${node.uid})` : ''}. O que ele fez teve os privilégios dessa conta.`,
    });
  }
  const external = node.network.items.filter((c) => c.direction !== 'in' && !isPrivateAddress(c.remote_address));
  if (external.length > 0) {
    const associated = external.filter((c) => c.link !== 'guid').length;
    const n = external.length;
    const tie =
      associated === 0 ? '' : associated === n ? ' Associação por PID e horário, não identificada pelo GUID.' : ` ${associated} delas associadas por PID e horário.`;
    out.push({
      key: 'external',
      tone: 'info',
      label: 'Conexão a endereço público',
      detail: `${n === 1 ? 'Uma conexão listada vai' : `${n} conexões listadas vão`} para fora das faixas privadas, de loopback e link-local. O console não conhece o perímetro desta organização: confirme se o destino é externo.${tie}`,
    });
  }
  if (node.execs > 1) {
    out.push({
      key: 'execs',
      tone: 'neutral',
      label: `Trocou de imagem ${node.execs - 1}×`,
      detail: 'O mesmo processo executou outra imagem (exec) sem criar um processo novo. A imagem mostrada é a última.',
    });
  }
  if (node.end_reason === 'pid_reused') {
    out.push({
      key: 'pid-reused',
      tone: 'neutral',
      label: 'PID reutilizado depois',
      detail: 'Outro processo recebeu este PID mais tarde: a atividade ligada por PID vale só até esse momento.',
    });
  }
  if (node.source === 'lineage') {
    out.push({
      key: 'lineage',
      tone: 'neutral',
      label: 'Anterior à telemetria',
      detail: 'A plataforma não tem o evento de criação deste processo: os dados vêm da cadeia que o agente registrou no alerta.',
    });
  }
  return out;
}
