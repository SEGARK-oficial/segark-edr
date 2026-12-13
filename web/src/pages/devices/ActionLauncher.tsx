import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import type { HealthSummary } from '../../api/console';
import { api, seg } from '../../api/client';
import { devicesApi } from '../../api/endpoints';
import type { Action, Device, Role } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ClockNotice, ResponderNotice } from '../../components/health';
import { roleHint } from '../../components/RoleGate';
import { ActionStateBadge, Card, Field, InlineError } from '../../components/ui';
import { actionReason, MAX_COMMENT, MAX_REASON, MIN_REASON, reasonLabel, reasonRequired } from '../../lib/actionReason';
import {
  buildContainerIsolation,
  buildContainerRelease,
  CONTAINER_CONFIRM_NOTE,
  CONTAINER_EXCLUSION_RULE,
  CONTAINER_ISOLATION_WARNING,
} from '../../lib/containerIsolation';
import { actionSupported, capabilities, deviceOs, isWindows, type DeviceOs } from '../../lib/deviceOs';
import { lines } from '../../lib/format';
import {
  buildNetworkBlockPayload,
  checkNetworkBlockIps,
  NETWORK_BLOCK_DEFAULT_TTL,
  NETWORK_BLOCK_TTL_CHOICES,
} from '../../lib/networkBlock';
import { NETWORK_BLOCK_AUDIT_NOTE, NETWORK_BLOCK_ENFORCE_NOTE } from './NetworkBlockActions';
import { DEVICE_STATE_LABEL, ROLE_LABEL, label } from '../../lib/labels';
import { actionHref } from '../../lib/routes';

export interface ActionSpec {
  key: string;
  appId: string;
  kind: string;
  label: string;
  minRole: Role;
  /** Needs a second administrator's approval (four eyes). */
  fourEyes: boolean;
  help: string;
  /** The help on a Windows device (another mechanism or limit); without it, `help` is right on both. */
  helpWindows?: string;
  /** Reason the action cannot be requested at all (listed but not selectable). */
  unavailable?: string;
  /** Runs in the agent's root service sensor-responder (contract §13.1): it fails while that is unavailable. */
  viaResponder?: boolean;
}

/** Same note as the backend's catalog (actions.RUN_COMMANDS_NOTE, GET /api/response-actions). */
export const RUN_COMMANDS_UNAVAILABLE =
  'Não oferecido: o agente só executa comandos pelo nome, da lista de permissão local do administrador ' +
  '(run_commands no agentd.json, desligada por padrão; com o sensor-responder, como root), e a plataforma ' +
  'ainda não tem o catálogo desses nomes.';

/** Remote response of the Linux agent (contract resposta-remota.md): kill and delete preview with dryRun. */
export const DRY_RUN_NOTE =
  'Simulação (dryRun): o agente confere identidade, proteções e caminho e devolve o plano, sem encerrar nem ' +
  'apagar nada. Confira o resultado na página da ação e envie de novo sem a simulação para executar.';

/** Catalog of the Linux sensor (docs/API_CONSOLE.md, backend actions.CATALOG). */
export const ACTION_SPECS: ActionSpec[] = [
  {
    key: 'isolate',
    appId: 'ISOLATION',
    kind: 'Isolation',
    label: 'Isolar host da rede',
    minRole: 'responder',
    fourEyes: false,
    help: 'Corta o tráfego de rede do host (netfilter), exceto o canal com a plataforma e as exceções da política.',
    helpWindows:
      'Corta o tráfego de rede do host (Firewall do Windows e driver WFP), exceto o canal com a plataforma e as exceções da política.',
  },
  {
    key: 'release',
    appId: 'ISOLATION',
    kind: 'Isolation',
    label: 'Liberar isolamento',
    minRole: 'responder',
    fourEyes: false,
    help: 'Devolve a conectividade normal ao host.',
  },
  // Network isolation of ONE container (Linux agents that announce containerIsolation; lib/deviceOs actionSupported).
  {
    key: 'container-isolate',
    appId: 'ISOLATION',
    kind: 'ContainerIsolation',
    label: 'Isolar contêiner da rede',
    minRole: 'responder',
    fourEyes: false,
    help: CONTAINER_ISOLATION_WARNING,
  },
  {
    key: 'container-release',
    appId: 'ISOLATION',
    kind: 'ContainerIsolation',
    label: 'Liberar contêiner',
    minRole: 'responder',
    fourEyes: false,
    help: 'Devolve a rede ao contêiner.',
  },
  // Network block of single IPs (offered only where the agent announces it and the policy is in audit or enforce).
  {
    key: 'network-block',
    appId: 'ISOLATION',
    kind: 'NetworkBlock',
    label: 'Bloquear IP',
    minRole: 'responder',
    fourEyes: false,
    help: 'Bloqueia de 1 a 32 endereços IP no host, por um prazo; o agente remove sozinho quando vence. Endereços protegidos são recusados.',
  },
  {
    key: 'network-unblock',
    appId: 'ISOLATION',
    kind: 'NetworkBlock',
    label: 'Desbloquear IP',
    minRole: 'responder',
    fourEyes: false,
    help:
      'Tira de 1 a 32 endereços IP de todos os bloqueios temporários do host (console, detecção e domínios ' +
      'resolvidos); as entradas da política assinada só saem com uma nova versão da política.',
  },
  {
    key: 'livequery',
    appId: 'LiveQuery',
    kind: 'LiveQuery',
    label: 'LiveQuery (consulta SQL)',
    minRole: 'analyst',
    fourEyes: false,
    help: 'Executa uma consulta SQL de leitura no agente; o resultado aparece como tabela na página da ação.',
    viaResponder: true,
  },
  {
    key: 'scan',
    appId: 'AV',
    kind: 'ScanNow',
    label: 'Varredura personalizada',
    minRole: 'responder',
    fourEyes: false,
    help: 'Inicia uma varredura sob demanda. Sem caminhos, usa o padrão do agente.',
    helpWindows:
      'Inicia uma varredura sob demanda. Um nome iniciado por quick ou rapida faz a varredura rápida; sem nome, a completa.',
  },
  {
    key: 'threatclear',
    appId: 'AV',
    kind: 'ThreatClear',
    label: 'Limpar ameaças',
    minRole: 'responder',
    fourEyes: false,
    help: 'Marca ameaças como tratadas no agente: uma correlação específica ou todas.',
  },
  {
    key: 'qrestore',
    appId: 'AV',
    kind: 'QuarantineRestore',
    label: 'Restaurar arquivo da quarentena',
    minRole: 'responder',
    fourEyes: true,
    help: 'Devolve o arquivo ao local original.',
  },
  {
    key: 'qdelete',
    appId: 'AV',
    kind: 'QuarantineDelete',
    label: 'Excluir arquivo da quarentena',
    minRole: 'responder',
    fourEyes: true,
    help: 'Apaga definitivamente o arquivo em quarentena.',
  },
  {
    key: 'run',
    appId: 'CORE',
    kind: 'RunCommands',
    label: 'Executar comandos (lista local do agente)',
    minRole: 'responder',
    fourEyes: true,
    help: 'Executa comandos pelo NOME, a partir da lista de permissão local do agente. Não aceita linhas de comando.',
    unavailable: RUN_COMMANDS_UNAVAILABLE,
    viaResponder: true,
  },
  {
    key: 'kill',
    appId: 'CORE',
    kind: 'KillProcess',
    label: 'Encerrar processo (ou árvore)',
    minRole: 'responder',
    fourEyes: false,
    help:
      'Encerra o processo identificado por PID + startTime (campo 22 de /proc/<pid>/stat: coluna start_ticks da ' +
      'tabela processes do LiveQuery). PID reutilizado, init, kernel, o próprio agente, sshd e serviços críticos ' +
      'são recusados pelo agente.',
    helpWindows:
      'Encerra um processo pelo PID e instante de criação FILETIME. Processos críticos e componentes do agente são protegidos.',
    viaResponder: true,
  },
  {
    key: 'delete',
    appId: 'CORE',
    kind: 'DeleteFile',
    label: 'Apagar arquivo',
    minRole: 'responder',
    fourEyes: false,
    help:
      'Apaga um arquivo regular sem seguir symlinks. Fora de /tmp, /var/tmp e /home o SHA-256 do arquivo é ' +
      'obrigatório; diretórios do agente, /proc, /sys, /dev, /boot e /run nunca.',
    helpWindows:
      'Apaga um arquivo local após conferir o SHA-256, sem seguir junctions ou links. Pastas protegidas são recusadas.',
    viaResponder: true,
  },
  {
    key: 'upload',
    appId: 'CORE',
    kind: 'UploadFile',
    label: 'Coletar arquivo',
    minRole: 'responder',
    fourEyes: false,
    help:
      'O agente envia o arquivo à plataforma por uma URL de uso único (válida por 15 min). O arquivo aparece em ' +
      '“Arquivos coletados” com o SHA-256 conferido.',
    helpWindows:
      'O agente envia o arquivo (até 64 MiB) à plataforma por uma URL de uso único (válida por 15 min). O arquivo ' +
      'aparece em “Arquivos coletados” com o SHA-256 conferido.',
    viaResponder: true,
  },
  {
    key: 'uploadfolder',
    appId: 'CORE',
    kind: 'UploadFolder',
    label: 'Coletar pasta (tar.gz)',
    minRole: 'responder',
    fourEyes: false,
    help: 'Empacota a pasta (sem symlinks nem outros sistemas de arquivos, com tetos) e envia à plataforma.',
    viaResponder: true,
  },
  {
    key: 'safestore',
    appId: 'CORE',
    kind: 'UploadSafestoreFile',
    label: 'Exportar item da quarentena',
    minRole: 'responder',
    fourEyes: false,
    help: 'Envia à plataforma o objeto guardado no cofre da quarentena, com autorização explícita e justificativa.',
    viaResponder: true,
  },
  {
    key: 'diagnostics',
    appId: 'CORE',
    kind: 'CollectDiagnostics',
    label: 'Coletar diagnóstico do agente',
    minRole: 'responder',
    fourEyes: false,
    help: 'Pacote redigido do sensor-diagnose (logs das units, estados, configuração sem segredos, auditoria de resposta).',
    viaResponder: true,
  },
  {
    key: 'download',
    appId: 'CORE',
    kind: 'DownloadFile',
    label: 'Entregar arquivo ao host',
    minRole: 'responder',
    fourEyes: false,
    help: 'Entrega um arquivo de até 64 MiB. O agente confere tamanho e SHA-256, sem executar nem substituir arquivos existentes.',
    viaResponder: true,
  },
];

export const FOUR_EYES_NOTE =
  'Regra dos quatro olhos: esta ação fica "Aguardando aprovação" até que OUTRO administrador a aprove. ' +
  'Não vale a aprovação de quem pediu, de uma conta criada por quem pediu ou cuja senha foi emitida por ele ' +
  '(direta ou indiretamente), nem de uma conta criada depois do pedido.';

/** Signed end of an isolation (``expiresAt``): the agent rejoins by itself and reports it (backend: 5 min to 30 days). */
export const ISOLATION_EXPIRY_CHOICES: { value: string; label: string }[] = [
  { value: '', label: 'Até a liberação manual' },
  { value: '3600', label: '1 hora' },
  { value: '14400', label: '4 horas' },
  { value: '86400', label: '24 horas' },
  { value: '604800', label: '7 dias' },
];

/** The agent announces it can take ``expiresAt`` (Windows ``<capabilities isolationExpiry="true">``). */
export function supportsIsolationExpiry(device: Pick<Device, 'os' | 'status'>): boolean {
  const caps = device.status?.capabilities as Record<string, unknown> | undefined;
  return isWindows(device) && caps?.schema === '1' && caps?.isolationExpiry === 'true';
}

/** Os membros opcionais do ScanNow que o agente anuncia (Windows ``<capabilities scanMemory="true" scanBoot="true">``,
 *  PR #137 do agente). Os anteriores recusam o payload com campos desconhecidos: sem anúncio, sem caixa. */
export function supportedScanOptions(device: Pick<Device, 'os' | 'status'>): { memory: boolean; boot: boolean } {
  const caps = device.status?.capabilities as Record<string, unknown> | undefined;
  const ok = isWindows(device) && caps?.schema === '1';
  return { memory: ok && caps?.scanMemory === 'true', boot: ok && caps?.scanBoot === 'true' };
}

/** The action's help in the words of the device's platform. */
export function actionHelp(spec: ActionSpec, os: DeviceOs): string {
  return os === 'windows' && spec.helpWindows ? spec.helpWindows : spec.help;
}

interface Draft {
  isolationExpiry: string;
  sql: string;
  queryId: string;
  scanName: string;
  scanPaths: string;
  // Windows: memória dos processos e setores de boot (opcionais: rascunhos antigos e testes os omitem)
  scanMemory?: boolean;
  scanBoot?: boolean;
  clearAll: boolean;
  correlationId: string;
  quarantineId: string;
  commands: string;
  reason: string;
  // remote response (optional: older drafts and tests omit them)
  pid?: string;
  startTime?: string;
  bootId?: string;
  tree?: boolean;
  dryRun?: boolean;
  path?: string;
  sha256?: string;
  maxSizeMb?: string;
  guid?: string;
  justification?: string;
  diagReason?: string;
  // container isolation (optional: older drafts and tests omit them)
  containerId?: string;
  containerExclusions?: string;
  // network block (optional: older drafts and tests omit them)
  networkIps?: string;
  networkTtl?: string;
}

const EMPTY: Draft = {
  isolationExpiry: '',
  sql: '',
  queryId: '',
  scanName: '',
  scanPaths: '',
  scanMemory: false,
  scanBoot: false,
  clearAll: false,
  correlationId: '',
  quarantineId: '',
  commands: '',
  reason: '',
  pid: '',
  startTime: '',
  bootId: '',
  tree: false,
  dryRun: true,
  path: '',
  sha256: '',
  maxSizeMb: '',
  guid: '',
  justification: '',
  diagReason: '',
  containerId: '',
  containerExclusions: '',
  networkIps: '',
  networkTtl: NETWORK_BLOCK_DEFAULT_TTL,
};

const SHA256_RE = /^[0-9a-f]{64}$/;
const BOOT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SHA256_OPTIONAL = ['/tmp', '/var/tmp', '/home'];

/** Absolute, without '..' and control characters (the agent's canonical form; it re-checks everything). */
export function remotePathError(path: string, os: DeviceOs | string = 'linux'): string | null {
  if (os === 'windows') {
    if (!/^[A-Za-z]:\\/.test(path) || path.includes('/') || path.slice(3).includes(':') || path.split('\\').some((p) => p === '..' || p === '.'))
      return 'Use um caminho local absoluto, como C:\\Temp\\arquivo.bin, sem .. ou fluxos alternativos.';
    return null;
  }
  // eslint-disable-next-line no-control-regex
  if (!path.startsWith('/') || /[\u0000-\u001f\u007f-\u009f]/.test(path)) return 'O caminho precisa ser absoluto (começar com /).';
  if (path.split('/').includes('..')) return 'O caminho não pode conter "..".';
  if (new TextEncoder().encode(path).length > 4096) return 'Caminho longo demais (máximo de 4096 bytes).';
  return null;
}

/** Where DeleteFile may go without the file's SHA-256 (host_response.rs check_delete_path). */
export function deleteNeedsSha256(path: string): boolean {
  const canon = '/' + path.split('/').filter((p) => p && p !== '.').join('/');
  const under = (d: string) => canon === d || canon.startsWith(`${d}/`);
  return canon.split('/').includes('.ssh') || !SHA256_OPTIONAL.some(under);
}

function maxSize(d: Draft): { maxSizeBytes?: number } | { error: string } {
  const mb = (d.maxSizeMb ?? '').trim();
  if (!mb) return {};
  const n = Number(mb);
  if (!Number.isInteger(n) || n < 1 || n > 512) return { error: 'Tamanho máximo: um inteiro de 1 a 512 MiB.' };
  return { maxSizeBytes: n * 1024 * 1024 };
}

/** Payload with the agent's field names (camelCase: the server forbids unknown fields). */
export function buildPayload(
  key: string,
  d: Draft,
  os: DeviceOs | string = 'linux',
): { payload: Record<string, unknown> } | { error: string } {
  switch (key) {
    case 'isolate':
      // A duration: the platform stamps expiresAt with its own clock when it queues the action.
      return d.isolationExpiry
        ? { payload: { enabled: true, durationSeconds: Number(d.isolationExpiry) } }
        : { payload: { enabled: true } };
    case 'release':
      return { payload: { enabled: false } };
    case 'container-isolate':
      return buildContainerIsolation(d.containerId ?? '', d.containerExclusions ?? '', d.isolationExpiry);
    case 'container-release':
      return buildContainerRelease(d.containerId ?? '');
    case 'network-block':
    case 'network-unblock': {
      const op = key === 'network-block' ? 'block' : 'unblock';
      const checked = checkNetworkBlockIps(d.networkIps ?? '', op);
      if ('error' in checked) return checked;
      return { payload: buildNetworkBlockPayload(op, checked.ips, d.networkTtl || NETWORK_BLOCK_DEFAULT_TTL) };
    }
    case 'livequery': {
      if (!d.sql.trim()) return { error: 'Informe a consulta SQL.' };
      const payload: Record<string, unknown> = { sql: d.sql.trim() };
      if (d.queryId.trim()) payload.queryId = d.queryId.trim();
      return { payload };
    }
    case 'scan': {
      const payload: Record<string, unknown> = {};
      if (d.scanName.trim()) payload.name = d.scanName.trim();
      const paths = lines(d.scanPaths);
      // The Windows agent scans the whole system or the quick set by name (backend platform_payload_error).
      if (paths.length && os === 'windows') return { error: 'O agente Windows não aceita caminhos na varredura: use o nome.' };
      if (paths.some((p) => !p.startsWith('/'))) return { error: 'Os caminhos precisam ser absolutos (começar com /).' };
      if (paths.length) payload.paths = paths;
      // Só verdadeiro vai no payload (falso é a forma antiga, que todo agente aceita).
      if ((d.scanMemory || d.scanBoot) && os !== 'windows') return { error: 'Memória e boot só no agente Windows.' };
      if (d.scanMemory) payload.memory = true;
      if (d.scanBoot) payload.boot = true;
      return { payload };
    }
    case 'threatclear':
      if (d.clearAll) return { payload: { all: true } };
      if (!d.correlationId.trim()) return { error: 'Informe o ID de correlação ou marque "todas".' };
      return { payload: { correlationId: d.correlationId.trim() } };
    case 'qrestore':
    case 'qdelete':
      if (!d.quarantineId.trim()) return { error: 'Informe o ID do item em quarentena.' };
      return { payload: { quarantineId: d.quarantineId.trim() } };
    case 'run': {
      const commands = lines(d.commands);
      if (commands.length === 0) return { error: 'Informe ao menos um comando.' };
      if (commands.some((c) => !/^[A-Za-z0-9_.-]{1,64}$/.test(c)))
        return { error: 'Use apenas nomes de comandos da lista local do agente (letras, dígitos, _ . -), um por linha.' };
      return { payload: { commands } };
    }
    case 'kill': {
      const pid = Number((d.pid ?? '').trim());
      const start = (d.startTime ?? '').trim();
      if (!Number.isInteger(pid) || pid < 2 || pid > 4294967295) return { error: 'Informe o PID (inteiro maior que 1).' };
      if (!/^[1-9][0-9]{0,18}$/.test(start))
        return {
          error:
            os === 'windows'
              ? 'Informe o startTime (instante de criação FILETIME: o último número do process_guid).'
              : 'Informe o startTime (campo 22 de /proc/<pid>/stat, coluna start_ticks do LiveQuery).',
        };
      if (os === 'windows' && (pid <= 4 || d.tree || (d.bootId ?? '').trim())) return { error: 'Windows exige PID maior que 4 e permite encerrar um processo por vez.' };
      const payload: Record<string, unknown> = { pid, startTime: os === 'windows' ? start : Number(start) };
      if (os === 'windows') payload.dryRun = Boolean(d.dryRun);
      const boot = (d.bootId ?? '').trim();
      if (boot) {
        if (!BOOT_ID_RE.test(boot)) return { error: 'bootId: UUID em minúsculas (/proc/sys/kernel/random/boot_id).' };
        payload.bootId = boot;
      }
      if (d.tree) payload.tree = true;
      if (d.dryRun) payload.dryRun = true;
      return { payload };
    }
    case 'delete': {
      const path = (d.path ?? '').trim();
      const why = remotePathError(path, os);
      if (why) return { error: why };
      const sha = (d.sha256 ?? '').trim().toLowerCase();
      if (sha && !SHA256_RE.test(sha)) return { error: 'SHA-256: 64 dígitos hexadecimais.' };
      if (!sha && os === 'windows') return { error: 'O agente Windows exige o SHA-256 do arquivo.' };
      if (!sha && deleteNeedsSha256(path))
        return { error: 'Fora de /tmp, /var/tmp e /home (e sempre em .ssh) o agente exige o SHA-256 do arquivo.' };
      const payload: Record<string, unknown> = { path };
      if (os === 'windows') payload.dryRun = Boolean(d.dryRun);
      if (sha) payload.sha256 = sha;
      if (d.dryRun) payload.dryRun = true;
      return { payload };
    }
    case 'upload':
    case 'uploadfolder': {
      const path = (d.path ?? '').trim();
      const why = remotePathError(path, os);
      if (why) return { error: why };
      const size = maxSize(d);
      if ('error' in size) return size;
      if (os === 'windows' && (size.maxSizeBytes ?? 0) > 64 * 1024 * 1024) return { error: 'Windows permite coletar até 64 MiB.' };
      return { payload: { [key === 'upload' ? 'sourcePath' : 'folderPath']: path, ...size } };
    }
    case 'safestore': {
      const guid = (d.guid ?? '').trim();
      const justification = (d.justification ?? '').trim();
      if (!guid) return { error: 'Informe o identificador do item no cofre.' };
      if (!justification) return { error: 'Informe a justificativa da exportação.' };
      const size = maxSize(d);
      if ('error' in size) return size;
      return { payload: { guid, authorizeExport: true, justification, ...size } };
    }
    case 'diagnostics': {
      const reason = (d.diagReason ?? '').trim();
      return { payload: reason ? { reason } : {} };
    }
    case 'download': {
      const destinationPath = (d.path ?? '').trim();
      const why = remotePathError(destinationPath, os);
      return why ? { error: why } : { payload: { destinationPath } };
    }
    default:
      return { error: 'Ação desconhecida.' };
  }
}

export function ActionLauncher({
  device,
  onCreated,
  inDeviceMenu = false,
}: {
  inDeviceMenu?: boolean;
  device: Device & { health?: HealthSummary };
  onCreated: (action: Action) => void;
}) {
  const auth = useAuth();
  const [key, setKey] = useState('');
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  // A kill or a delete without the simulation cannot be undone: the operator ticks what will happen.
  const [ack, setAck] = useState(false);
  const [created, setCreated] = useState<Action | null>(null);
  const [attachment, setAttachment] = useState<File | null>(null);
  const [staged, setStaged] = useState<{ id: string; file: File } | null>(null);

  const os = deviceOs(device);
  const caps = capabilities(os);
  const scanOptions = supportedScanOptions(device);
  const supports = (s: ActionSpec) => actionSupported(device, s.key) && (!inDeviceMenu ||
    !['isolate', 'release', 'livequery'].includes(s.key) && !s.unavailable);
  const spec = ACTION_SPECS.find((s) => s.key === key && supports(s));
  const active = device.state === 'active';
  const set = (patch: Partial<Draft>) => setDraft((d) => ({ ...d, ...patch }));

  if (!auth.can('analyst')) {
    return (
      <Card title="Executar ação">
        <p className="muted">{roleHint('analyst')} Seu perfil pode apenas consultar.</p>
      </Card>
    );
  }

  const irreversible = (key === 'kill' || key === 'delete') && !draft.dryRun;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!spec) return;
    setLocalError(null);
    setError(null);
    // Uma caixa marcada que o agente deixou de anunciar não vai (a API recusaria com scan_option_unsupported).
    const scanDraft = { ...draft, scanMemory: !!draft.scanMemory && scanOptions.memory, scanBoot: !!draft.scanBoot && scanOptions.boot };
    const built = buildPayload(spec.key, scanDraft, os);
    if ('error' in built) {
      setLocalError(built.error);
      return;
    }
    if (spec.key === 'download' && (!attachment || attachment.size > 64 * 1024 * 1024)) {
      setLocalError('Selecione um arquivo de até 64 MiB.');
      return;
    }
    // Only high-impact actions ask for a reason (lib/actionReason.ts); routine ones send a
    // descriptive one with the optional comment.
    if (reasonRequired(spec.kind) && draft.reason.trim().length < MIN_REASON) {
      setLocalError('Informe o motivo (mínimo de 4 caracteres): ele fica registrado na auditoria.');
      return;
    }
    if (irreversible && !ack) {
      setLocalError('Marque a confirmação acima do botão: sem a simulação, esta ação não pode ser desfeita.');
      return;
    }
    setBusy(true);
    try {
      let payload = built.payload;
      if (spec.key === 'download' && attachment) {
        const upload = staged?.file === attachment ? staged : await api.request<{ id: string }>(
          'POST', `/api/devices/${seg(device.id)}/staged-files`, { blob: attachment, query: { filename: attachment.name } },
        );
        setStaged({ id: upload.id, file: attachment });
        payload = { ...payload, stagedFileId: upload.id };
      }
      const action = await devicesApi.createAction(device.id, {
        app_id: spec.appId,
        kind: spec.kind,
        payload,
        reason: actionReason(spec.kind, draft.reason),
      });
      setCreated(action);
      setDraft(EMPTY);
      setAck(false);
      setKey('');
      setAttachment(null);
      setStaged(null);
      onCreated(action);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Executar ação">
      {!active ? (
        <p className="state state-info">Ações só podem ser enviadas a dispositivos ativos (este está no estado “{label(DEVICE_STATE_LABEL, device.state)}”).</p>
      ) : null}
      {created ? (
        <div className="state state-success" role="status">
          Ação criada: <ActionStateBadge state={created.state} />{' '}
          {created.state === 'requested' ? 'aguardando a aprovação de outro administrador. ' : null}
          <Link to={actionHref(created.id)}>Acompanhar a ação</Link>
        </div>
      ) : null}
      <form onSubmit={submit} className="stack" aria-label="Executar ação no dispositivo">
        <Field label="Ação">
          <select
            value={key}
            onChange={(e) => {
              setKey(e.target.value);
              setLocalError(null);
              setError(null);
            }}
            disabled={!active || busy}
          >
            <option value="">Selecione…</option>
            {ACTION_SPECS.filter(supports).map((s) => {
              const allowed = auth.can(s.minRole) && !s.unavailable;
              return (
                <option key={s.key} value={s.key} disabled={!allowed}>
                  {s.label}
                  {s.fourEyes ? ' · quatro olhos' : ''}
                  {s.unavailable ? ' (indisponível)' : !allowed ? ` (requer ${ROLE_LABEL[s.minRole]})` : ''}
                </option>
              );
            })}
          </select>
        </Field>
        {ACTION_SPECS.filter((s) => supports(s) && s.unavailable).map((s) => (
          <p key={s.key} className="field-hint" role="note">
            <strong>{s.kind}:</strong> {s.unavailable}
          </p>
        ))}
        {spec ? <p className="field-hint">{actionHelp(spec, os)}</p> : null}
        {/* Contract §13.3: a notice, not a block; the agent answers with a clear failure (Linux only). */}
        {spec?.viaResponder ? <ResponderNotice health={device.health} os={os} /> : null}
        {/* The host clock: beyond the agent's tolerance it refuses every signed action (notice, not a block). */}
        <ClockNotice health={device.health} os={os} />
        {spec?.fourEyes ? (
          <div className="state state-warning" role="note">
            {FOUR_EYES_NOTE}
          </div>
        ) : null}
        {key === 'isolate' && supportsIsolationExpiry(device) ? (
          <Field
            label="Duração do isolamento"
            hint="Com prazo, o agente libera o host sozinho quando ele vence e o console acompanha."
          >
            <select value={draft.isolationExpiry} onChange={(e) => set({ isolationExpiry: e.target.value })}>
              {ISOLATION_EXPIRY_CHOICES.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </select>
          </Field>
        ) : null}
        {key === 'isolate' || key === 'release' ? (
          <div className="state state-info" role="note">
            O estado do host só muda depois que o agente confirmar. Até lá ele aparece como
            {key === 'isolate' ? ' “Isolamento pendente”' : ' “Liberação pendente” (e continua isolado)'}.
          </div>
        ) : null}
        {key === 'container-isolate' || key === 'container-release' ? (
          <>
            <Field
              label="Contêiner"
              hint="Id do contêiner (ao menos os 12 primeiros hexadecimais, como mostra o runtime) ou o nome LXC/nspawn. A aba Contêineres lista os vistos neste host."
            >
              <input
                className="mono"
                value={draft.containerId ?? ''}
                onChange={(e) => set({ containerId: e.target.value })}
                maxLength={128}
                required
              />
            </Field>
            {key === 'container-isolate' ? (
              <>
                <Field label="Duração do isolamento" hint="Com prazo, o agente libera o contêiner sozinho quando ele vence.">
                  <select value={draft.isolationExpiry} onChange={(e) => set({ isolationExpiry: e.target.value })}>
                    {ISOLATION_EXPIRY_CHOICES.map((c) => (
                      <option key={c.value} value={c.value}>
                        {c.label}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Exceções de rede (opcional, um CIDR por linha, máx. 64)" hint={CONTAINER_EXCLUSION_RULE}>
                  <textarea
                    className="mono"
                    rows={3}
                    value={draft.containerExclusions ?? ''}
                    onChange={(e) => set({ containerExclusions: e.target.value })}
                    placeholder={'10.20.0.0/16\n192.168.10.0/24'}
                  />
                </Field>
              </>
            ) : null}
            <div className="state state-info" role="note">
              {CONTAINER_CONFIRM_NOTE}
            </div>
          </>
        ) : null}
        {key === 'network-block' || key === 'network-unblock' ? (
          <>
            <Field label="Endereços IP" hint="Um por linha (ou separados por vírgula), de 1 a 32. Só endereços, sem rede (CIDR).">
              <textarea
                className="mono"
                rows={3}
                value={draft.networkIps ?? ''}
                onChange={(e) => set({ networkIps: e.target.value })}
                placeholder="203.0.113.7"
                required
              />
            </Field>
            {key === 'network-block' ? (
              <Field label="Validade do bloqueio" hint="Depois disso o agente remove o IP da lista sozinho.">
                <select value={draft.networkTtl ?? NETWORK_BLOCK_DEFAULT_TTL} onChange={(e) => set({ networkTtl: e.target.value })}>
                  {NETWORK_BLOCK_TTL_CHOICES.map((c) => (
                    <option key={c.value} value={c.value}>
                      {c.label}
                    </option>
                  ))}
                </select>
              </Field>
            ) : null}
            <div className="state state-info" role="note">
              {(device.status?.networkBlock as { mode?: unknown } | undefined)?.mode === 'audit'
                ? NETWORK_BLOCK_AUDIT_NOTE
                : key === 'network-block'
                  ? NETWORK_BLOCK_ENFORCE_NOTE
                  : null}{' '}
              O estado só muda depois que o agente confirmar.
            </div>
          </>
        ) : null}
        {key === 'livequery' ? (
          <>
            <Field label="Consulta SQL" hint="Somente leitura; o agente valida e limita o resultado.">
              <textarea
                className="mono"
                rows={5}
                value={draft.sql}
                onChange={(e) => set({ sql: e.target.value })}
                maxLength={16384}
                placeholder="SELECT pid, name, path FROM processes LIMIT 50;"
                required
              />
            </Field>
            <Field label="ID da consulta (opcional)">
              <input value={draft.queryId} onChange={(e) => set({ queryId: e.target.value })} maxLength={128} />
            </Field>
          </>
        ) : null}
        {key === 'scan' ? (
          <>
            <Field label="Nome da varredura (opcional)">
              <input value={draft.scanName} onChange={(e) => set({ scanName: e.target.value })} maxLength={128} />
            </Field>
            {caps.scanPaths ? (
              <Field label="Caminhos (opcional, um por linha, absolutos)">
                <textarea
                  className="mono"
                  rows={3}
                  value={draft.scanPaths}
                  onChange={(e) => set({ scanPaths: e.target.value })}
                  placeholder={'/home\n/tmp'}
                />
              </Field>
            ) : null}
            {scanOptions.memory ? (
              <label className="check">
                <input type="checkbox" checked={!!draft.scanMemory} onChange={(e) => set({ scanMemory: e.target.checked })} />
                Varrer também a memória dos processos
              </label>
            ) : null}
            {scanOptions.boot ? (
              <label className="check">
                <input type="checkbox" checked={!!draft.scanBoot} onChange={(e) => set({ scanBoot: e.target.checked })} />
                Varrer também os setores de boot dos discos
              </label>
            ) : null}
            {scanOptions.memory || scanOptions.boot ? (
              <p className="field-hint">
                Antes dos arquivos, com o mesmo motor e conteúdo. Uma detecção na memória é reportada; o processo não é encerrado.
              </p>
            ) : null}
          </>
        ) : null}
        {key === 'threatclear' ? (
          <>
            <label className="check">
              <input type="checkbox" checked={draft.clearAll} onChange={(e) => set({ clearAll: e.target.checked })} />
              Limpar todas as ameaças
            </label>
            {!draft.clearAll ? (
              <Field label="ID de correlação">
                <input
                  value={draft.correlationId}
                  onChange={(e) => set({ correlationId: e.target.value })}
                  maxLength={128}
                />
              </Field>
            ) : null}
          </>
        ) : null}
        {key === 'qrestore' || key === 'qdelete' ? (
          <Field label="ID do item em quarentena">
            <input
              value={draft.quarantineId}
              onChange={(e) => set({ quarantineId: e.target.value })}
              maxLength={128}
              required
            />
          </Field>
        ) : null}
        {key === 'run' ? (
          <Field label="Comandos (um nome por linha)" hint="Máximo de 32 comandos.">
            <textarea
              className="mono"
              rows={4}
              value={draft.commands}
              onChange={(e) => set({ commands: e.target.value })}
              required
            />
          </Field>
        ) : null}
        {key === 'kill' ? (
          <>
            <Field label="PID">
              <input inputMode="numeric" value={draft.pid ?? ''} onChange={(e) => set({ pid: e.target.value })} required />
            </Field>
            <Field
              label="startTime"
              hint={os === 'windows' ? 'Instante de criação FILETIME: último número de process_guid (win:PID:FILETIME). Copie todos os dígitos.' : 'Campo 22 de /proc/<pid>/stat (ticks desde o boot): coluna start_ticks da tabela processes do LiveQuery.'}
            >
              <input
                inputMode="numeric"
                className="mono"
                value={draft.startTime ?? ''}
                onChange={(e) => set({ startTime: e.target.value })}
                required
              />
            </Field>
            {os === 'linux' ? <><Field label="bootId (opcional)" hint="Com ele, o agente recusa se o host reiniciou desde a observação.">
              <input className="mono" value={draft.bootId ?? ''} onChange={(e) => set({ bootId: e.target.value })} maxLength={36} />
            </Field>
            <label className="check">
              <input type="checkbox" checked={draft.tree ?? false} onChange={(e) => set({ tree: e.target.checked })} />
              Encerrar também todos os descendentes (árvore)
            </label></> : null}
          </>
        ) : null}
        {key === 'download' ? (
          <>
            <Field label="Arquivo para entregar" hint="Até 64 MiB. A entrega expira em até 15 minutos.">
              <input type="file" required disabled={busy} onChange={(e) => { setAttachment(e.target.files?.[0] ?? null); setStaged(null); }} />
            </Field>
            <Field label="Caminho de destino" hint="Caminho absoluto em uma pasta existente. O arquivo não será executado.">
              <input className="mono" value={draft.path ?? ''} disabled={busy} onChange={(e) => set({ path: e.target.value })} required />
            </Field>
          </>
        ) : null}
        {key === 'delete' ? (
          <>
            <Field label="Caminho do arquivo">
              <input className="mono" value={draft.path ?? ''} onChange={(e) => set({ path: e.target.value })} required />
            </Field>
            <Field
              label="SHA-256 do arquivo"
              hint={os === 'windows' ? 'Obrigatório: o arquivo só é apagado se seu SHA-256 conferir.' : 'Obrigatório fora de /tmp, /var/tmp e /home; o agente só apaga se o conteúdo conferir.'}
            >
              <input
                className="mono"
                value={draft.sha256 ?? ''}
                onChange={(e) => set({ sha256: e.target.value })}
                maxLength={64}
              />
            </Field>
          </>
        ) : null}
        {key === 'kill' || key === 'delete' ? (
          <>
            <label className="check">
              <input
                type="checkbox"
                checked={draft.dryRun ?? false}
                onChange={(e) => {
                  set({ dryRun: e.target.checked });
                  setAck(false);
                }}
              />
              Simular primeiro (dryRun)
            </label>
            {draft.dryRun ? (
              <div className="state state-info" role="note">
                {DRY_RUN_NOTE}
              </div>
            ) : null}
          </>
        ) : null}
        {key === 'upload' || key === 'uploadfolder' ? (
          <Field label={key === 'upload' ? 'Caminho do arquivo' : 'Caminho da pasta'}>
            <input className="mono" value={draft.path ?? ''} onChange={(e) => set({ path: e.target.value })} required />
          </Field>
        ) : null}
        {key === 'safestore' ? (
          <>
            <Field label="Identificador do item no cofre">
              <input value={draft.guid ?? ''} onChange={(e) => set({ guid: e.target.value })} maxLength={256} required />
            </Field>
            <Field label="Justificativa da exportação" hint="Vai assinada ao agente e fica na auditoria dele.">
              <input
                value={draft.justification ?? ''}
                onChange={(e) => set({ justification: e.target.value })}
                maxLength={256}
                required
              />
            </Field>
          </>
        ) : null}
        {key === 'upload' || key === 'uploadfolder' || key === 'safestore' ? (
          <Field label="Tamanho máximo em MiB (opcional)" hint="A plataforma aceita até o teto configurado (padrão 64 MiB).">
            <input inputMode="numeric" value={draft.maxSizeMb ?? ''} onChange={(e) => set({ maxSizeMb: e.target.value })} />
          </Field>
        ) : null}
        {key === 'diagnostics' ? (
          <Field label="Motivo registrado no pacote (opcional)">
            <input value={draft.diagReason ?? ''} onChange={(e) => set({ diagReason: e.target.value })} maxLength={256} />
          </Field>
        ) : null}
        {spec ? (
          <Field
            label={reasonLabel(spec.kind)}
            hint={reasonRequired(spec.kind) ? undefined : 'Ação de rotina: não precisa de motivo.'}
          >
            <textarea
              rows={2}
              value={draft.reason}
              onChange={(e) => set({ reason: e.target.value })}
              minLength={reasonRequired(spec.kind) ? MIN_REASON : undefined}
              maxLength={reasonRequired(spec.kind) ? MAX_REASON : MAX_COMMENT}
              required={reasonRequired(spec.kind)}
            />
          </Field>
        ) : null}
        {localError ? (
          <div className="inline-error" role="alert">
            {localError}
          </div>
        ) : null}
        <InlineError error={error} />
        {irreversible ? (
          <label className="check irreversible-ack">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
            <span>
              {key === 'kill'
                ? `Entendo que o processo será encerrado de verdade em ${device.hostname || 'este dispositivo'}, sem simulação.`
                : `Entendo que o arquivo será apagado de verdade em ${device.hostname || 'este dispositivo'}, sem simulação.`}
            </span>
          </label>
        ) : null}
        {spec ? (
          <div>
            <button
              type="submit"
              className={`btn ${key === 'isolate' || irreversible ? 'btn-danger' : 'btn-primary'}`}
              disabled={busy || !active}
            >
              {busy
                ? 'Enviando…'
                : spec.fourEyes
                  ? 'Solicitar (requer aprovação)'
                  : (key === 'kill' || key === 'delete') && draft.dryRun
                    ? 'Simular'
                    : key === 'kill'
                      ? 'Encerrar processo'
                      : key === 'delete'
                        ? 'Apagar arquivo'
                        : 'Enviar ação'}
            </button>
          </div>
        ) : null}
      </form>
    </Card>
  );
}
