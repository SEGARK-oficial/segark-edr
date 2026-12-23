import type { AiAssetType, AiChange, AiRisk, ContainmentState, SourceStatus } from '../../api/ai';
import type { Tone } from '../../components/ui';
import { formatNumber, plural } from '../../lib/format';

/** Vocabulário da governança de IA na console (pt-BR), num lugar só: a página, a aba do host e os testes. */

export const ASSET_TYPE_LABEL: Record<AiAssetType, string> = {
  mcp_server: 'Servidor MCP',
  instruction: 'Instrução ou skill',
  model: 'Modelo local',
};

export const ASSET_TYPE_PLURAL: Record<AiAssetType, string> = {
  mcp_server: 'Servidores MCP',
  instruction: 'Instruções e skills',
  model: 'Modelos locais',
};

export const RISK_LABEL: Record<Exclude<AiRisk, ''>, string> = {
  high: 'Alto',
  medium: 'Médio',
  low: 'Baixo',
  none: 'Sem risco conhecido',
};

/** Só o risco alto ganha cor: o resto é texto (a cor fica para o que pede atenção). */
export const RISK_TONE: Partial<Record<AiRisk, Tone>> = { high: 'danger', medium: 'warning' };

export const CHANGE_LABEL: Record<Exclude<AiChange, ''>, string> = {
  added: 'Apareceu',
  changed: 'Mudou',
  removed: 'Removido',
};

/** Por que uma fonte da varredura ficou incompleta, e o que isso quer dizer para a leitura. */
export const SOURCE_STATUS: Record<Exclude<SourceStatus, '' | 'complete'>, { label: string; why: string }> = {
  truncated: {
    label: 'Truncada',
    why: 'A varredura parou no teto de entradas ou de profundidade: pode haver ativos além do que foi lido.',
  },
  unreadable: {
    label: 'Ilegível',
    why:
      'O agente não conseguiu ler (permissão, link não seguido ou home de outro usuário em 0700 lida sem root). ' +
      'Com o responder ligado, a varredura agendada lê como root; sem ele, rode a varredura completa no host.',
  },
  parse_error: {
    label: 'Formato não reconhecido',
    why: 'O arquivo existe mas o agente não reconheceu o formato: os ativos dele não foram lidos.',
  },
};

/** A fonte `privileged` não é um arquivo: diz se a varredura agendada passou pelo responder (root). */
export const PRIVILEGED_SOURCE = 'privileged';
export const PRIVILEGED_UNREADABLE = {
  label: 'Varredura sem root',
  why:
    'O responder (root) não respondeu e o agente varreu com o próprio usuário: homes de outros usuários podem ter ficado ' +
    'de fora. Nada é removido por isso; confira o responder na aba Proteção do host.',
};

export const SOURCE_INCOMPLETE_NOTE =
  'Fonte incompleta não é remoção: o ativo continua listado até o agente ler a fonte inteira duas vezes sem ele.';

export const STATE_LABEL: Record<ContainmentState, string> = {
  planning: 'Simulando no host',
  plan_failed: 'Simulação recusada',
  plan_expired: 'Plano vencido',
  awaiting_approval: 'Aguardando autorização',
  approved: 'Autorizada, pronta para executar',
  approval_expired: 'Autorização vencida',
  executing: 'Executando',
  confirmed: 'Contida e confirmada',
  partial: 'Parcial: processos sobreviveram',
  failed: 'Falhou',
  expired: 'Não entregue: o host não buscou a ordem',
  cancelled: 'Cancelada',
};

export const STATE_TONE: Record<ContainmentState, Tone> = {
  planning: 'pending',
  plan_failed: 'danger',
  plan_expired: 'neutral',
  awaiting_approval: 'warning',
  approved: 'info',
  approval_expired: 'warning',
  executing: 'pending',
  confirmed: 'success',
  partial: 'danger',
  failed: 'danger',
  expired: 'warning',
  cancelled: 'neutral',
};

/** As cinco etapas da contenção e em qual o estado está (índice 0..4). */
export const STEPS = ['Preparar', 'Autorizar', 'Executar', 'Confirmar', 'Recuperar'] as const;

export function stepOf(state: ContainmentState): number {
  switch (state) {
    case 'planning':
    case 'plan_failed':
    case 'plan_expired':
      return 0;
    case 'awaiting_approval':
    case 'approval_expired':
      return 1;
    case 'approved':
    case 'executing':
      return 2;
    case 'confirmed':
      return 3;
    case 'partial':
    case 'failed':
    case 'expired':
      return 4;
    case 'cancelled':
      return -1;
  }
}

export const CATEGORY_LABEL: Record<string, string> = {
  ai_agent: 'agente de IA',
  ai_chat: 'chat de IA',
  ai_local_runtime: 'runtime local de IA',
  ai_mcp_server: 'servidor MCP',
};

/** `kboot8:pid:ticks` (Linux) ou `win:pid:filetime` (Windows) → `{boot, pid, ticks}`; null fora dos dois formatos. */
export function parseInstance(value: string | null | undefined): { boot: string; pid: number; ticks: string } | null {
  const m = /^([0-9a-f]{8}|win):([0-9]{1,10}):([0-9]{1,20})$/.exec(value ?? '');
  return m ? { boot: m[1], pid: Number(m[2]), ticks: m[3] } : null;
}

/** The fingerprint, short (the full value stays in the title). */
export function shortPrint(value: string): string {
  return value.length > 12 ? `${value.slice(0, 12)}…` : value;
}

// ----------------------------------------------------------------------------- cadeia de suprimentos (fase 5)

/** Garantia da identidade: verificada (hash confere com o digest declarado) é a única que vem do conteúdo. */
export const IDENTITY_LABEL: Record<string, string> = {
  verified: 'Verificada',
  pinned: 'Fixada',
  name_only: 'Só pelo nome',
  unknown: 'Desconhecida',
};

export const IDENTITY_TONE: Record<string, Tone> = { verified: 'success', pinned: 'info', name_only: 'warning', unknown: 'warning' };

export const IDENTITY_WHY: Record<string, string> = {
  verified: 'O sha256 calculado do arquivo é igual ao digest declarado pelo armazenamento.',
  pinned: 'Versão exata, digest OCI, commit ou digest declarado ainda não conferido.',
  name_only: 'Só o nome do pacote ou do serviço: outra versão com o mesmo nome passaria.',
  unknown: 'Caminho local, script, ou o hash calculado diverge do declarado.',
};

/** As razões dos sinais de instrução e do risco de carga do modelo (nunca o texto do ativo). */
export const SIGNAL_LABEL: Record<string, string> = {
  invisible_unicode: 'Unicode invisível',
  pipe_to_shell: 'Download e execução',
  concealment: 'Ocultar ação',
  auto_approve: 'Aprovação automática',
  secret_reference: 'Referência a segredo',
  exfil_endpoint: 'Endpoint de coleta',
  raw_ip_url: 'URL com IP cru',
  encoded_blob: 'Dados codificados',
  pickle_dangerous_import: 'Pickle importa módulo perigoso',
  pickle_nonstandard_import: 'Pickle importa fora da lista',
  pickle: 'Pickle (executa ao carregar)',
  pickle_unparsed: 'Pickle ilegível',
  llamafile: 'Executável com modelo (llamafile)',
  gguf_chat_template: 'Template GGUF com escape',
  onnx_custom_op: 'Operador ONNX customizado',
  onnx_external_data_traversal: 'Dado externo ONNX fora da pasta',
  onnx_external_data: 'Dado externo ONNX',
  remote_code: 'Código remoto do hub',
  scan_incomplete: 'Análise incompleta',
  format_unknown: 'Formato desconhecido',
};

export const signalLabel = (s: string) => SIGNAL_LABEL[s] ?? s;

/** Estado da análise do ativo; tudo o que não é `complete` fica visível como aviso, nunca como "sem risco". */
export const ANALYSIS_LABEL: Record<string, string> = {
  complete: 'Completa',
  truncated: 'Truncada',
  timeout: 'Tempo esgotado',
  unsupported: 'Variante não suportada',
  unknown_format: 'Formato desconhecido',
  error: 'Erro de leitura',
};

export const ANALYSIS_WHY: Record<string, string> = {
  truncated: 'A análise passou de um teto (bytes, texto ou profundidade): o que ficou além dele não foi lido.',
  timeout: 'A análise passou do prazo por arquivo: o arquivo não foi lido até o fim.',
  unsupported: 'Variante conhecida do formato que o agente ainda não lê.',
  unknown_format: 'Extensão de modelo com um cabeçalho que não é de nenhum formato conhecido.',
  error: 'O agente não conseguiu ler o arquivo (permissão, arquivo removido).',
};

/** A análise não leu tudo: ausência de sinais aqui não quer dizer "sem risco". */
export const analysisIncomplete = (analysis: string | undefined | null) => Boolean(analysis) && analysis !== 'complete';

/** O que mudou num ativo (agente) ou numa ferramenta MCP (campos da identidade). */
export const ASPECT_LABEL: Record<string, string> = {
  dependency: 'Dependência',
  permissions: 'Permissões',
  state: 'Estado',
  content: 'Conteúdo',
  signals: 'Sinais',
  load_risk: 'Risco de carga',
  title: 'Título',
  description: 'Descrição',
  inputSchema: 'Esquema de entrada',
  outputSchema: 'Esquema de saída',
  annotations: 'Anotações',
};

export const aspectLabel = (s: string) => ASPECT_LABEL[s] ?? s;
export const ASPECT_UNKNOWN = 'motivo não informado pelo agente';

export const INTEGRITY_LABEL: Record<string, string> = {
  none: 'Nenhuma',
  declared: 'Digest declarado pela origem',
  computed: 'Hash calculado no host',
  verified: 'Calculado e declarado conferem',
};

export const ORIGIN_LABEL: Record<string, string> = {
  local_path: 'caminho local',
  remote_service: 'serviço remoto',
  file: 'arquivo',
  project: 'projeto',
  unknown: 'desconhecida',
};

export const ASSESSMENT_STATUS_LABEL: Record<string, string> = {
  open: 'Aberta',
  accepted: 'Aceita',
  accepted_with_exception: 'Aceita com exceção',
  rejected: 'Recusada',
  superseded: 'Substituída',
};

export const ASSESSMENT_STATUS_PLURAL: Record<string, string> = {
  open: 'Abertas',
  accepted: 'Aceitas',
  accepted_with_exception: 'Aceitas com exceção',
  rejected: 'Recusadas',
  superseded: 'Substituídas',
};

export const ASSESSMENT_STATUS_TONE: Record<string, Tone> = {
  open: 'warning',
  accepted: 'success',
  accepted_with_exception: 'info',
  rejected: 'danger',
  superseded: 'neutral',
};

export const DECISION_LABEL: Record<string, string> = {
  accept: 'Aceitar',
  accept_with_exception: 'Aceitar com exceção',
  reject: 'Recusar',
};

export const TRIGGER_LABEL: Record<string, string> = {
  asset_changed: 'O ativo mudou',
  tool_identity_changed: 'A identidade da ferramenta MCP mudou',
};

export const EXCEPTION_WHY_LABEL: Record<string, string> = {
  pinned_to_old_identity: 'Fixada na identidade antiga',
  not_pinned: 'Não fixada na identidade: revisar',
  server_changed: 'Servidor mudou',
};

export const CONTROL_STATUS_LABEL: Record<string, string> = {
  valid: 'Válido',
  expired: 'Vencido',
  undefined: 'Sem escopo definido',
};

export const CONTROL_STATUS_TONE: Record<string, Tone> = { valid: 'success', expired: 'danger', undefined: 'warning' };

export const CONTROL_DISCLAIMER = 'O mapeamento indica evidência do produto; não certifica conformidade.';

/** "Servidor MCP" no meio da frase: só a primeira letra desce, a sigla fica. */
export const lowerFirst = (s: string) => s.charAt(0).toLowerCase() + s.slice(1);

/** O recibo do agente em palavras. O total é o que o agente diz (a lista é cortada e pode não vir), nunca um "2 de 0". */
export function receiptText(r: { confirmed: number; processes: unknown[]; processes_total?: number }): string {
  const total = Math.max(r.processes_total ?? 0, r.processes.length);
  if (total) return `${formatNumber(r.confirmed)} de ${plural(total, 'processo confirmado', 'processos confirmados')}`;
  if (r.confirmed) return `${plural(r.confirmed, 'processo confirmado', 'processos confirmados')} (o recibo não trouxe a lista)`;
  return 'o recibo não trouxe nenhum processo: nada foi confirmado como encerrado';
}
