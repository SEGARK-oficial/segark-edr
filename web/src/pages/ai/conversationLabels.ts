import type { Tone } from '../../components/ui';
import type {
  CaptureMode,
  ContentState,
  ConvConfidence,
  ConvDecision,
  ConvEvent,
  ConvRole,
  ConvSource,
  Redaction,
  RiskSignal,
  TreeLink,
  TreeNodeKind,
} from '../../api/aiConversations';

/** Rótulos da investigação de conversas com IA (contrato `docs/features/investigacao-conversas-ia.md`). */

export const SOURCE_LABEL: Record<ConvSource, string> = {
  transcript: 'Histórico do cliente',
  hook: 'Ao vivo, pelo cliente',
  gateway: 'Gateway MCP',
  extension: 'Extensão do navegador',
};

/** O nome curto de cada fonte no selo de um item ("histórico + ao vivo"). */
export const SOURCE_SHORT: Record<ConvSource, string> = {
  transcript: 'histórico',
  hook: 'ao vivo',
  gateway: 'gateway',
  extension: 'extensão',
};

/** Onde a política decidiu a chamada. */
export const DECIDED_AT: Record<ConvSource, string> = {
  transcript: 'pelo histórico do cliente',
  hook: 'no cliente de IA',
  gateway: 'no gateway MCP',
  extension: 'na extensão do navegador',
};

/** "histórico + ao vivo + gateway". */
export function sourcesText(sources: ConvSource[]): string {
  return sources.map((s) => SOURCE_SHORT[s]).join(' + ');
}

export const MILESTONE_LABEL: Record<'session_start' | 'session_end', string> = {
  session_start: 'Sessão iniciada',
  session_end: 'Sessão encerrada',
};

/** Os motivos que o cliente informa nos marcos (o resto aparece como veio). */
const MILESTONE_REASON: Record<string, string> = {
  startup: 'início',
  resume: 'retomada',
  clear: 'depois de limpar',
  compact: 'depois de compactar',
  logout: 'saída do usuário',
  prompt_input_exit: 'saída pelo prompt',
  other: 'outro motivo',
};

export function milestoneReason(reason: string | null): string | null {
  if (!reason) return null;
  return MILESTONE_REASON[reason] ? `${MILESTONE_REASON[reason]} (${reason})` : reason;
}

export const ROLE_LABEL: Record<ConvRole, string> = {
  user: 'Pergunta',
  assistant: 'Resposta',
  tool_call: 'Chamada de ferramenta',
  tool_result: 'Resultado',
  system: 'Sistema',
  subagent: 'Subagente',
};

/** O selo da decisão da governança numa chamada: o texto diz o efeito, a cor só reforça. */
export const DECISION_BADGE: Record<Exclude<ConvDecision, ''>, { label: string; tone: Tone }> = {
  allow: { label: 'Permitida', tone: 'success' },
  audit: { label: 'Auditada', tone: 'info' },
  ask: { label: 'Pediu aprovação', tone: 'warning' },
  deny: { label: 'Negada', tone: 'danger' },
  would_ask: { label: 'Pediria aprovação (auditoria)', tone: 'pending' },
  would_deny: { label: 'Seria negada (auditoria)', tone: 'warning' },
};

export const RISK_LABEL: Record<RiskSignal, string> = {
  sensitive: 'Dados sensíveis',
  destructive: 'Ferramenta destrutiva',
  denied: 'Chamada negada',
  late_mask: 'Segredo mascarado pela plataforma',
  loss: 'Perda ou corte',
  injection_signals: 'Indício de injeção',
};

export const RISK_HINT: Record<RiskSignal, string> = {
  sensitive: 'Máscara de segredo ou dado pessoal achado pelos classificadores.',
  destructive: 'Chamada a ferramenta que apaga, força ou destrói.',
  denied: 'A governança negou ou pediu aprovação sem resposta.',
  late_mask: 'O produtor deixou passar um segredo e a plataforma o mascarou.',
  loss: 'Eventos perdidos, conteúdo cortado ou resposta em fluxo incompleta.',
  injection_signals: 'Um texto lido pela IA parece dar ordens a ela. É observação: nada foi bloqueado por isso.',
};

export const RISK_TONE: Record<RiskSignal, Tone> = {
  sensitive: 'warning',
  destructive: 'danger',
  denied: 'danger',
  late_mask: 'critical',
  loss: 'neutral',
  injection_signals: 'warning',
};

/** Do que mais pede uma pessoa ao que só informa. */
export const RISK_ORDER: RiskSignal[] = ['denied', 'destructive', 'injection_signals', 'late_mask', 'sensitive', 'loss'];

/** Os sinais que viram selo na lista; os outros são metadado e ficam em texto, sem competir com estes. */
export const ATTENTION_SIGNALS: RiskSignal[] = ['denied', 'destructive', 'injection_signals', 'late_mask'];

export const INJECTION_LABEL: Record<string, string> = {
  injection_instruction: 'texto com ordens para a IA',
  injection_hidden_text: 'texto escondido',
  injection_exfil_request: 'pedido para mandar dados para fora',
  injection_tool_redirect: 'tentativa de trocar a ferramenta usada',
};

export const LINK_TEXT: Record<TreeLink, string> = {
  conversation: 'evento da conversa',
  exact: 'mesmo processo (exato)',
  inherited: 'marca herdada da instância',
  time_window: 'janela de tempo e ascendência',
};

export const LINK_BADGE_TONE: Record<TreeLink, Tone> = {
  conversation: 'neutral',
  exact: 'success',
  inherited: 'info',
  time_window: 'warning',
};

/** Confiança da correlação sessão ↔ instância que o agente informa (contrato do agente §6). */
export const CORRELATION_TEXT: Record<ConvConfidence, string> = {
  high: 'alta',
  medium: 'média',
  low: 'baixa',
  none: 'sem processo',
};

/** O que cada nível quer dizer (dica do selo). */
export const CORRELATION_HINT: Record<ConvConfidence, string> = {
  high: 'processo visto no cliente ou no gateway',
  medium: 'sessão casada pelo histórico',
  low: 'só o dono do arquivo',
  none: 'navegador, sem processo',
};

export const CORRELATION_TONE: Record<ConvConfidence, Tone> = {
  high: 'success',
  medium: 'info',
  low: 'warning',
  none: 'neutral',
};

export const NODE_KIND_LABEL: Record<TreeNodeKind, string> = {
  agent: 'Agente',
  turn: 'Turno',
  tool_call: 'Chamada',
  subagent: 'Subagente',
  process: 'Processo',
  file: 'Arquivo',
  network: 'Rede',
};

export const CAPTURE_LABEL: Record<CaptureMode | 'mixed', string> = {
  full: 'Conteúdo',
  metadata: 'Só metadados',
  off: 'Desligada',
  mixed: 'Conteúdo e metadados',
};

export const CONTENT_STATE_TEXT: Record<Exclude<ContentState, 'shown'>, string> = {
  restricted: 'Conteúdo restrito: requer a permissão Ver conteúdo de IA.',
  metadata_only: 'A política de captura guardou só metadados desta mensagem.',
  absent: 'Esta mensagem não tem texto.',
};

// Clientes que o agente captura (contrato do agente, conversas-ia.md §0)
export const CLIENT_NAMES: Record<string, string> = {
  claude_code: 'Claude Code',
  codex: 'Codex',
  gemini_cli: 'Gemini CLI',
  qwen_code: 'Qwen Code',
  copilot_cli: 'Copilot CLI',
  copilot_vscode: 'Copilot Chat (VS Code)',
  cline: 'Cline',
  roo_code: 'Roo Code',
  continue: 'Continue',
  cursor: 'Cursor',
  // só no inventário (configuração MCP)
  claude_desktop: 'Claude Desktop',
  windsurf: 'Windsurf',
  vscode: 'VS Code',
  vscode_insiders: 'VS Code Insiders',
  zed: 'Zed',
  amazon_q: 'Amazon Q Developer',
  kiro: 'Kiro',
  roo: 'Roo Code',
  opencode: 'OpenCode',
  aider: 'Aider',
  mcp: 'Cliente MCP não identificado',
  mcp_gateway: 'Gateway MCP',
  // apps web (extensão de navegador)
  chatgpt_web: 'ChatGPT (web)',
  openai_platform_web: 'OpenAI Platform (web)',
  claude_web: 'Claude (web)',
  claude_platform_web: 'Claude Platform (web)',
  copilot_web: 'Microsoft Copilot (web)',
  m365_copilot_web: 'Microsoft 365 Copilot (web)',
  copilot_studio_web: 'Copilot Studio (web)',
  gemini_web: 'Gemini (web)',
  google_ai_studio_web: 'Google AI Studio (web)',
  notebooklm_web: 'NotebookLM (web)',
  jules_web: 'Jules (web)',
  perplexity_web: 'Perplexity (web)',
  poe_web: 'Poe (web)',
  deepseek_web: 'DeepSeek (web)',
  chatbox_web: 'Chatbox (web)',
  mistral_web: 'Le Chat (web)',
  meta_ai_web: 'Meta AI (web)',
  grok_web: 'Grok (web)',
  qwen_web: 'Qwen (web)',
  kimi_web: 'Kimi (web)',
  doubao_web: 'Doubao (web)',
  zai_web: 'Z.ai (web)',
  character_ai_web: 'Character.AI (web)',
  you_web: 'You.com (web)',
  pi_web: 'Pi (web)',
  duck_ai_web: 'Duck.ai (web)',
  venice_web: 'Venice (web)',
  groq_web: 'GroqCloud (web)',
  openrouter_web: 'OpenRouter (web)',
  arena_web: 'Arena (web)',
  phind_web: 'Phind (web)',
  blackbox_web: 'Blackbox AI (web)',
  genspark_web: 'Genspark (web)',
  manus_web: 'Manus (web)',
  devin_web: 'Devin (web)',
  v0_web: 'v0 (web)',
  lovable_web: 'Lovable (web)',
  bolt_web: 'Bolt (web)',
};

/** O nome do cliente de IA; os apps web (`<app>_web`) aparecem como "app (web)". */
export function clientName(client: string): string {
  if (CLIENT_NAMES[client]) return CLIENT_NAMES[client];
  if (client.endsWith('_web')) return `${client.slice(0, -4)} (web)`;
  return client || 'cliente desconhecido';
}

/** `aws_key × 2, cpf × 1`. */
export function countsText(items: Redaction[]): string {
  return items.map((r) => `${r.kind} × ${r.count}`).join(', ');
}

export function totalCount(items: Redaction[]): number {
  return items.reduce((n, r) => n + r.count, 0);
}

export function shortHash(hash: string): string {
  return hash ? `${hash.slice(0, 12)}…` : '—';
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0).replace('.', ',')} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1).replace('.', ',')} MiB`;
}

/** As marcas de perda e corte de um evento, em palavras (na linha do tempo e nos cartões). */
export function lossMarks(e: Pick<ConvEvent, 'truncated' | 'dropped_before' | 'stream' | 'content_len_original'>): string[] {
  const out: string[] = [];
  if (e.dropped_before > 0) out.push(e.dropped_before === 1 ? '1 evento perdido antes' : `${e.dropped_before} eventos perdidos antes`);
  if (e.truncated) out.push(`cortado (original ${bytes(e.content_len_original)})`);
  if (e.stream === 'partial') out.push('resposta em fluxo incompleta');
  if (e.stream === 'unobserved') out.push('resposta em fluxo não observada');
  return out;
}

/** A justificativa para abrir conteúdo: 10 a 500 caracteres (contrato §4.2). */
export const JUSTIFICATION_MIN = 10;
export const JUSTIFICATION_MAX = 500;

export function justificationError(text: string): string | null {
  const n = text.trim().length;
  if (n < JUSTIFICATION_MIN) return `Escreva pelo menos ${JUSTIFICATION_MIN} caracteres: por que você precisa ver o conteúdo.`;
  if (n > JUSTIFICATION_MAX) return `No máximo ${JUSTIFICATION_MAX} caracteres.`;
  return null;
}

/** Marcas de máscara no texto (`[AWS_KEY]`, `[CONNECTION_STRING]`): partes alternadas texto/marca. */
export function splitMasks(text: string): { text: string; mask: boolean }[] {
  const out: { text: string; mask: boolean }[] = [];
  const re = /\[[A-Z][A-Z0-9_]{1,40}\]/g;
  let last = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    if (m.index > last) out.push({ text: text.slice(last, m.index), mask: false });
    out.push({ text: m[0], mask: true });
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last), mask: false });
  return out;
}
