import type { Tone } from '../../components/ui';
import type {
  AccountKind,
  ArtifactFormat,
  BrowserAction,
  BrowserDecision,
  BrowserEffective,
  BrowserMode,
  BrowserReason,
  CoverageState,
  Direction,
  Unsupported,
} from '../../api/browserData';

/**
 * Textos de "Navegador e dados" (fase 4A; contrato do agente `docs/contratos/navegador-rede-dados.md`). Lacuna de
 * cobertura nunca se escreve como bloqueio: "sem cobertura" ou "só relata".
 */

export const BROWSER_MODE_LABEL: Record<BrowserMode, string> = { off: 'Desligada', audit: 'Auditoria', enforce: 'Aplicação' };
export const BROWSER_MODE_NOTE: Record<BrowserMode, string> = {
  off: 'A extensão não decide nada nem relata decisões; só o batimento chega.',
  audit: 'Nada é alterado nem recusado: o que seria orientado, mascarado ou recusado chega como “seria”.',
  enforce: 'As decisões valem nas ações de entrada que a extensão vê: orientar, mascarar e recusar.',
};

export const BROWSER_DECISION_LABEL: Record<BrowserDecision, string> = {
  allow: 'Permitir',
  report: 'Relatar',
  warn: 'Orientar',
  mask: 'Mascarar',
  block: 'Recusar',
};

export const BROWSER_EFFECTIVE_LABEL: Record<BrowserEffective, string> = {
  allow: 'Permitida',
  report: 'Relatada',
  warn: 'Orientada',
  warn_confirmed: 'Orientada; a pessoa seguiu',
  warn_cancelled: 'Orientada; a pessoa desistiu',
  mask: 'Mascarada',
  block: 'Recusada',
  would_warn: 'Seria orientada (auditoria)',
  would_mask: 'Seria mascarada (auditoria)',
  would_block: 'Seria recusada (auditoria)',
};
export const BROWSER_EFFECTIVE_TONE: Partial<Record<BrowserEffective, Tone>> = {
  block: 'danger',
  mask: 'warning',
  warn: 'warning',
  warn_confirmed: 'warning',
  warn_cancelled: 'info',
  would_block: 'pending',
  would_mask: 'pending',
  would_warn: 'pending',
  report: 'info',
};

export const BROWSER_REASON_LABEL: Record<BrowserReason, string> = {
  rule: 'regra da política',
  default_detected: 'padrão com detecção',
  default_clean: 'padrão sem detecção',
  unsupported: 'caso não suportado',
  app_blocked: 'app de IA bloqueado',
  stream_report_only: 'resposta só relata',
  mode_off: 'política desligada',
};

export const ACCOUNT_LABEL: Record<AccountKind, string> = { corporate: 'Corporativa', personal: 'Pessoal', unknown: 'Desconhecida' };
export const DIRECTION_LABEL: Record<Direction, string> = { input: 'Entrada', output: 'Saída' };
export const ACTION_LABEL: Record<BrowserAction, string> = {
  type: 'Digitar',
  paste: 'Colar',
  submit: 'Enviar',
  attach: 'Anexar',
  response_stream: 'Resposta',
  navigate: 'Abrir o app',
};

export const UNSUPPORTED_LABEL: Record<Unsupported, string> = {
  format: 'formato não lido',
  size: 'acima do limite',
  language: 'idioma sem classificador',
  stream: 'resposta em fluxo',
};

export const COVERAGE_LABEL: Record<CoverageState, string> = {
  covered: 'Coberto',
  audit_only: 'Só relata',
  policy_stale: 'Política antiga',
  unmanaged_profile: 'Sem cobertura',
  policy_invalid: 'Sem cobertura',
  extension_inactive: 'Sem cobertura',
  unsupported_browser: 'Sem cobertura',
  mode_off: 'Sem cobertura',
  no_extension: 'Sem cobertura',
};
/** O porquê, ao lado do rótulo: perfil não gerenciado, política recusada etc. */
export const COVERAGE_WHY: Record<CoverageState, string> = {
  covered: 'política aplicada',
  audit_only: 'política em auditoria',
  policy_stale: 'vale a última válida',
  unmanaged_profile: 'perfil não gerenciado',
  policy_invalid: 'política recusada pela extensão',
  extension_inactive: 'extensão inativa',
  unsupported_browser: 'navegador não suportado',
  mode_off: 'política desligada',
  no_extension: 'navegador sem a extensão',
};
export const COVERAGE_NOTE: Record<CoverageState, string> = {
  covered: 'A extensão aplica a política nas ações de entrada que vê.',
  audit_only: 'A extensão relata o que faria; nada é alterado nem recusado.',
  unmanaged_profile: 'Perfil sem a política gerenciada: a extensão não recebeu política e não decide nada.',
  policy_stale: 'A extensão recusou a política nova e segue com a última válida. Corrija o campo e distribua de novo.',
  policy_invalid: 'A extensão recusou a política e não tinha outra válida: não decide nada até uma revisão válida chegar.',
  extension_inactive: 'Sem batimento há mais de 3 intervalos: desligada, removida ou com o navegador fechado.',
  unsupported_browser: 'Fora do Chrome e do Edge 121 ou mais novos: a extensão não roda ali.',
  mode_off: 'A política está desligada: só o batimento chega.',
  no_extension: 'O inventário do agente mostra o navegador, mas nenhuma extensão relata deste host.',
};
export const COVERAGE_TONE: Record<CoverageState, Tone> = {
  covered: 'success',
  audit_only: 'info',
  policy_stale: 'warning',
  unmanaged_profile: 'warning',
  policy_invalid: 'warning',
  extension_inactive: 'warning',
  unsupported_browser: 'neutral',
  mode_off: 'neutral',
  no_extension: 'warning',
};
export const COVERAGE_ORDER: CoverageState[] = [
  'covered',
  'audit_only',
  'policy_stale',
  'extension_inactive',
  'unmanaged_profile',
  'policy_invalid',
  'mode_off',
  'no_extension',
  'unsupported_browser',
];

export const BROWSER_LABEL: Record<string, string> = { chrome: 'Chrome', edge: 'Edge', chromium: 'Chromium', firefox: 'Firefox' };
export const browserName = (b: string) => BROWSER_LABEL[b] ?? b;

export const ARTIFACT_LABEL: Record<ArtifactFormat, { title: string; where: string }> = {
  linux_json: {
    title: 'Linux (JSON)',
    where:
      'Copie para /etc/opt/chrome/policies/managed/ (Chrome), /etc/chromium/policies/managed/ (Chromium, só laboratório) ou /etc/opt/chrome_for_testing/policies/managed/ (Chrome for Testing, o único caminho provado) e reabra o navegador; confira em chrome://policy.',
  },
  chrome_reg: { title: 'Windows: Chrome (.reg)', where: 'Distribua pela GPO ou pelo MDM; confira em chrome://policy.' },
  edge_reg: { title: 'Windows: Edge (.reg)', where: 'Distribua pela GPO ou pelo MDM; confira em edge://policy. Caminho do Edge não verificado num Edge real.' },
  mobileconfig: { title: 'macOS (.mobileconfig)', where: 'Distribua pelo MDM como perfil de dispositivo; confira em chrome://policy.' },
};

export const TOKEN_STATE_LABEL: Record<string, string> = { active: 'Vigente', expiring: 'Vence em breve', expired: 'Vencido', revoked: 'Revogado' };
export const TOKEN_STATE_TONE: Record<string, Tone> = { active: 'success', expiring: 'warning', expired: 'neutral', revoked: 'neutral' };

export const CONFIDENCE_LABEL: Record<string, string> = { high: 'alta', medium: 'média', low: 'baixa', none: 'nenhuma' };
export const CONFIDENCE_TONE: Record<string, Tone> = { high: 'success', medium: 'info', low: 'warning', none: 'neutral' };
export const DOMAIN_SOURCE_LABEL: Record<string, string> = {
  sni: 'SNI do mesmo socket',
  dns_same_process: 'DNS do mesmo processo',
  dns_ambiguous: 'DNS ambíguo',
  none: 'sem nome',
};
export const ATTRIBUTION_LABEL: Record<string, string> = {
  instance: 'instância de IA',
  process_only: 'só o processo',
  unattributed: 'sem atribuição',
};
export const LIMIT_LABEL: Record<string, string> = {
  sni_client_declared: 'o SNI é o nome que o cliente declarou',
  dns_window_only: 'nome pela consulta DNS da janela, sem o IP da resposta',
  shared_ip: 'IP com vários nomes na janela',
  proxy_possible: 'possível proxy: o destino real fica atrás',
  reused_connection: 'conexão longa: os bytes não se separam por requisição',
  no_lineage: 'sem linhagem: atribuição só pelo pid',
  bytes_not_content: 'bytes não dizem o conteúdo',
};
export const limitText = (l: string) => LIMIT_LABEL[l] ?? l.replaceAll('_', ' ');

export function bytesText(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toLocaleString('pt-BR', { maximumFractionDigits: 1 })} KiB`;
  return `${(n / 1024 / 1024).toLocaleString('pt-BR', { maximumFractionDigits: 1 })} MiB`;
}
