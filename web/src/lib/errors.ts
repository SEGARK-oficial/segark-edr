import { ApiError } from '../api/client';

export interface ErrorText {
  /** Message for the operator, in Portuguese. */
  title: string;
  /** Technical detail from the server, when there is one (English: shown folded, never as the message). */
  detail?: string;
  /** The server's machine code and HTTP status (support detail). */
  code?: string;
  status?: number;
}

/** What kind of failure, to pick the state shown (no permission, gone, try again). */
export type ErrorKind = 'forbidden' | 'not_found' | 'rate_limited' | 'offline' | 'other';

// 403s that are not about the role: they have their own message and next step.
const NOT_ROLE_403 = new Set([
  'four_eyes',
  'password_change_required',
  'mfa_enrollment_required',
  'mfa_required',
  'mfa_invalid',
  'csrf',
  'device_blocked',
  'not_session_operator',
  'tenant_mismatch',
  'enrollment_refused',
]);

export function errorKind(err: unknown): ErrorKind {
  if (err instanceof ApiError) {
    if (err.status === 403 && !NOT_ROLE_403.has(err.code)) return 'forbidden';
    if (err.status === 404) return 'not_found';
    if (err.status === 429) return 'rate_limited';
    if (err.status === 0) return 'offline';
    return 'other';
  }
  return err instanceof TypeError ? 'offline' : 'other';
}

const FOUR_EYES =
  'Regra dos quatro olhos: a aprovação precisa vir de outro administrador, que não seja quem pediu, ' +
  'cuja conta ou senha não tenha sido emitida por quem pediu (direta ou indiretamente) e cuja conta seja ' +
  'anterior ao pedido.';

export const PASSWORD_POLICY =
  'A senha precisa ter de 12 a 256 caracteres, não pode conter o nome de usuário e deve usar pelo menos ' +
  'três tipos entre: letras minúsculas, letras maiúsculas, dígitos e símbolos.';

function title(err: ApiError): string {
  switch (err.status) {
    case 0:
      return 'Não foi possível contatar o servidor. Verifique a conexão e tente novamente.';
    case 400:
      if (err.code === 'invalid_service_scope') return 'Informe as fontes autorizadas para leitura de eventos.';
      if (err.code === 'invalid_service_network') return 'Confira os endereços IP ou redes CIDR.';
      if (err.code === 'invalid_assignee') return 'Escolha uma pessoa ativa com acesso à triagem nesta organização.';
      if (err.code === 'weak_password') return PASSWORD_POLICY;
      if (err.code === 'invalid_credentials') return 'A senha atual está incorreta.';
      if (err.code === 'invalid_policy') return 'O servidor recusou o conteúdo da política.';
      if (err.code === 'reason_required')
        return 'Para deixar uma configuração abaixo do recomendado, informe o motivo (mínimo de 10 caracteres).';
      if (err.code === 'invalid_value') return 'Valor não permitido para esta configuração.';
      if (err.code === 'invalid_code')
        return 'Código incorreto. Use o código atual do aplicativo e confira se o relógio do celular está certo.';
      if (err.code === 'invalid_definition') return 'A busca não é válida para o data lake: confira a fonte, os campos e os filtros.';
      if (err.code === 'invalid_parameter') return 'Confira os parâmetros da busca.';
      if (err.code === 'invalid_payload' || err.code === 'unsupported_action')
        return 'O servidor recusou os parâmetros da ação.';
      return 'O servidor recusou os dados enviados.';
    case 401:
      if (err.code === 'invalid_credentials') return 'Usuário ou senha inválidos.';
      if (err.code === 'session_idle_timeout') return 'Sua sessão terminou por falta de uso. Entre novamente.';
      return 'Sua sessão expirou. Entre novamente.';
    case 403:
      if (err.code === 'four_eyes') return FOUR_EYES;
      if (err.code === 'password_change_required') return 'Troque sua senha antes de continuar.';
      if (err.code === 'mfa_enrollment_required') return 'Cadastre o segundo fator (MFA) antes de continuar.';
      if (err.code === 'mfa_required')
        return (
          'O seu tenant exige MFA para o seu papel, então o segundo fator não pode ser desativado. ' +
          'Se perdeu o autenticador, peça a um administrador para redefinir o seu MFA.'
        );
      if (err.code === 'csrf') return 'Requisição bloqueada pela proteção contra CSRF.';
      return 'Você não tem permissão para esta operação (o servidor recusou).';
    case 404:
      return 'Não encontrado. O item pode ter sido removido ou não pertencer ao seu tenant.';
    case 409:
      if (err.code === 'evidence_quota') return 'Este caso atingiu o limite de 64 MiB de anexos.';
      if (err.code === 'service_account_limit') return 'Revogue uma conta ativa antes de criar outra.';
      if (err.code === 'case_closed') return 'Reabra o caso para alterar a investigação.';
      if (err.code === 'case_device_mismatch') return 'Vincule uma detecção do dispositivo ao caso antes de solicitar uma ação.';
      if (err.code === 'alert_already_linked') return 'Esta detecção já pertence a um caso. Atualize a detecção para abrir o vínculo.';
      if (err.code === 'mfa_enabled') return 'O MFA já está ativo nesta conta.';
      if (err.code === 'name_taken') return 'Você já tem uma busca salva com esse nome.';
      if (err.code === 'too_many') return 'Você atingiu o limite de buscas salvas: apague as que não usa mais.';
      if (err.code === 'conflict' && /allow ?list|allow entr/i.test(err.serverMessage))
        return 'Este hash já está na lista de permissão (ou aguarda aprovação nela). Remova a entrada antes de bloqueá-lo.';
      if (err.code === 'conflict' && /block ?list|block entr/i.test(err.serverMessage))
        return 'Este hash já está na lista de bloqueio. Remova a entrada antes de permiti-lo.';
      if (err.code === 'allowed_by_policy')
        return (
          'Este hash é permitido por uma política de exclusões (Arquivos permitidos, SHA-256). Retire-o da política ' +
          'antes de bloqueá-lo: o agente recusaria uma política com o mesmo hash permitido e bloqueado.'
        );
      if (err.code === 'approval_required')
        return (
          'Aumentar a nota ou estender a validade de uma permissão ativa exige outro administrador: remova a ' +
          'entrada e crie uma nova, que ficará aguardando aprovação.'
        );
      if (err.code === 'expired') return 'A entrada expirou e não pode mais ser aprovada. Crie uma nova.';
      if (err.code === 'allow_unsupported')
        return (
          'Este agente ainda não aplica a permissão por hash da política (o agente Windows, ou um agente que não ' +
          'recebe as exclusões): use só Restaurar e trate a detecção.'
        );
      if (err.code === 'no_sha256')
        return 'O agente não informou o SHA-256 deste arquivo: ele pode ser restaurado, mas não permitido por hash.';
      if (err.code === 'already_allowed')
        return 'Este hash já está na lista de permissão (ou aguarda aprovação nela). Veja ou ajuste a entrada na página Reputação.';
      if (err.code === 'hash_blocked')
        return 'Este hash está na lista de bloqueio da Reputação. Remova o bloqueio antes de permiti-lo.';
      if (err.code === 'invalid_scope') return 'O dispositivo não está em nenhum grupo estático: escolha outro escopo.';
      if (err.code === 'unknown_key')
        return (
          'Esta chave não é uma das chaves de release que a plataforma conhece. Se for uma raiz fixada no agente ' +
          '(por exemplo, uma reserva), marque a confirmação correspondente e revogue de novo.'
        );
      if (err.code === 'last_known_root')
        return (
          'Esta é a última raiz conhecida: revogá-la interrompe as atualizações automáticas até uma raiz nova chegar aos ' +
          'agentes por um canal confiável. Marque a confirmação correspondente para prosseguir.'
        );
      if (err.code === 'revocation_limit') return 'O limite cumulativo de 256 chaves revogadas foi atingido.';
      if (err.code === 'sync_in_progress')
        return 'Uma sincronização deste conector já está em andamento. Aguarde o resultado dela antes de pedir outra.';
      if (err.code === 'response_not_enabled')
        return 'A credencial de resposta não é aceita nesta fase: o conector só lê o provedor.';
      if (err.code === 'promotion_required')
        return (
          'Uma regra comportamental só passa a alertar pela aba Promoção a alerta (a partir da medição em sombra), e ' +
          'a permissão de resposta só vale para uma regra já em alerta na versão publicada. Publique a promoção ' +
          'antes ou desfaça essa mudança; descer o modo de uma regra continua livre.'
        );
      if (err.code === 'author_unknown')
        return (
          'A conta que fez este pedido foi excluída, então nenhuma aprovação seria independente dela. ' +
          'Rejeite ou cancele o pedido e faça-o de novo.'
        );
      return 'Conflito de estado: a operação não é permitida no estado atual.';
    case 415:
      return 'Selecione uma imagem PNG, JPEG ou WebP, um PDF ou um arquivo de texto UTF-8.';
    case 413:
      if (err.code === 'evidence_too_large') return 'O anexo pode ter até 8 MiB.';
      return 'O arquivo é grande demais para o servidor.';
    case 429:
      return 'Muitas requisições em pouco tempo. Aguarde um minuto e tente novamente.';
    case 503:
      if (err.code === 'not_configured') return 'Recurso não configurado no servidor.';
      if (err.code === 'connector_secret_unavailable')
        return (
          'O servidor não tem a chave que cifra as credenciais dos conectores (OPENEDR_RECOVERY_KEK): a credencial não ' +
          'foi gravada e a leitura ao vivo não roda até ela ser configurada.'
        );
      if (err.code === 'revocation_authorization_unavailable')
        return (
          'A revogação de chaves exige a chave de autorização no servidor (OPENEDR_REVOCATION_AUTHZ_KEY na API e a ' +
          'chave pública no assinador). Nada foi revogado e o código MFA não foi consumido.'
        );
      return 'Um serviço do qual o console depende está indisponível. Tente novamente em instantes.';
    default:
      if (err.status >= 500) return 'Erro interno do servidor.';
      return `Erro inesperado (HTTP ${err.status}).`;
  }
}

export function describeError(err: unknown): ErrorText {
  if (err instanceof ApiError) {
    return { title: title(err), detail: err.serverMessage || undefined, code: err.code, status: err.status };
  }
  if (err instanceof TypeError) {
    return { title: 'Não foi possível contatar o servidor. Verifique a conexão e tente novamente.' };
  }
  if (err instanceof Error) return { title: 'Erro inesperado.', detail: err.message };
  return { title: 'Erro inesperado.' };
}

export function isAbort(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}
