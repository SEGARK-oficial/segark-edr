# Revogação de chaves do fornecedor — Windows

Administradores do tenant podem revogar uma chave de fornecedor após instalar o agente em
**Instalação → Windows → Revogação de chaves do fornecedor**, com motivo, confirmação explícita
e um código MFA novo. Isso remove confiança; não instala chaves novas. A operação é permanente
nos dados preservados do agente e é auditada. Há no máximo 256 fingerprints por tenant.

A fingerprint é o SHA-256 dos **32 bytes da chave pública Ed25519**, em 64 caracteres hexadecimais
minúsculos. Não use o hash do texto hexadecimal, do arquivo PEM, do certificado Authenticode ou
do identificador da chave. Em Python: `hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()`.

## API e entrega

- `GET /api/updates/vendor-revocations`: lista do tenant atual, requer administrador.
- `POST /api/updates/vendor-revocations`: `{fingerprint, reason, mfa_code, acknowledge?}`; requer
  administrador com MFA ativo e TOTP novo, com proteção contra repetição e limitação de tentativas.
  O motivo recusa caracteres de controle e de direção (bidi).
- **Confirmações explícitas** (`acknowledge`; o servidor responde 409 sem elas, antes de consumir o MFA):
  - `unknown_key`: a fingerprint não é de nenhuma chave de release que a plataforma usa para verificar
    pacotes (`OPENEDR_AGENT_RELEASE_PUBLIC_KEYS`), por exemplo uma raiz reserva fixada no agente;
  - `last_known_root`: revogar deixa sem nenhuma raiz conhecida, o que interrompe as atualizações
    automáticas.
- Não existe PATCH/DELETE/un-revoke. Repetir a mesma fingerprint com MFA novo mantém o primeiro
  operador/motivo/data, devolve `created=false` e é auditado (`vendor_key.revoke.repeat`).

## Autorização assinada (o assinador só entrega revogações da API)

O papel `openedr_app` pode inserir linhas em `vendor_key_revocation` (não pode alterar nem apagar). Sem
outra barreira, uma injeção de SQL bastaria para revogar todas as raízes de fornecedor da frota de um
tenant, sem MFA nem auditoria, e de forma irreversível nos agentes. A cadeia de hash da auditoria não tem
segredo, então também não serve de prova.

- **Assinatura na API:** depois de papel, MFA novo e auditoria, a API assina cada revogação com uma chave
  Ed25519 que existe só no ambiente dela (`OPENEDR_REVOCATION_AUTHZ_KEY`, nunca no banco nem no `repr` das
  configurações). A assinatura cobre tenant, fingerprint, id da linha e solicitante
  (`backend/openedr/revocation_authz.py`) e fica em `vendor_key_revocation.authz_signature` (migração `0029`).
- **O compilador só inclui linhas autorizadas.** Uma linha sem autorização válida fica de fora do chunk e
  gera um aviso no log; o resto da política do tenant segue normal. O console mostra "Sem autorização: não
  entregue".
- **O assinador é a barreira final.** Ele tem só as chaves públicas (`OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS`,
  até 4, para rotação) e lê as linhas das fingerprints do chunk, no tenant do dispositivo. Um chunk forjado no
  banco (sem passar pelo compilador) com uma fingerprint sem autorização válida **desse tenant** faz o
  manifesto falhar (`revocation_unauthorized`) em vez de chegar ao agente.
- **Um dispositivo nunca muda de tenant** (trigger `device_tenant_guard` e tabela `device_tenant_binding`, que o
  papel da aplicação só lê). Sem isso, mover dispositivos para um tenant com uma revogação autorizada a
  entregaria a outro tenant; apagar e reinserir o mesmo id também é recusado.
- **Falha segura:**
  - sem a chave na API, `POST` responde 503 `revocation_authorization_unavailable`, sem consumir o MFA;
  - sem chave pública no assinador (ou com a pública errada), os manifestos com revogações autorizadas falham
    com a variável no erro. Configure as duas pontas juntas: `openedr gen-secrets` imprime o par.
- **Linhas sem autorização:** o comando de operador (papel dono do banco) lista cada uma com seu id e a
  classifica:
  - `legacy (before 0029)`: existia antes da migração (lista guardada em `vendor_revocation_legacy`). Depois de
    confirmar com o solicitante por outro canal, autorize uma a uma com `--id`;
  - `UNEXPECTED`: criada depois da `0029` sem passar pela API. O comando nunca a assina (nomeá-la recusa a
    execução inteira). Apague-a com o papel dono, investigue e, se a revogação for desejada, refaça pelo console.

  ```sh
  docker compose run --rm migrate python -m openedr.cli authorize-vendor-revocations                  # só lista
  docker compose run --rm migrate python -m openedr.cli authorize-vendor-revocations --id <id> [--id <id>]
  ```

  Todos os campos mostrados vêm do banco e podem ter sido forjados. Cada autorização é auditada
  (`vendor_key.revoke.authorize`, com o usuário do sistema operacional) e recompila as políticas do tenant.
- **Downgrade:** a `0029` recusa o downgrade enquanto houver revogação autorizada (as assinaturas se perderiam).

### Escopo da proteção

A autorização prova que a revogação passou pela API com papel de administrador e MFA novo. A criação de
administradores, o cadastro de MFA e cada revogação ficam auditados (`auth.mfa_enable`, `vendor_key.revoke`);
a revogação é irreversível nos agentes. Questões de segurança seguem o processo de *security advisory* em
`docs/SECURITY.md`.

Decisão do mantenedor (2026-10-31): sem
aprovação de quatro olhos nem atraso de entrega para ações administrativas. A proteção é papel de
administrador, MFA novo, confirmações explícitas, auditoria e a assinatura que impede gravar a revogação
direto no banco.

- `policies_queued` conta manifests cujo conteúdo desejado mudou, **não** recebimentos confirmados.
  O assinador precisa processá-los; o dispositivo precisa reconectar e confirmar sua política.

O compilador gera `{"schema":1,"revoked_key_sha256":[...]}` somente para dispositivos com
`os=windows` que anunciam `vendor_revocations` em `policy.chunkKinds`. Clientes antigos e Linux
continuam com os mesmos chunks. Cada lote lê a denylist uma vez e reutiliza seu CAS. O assinador
valida com o parser estrito do próprio agente e assina o manifest vinculado ao dispositivo.

O agente faz união durável em `trust/vendor-revocations.json` antes de ativar/confirmar a política.
Vazio, omissão, rollback e GC de políticas não restauram chaves. O updater relê a lista antes de
executar o MSI; um pacote já preparado também é recusado se sua chave foi revogada. A aplicação
MSI e a gravação da denylist usam a mesma lease: uma transação já autorizada termina antes de
confirmar uma revogação concorrente. Não se aborta à força um Windows Installer em execução.

Revogar a última raiz fixada suspende atualizações automáticas; a coleta continua. Use uma raiz
reserva já fixada ou recuperação administrada por canal confiável. Arquivo cumulativo ilegível ou
corrompido bloqueia atualização. Não o apague como reparo. Desinstalação que remove os dados e
uso deliberado de agente antigo sem suporte não têm essa garantia de persistência.

## Implantação e qualificação

1. Aplicar migração `0028`, API e assinador desta versão. Não misturar compilador novo com
   assinador antigo: ele recusará um kind desconhecido.
   - Com a `0029`: gerar o par com `openedr gen-secrets` (linhas `OPENEDR_REVOCATION_AUTHZ_KEY` e
     `OPENEDR_SIGNER_REVOCATION_AUTHZ_PUBLIC_KEYS`), colocá-las no `deploy/.env` e subir API, `migrate` e
     assinador juntos.
   - Se já havia revogações, revisar a lista de `authorize-vendor-revocations` e autorizar as legadas com `--id`.
   - Rotação da chave: acrescentar a pública nova no assinador (a antiga continua listada), trocar a
     privada na API, rodar `authorize-vendor-revocations --rotate-from <pública antiga>` (reassina só o que a
     chave antiga tinha autorizado) e só então remover a pública antiga do assinador.
2. Publicar o agente que anuncia/aplica o novo kind. As raízes de fornecedor continuam fixadas
   no binário, separadas das chaves do catálogo/política da plataforma.
3. Em homologação, preparar atualização com fornecedor LAB, revogar sua fingerprint e aguardar
   `policy.revApplied`/ausência de `hasError` no dispositivo. Confirmar que o updater recusa o
   pacote preparado, e que uma raiz reserva não revogada continua válida.

A regressão usa bancos descartáveis, testes de RBAC/MFA/isolamento entre tenants, assinatura
real e teste user-mode MSVC numa máquina Windows de laboratório.

Validação desta entrega: 933 testes de backend, 244 de frontend, integração real do assinador
com PostgreSQL e 162 testes MSVC user-mode passaram (1 teste do harness Cloud ignorado).
Evidência detalhada no agente, `docs/evidencias/windows-vendor-revocations/README.md`.
