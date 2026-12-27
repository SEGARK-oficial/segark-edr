# Extensão gerenciada: navegador e dados (fase 4A)

Extensão Manifest V3 para Chrome e Edge que aplica a política de dados da empresa nos apps de IA no navegador:
colar, digitar, enviar, anexar e resposta em fluxo, com as decisões permitir, só relatar, orientar, mascarar e
recusar. Classifica **localmente** (CPF, CNPJ, cartão, chaves e segredos, chave privada PEM, JWT, e-mail, padrões e
palavras da política) e envia à plataforma **só metadados** das decisões: app, host, tipo de conta, direção, ação,
decisão, contagem por classificador e tamanho. Nunca o conteúdo, o trecho, o nome do arquivo, a URL completa ou o
e-mail.

**Captura de conversa** (investigação de conversas com IA; contrato `docs/features/investigacao-conversas-ia.md`
§1.2 e §5 no repositório da plataforma). Só quando a política gerenciada traz `policy.conversationCapture`
(`mode`: `full`, `metadata` ou `off`, os modos de `governance.conversation_capture` do agente, contrato do agente
`docs/contratos/conversas-ia.md` §4; `maxContentBytes` de 1 024 a 65 536, padrão 16 384; `rev`; `accounts`
opcional com o SHA-256 do e-mail corporativo em minúsculas e um modo que só reduz; com `accounts` e a conta
desconhecida, só vai metadado). A plataforma resolve a seção do
agente para o grupo (exclusões por usuário viram `accounts`; sem `extension` em `sources`, o modo é `off`). Sem a seção, nada é capturado
(o comportamento da 4A). Com ela, o prompt que de fato foi enviado (já mascarado pela política, se for o caso; o
envio recusado não vira prompt) e a resposta observada no `responseSelector` vão no mesmo lote como eventos
`kind: "conversation"`:

- os segredos (chave de nuvem, token de API, JWT, chave privada PEM, senha em URL e em atribuição, string de
  conexão) são trocados por `[SEGREDO-<tipo>]` **no content script**, antes de o texto sair dele, e de novo no
  service worker; `redactions` conta o que foi mascarado. CPF, e-mail e outros dados que não são segredo ficam;
- o conteúdo é cortado em `maxContentBytes` bytes UTF-8 sem partir caractere (`truncated`); `contentSha256` é o
  SHA-256 do texto mascarado antes do corte (o texto original nunca sai do content script; no agente, o hash é do
  original: a plataforma só confere o hash quando não há máscara nem corte); `id` = SHA-256 de `extension|<sessão>|<turno>|<seq>|<papel>`;
- `metadata` manda o evento sem `content`; `off` (na política ou na conta) não manda nada;
- a resposta em fluxo vira um evento quando o fluxo para (1,5 s sem mutação, `stream: complete`) ou quando a página
  sai no meio (`partial`);
- o lote fica abaixo de 200 KiB (teto de 256 KiB do corpo na plataforma); o registro local da prova
  (`storage.session.enviados`) guarda só o tamanho do conteúdo, não o texto.

Contrato: `docs/contratos/navegador-rede-dados.md` no repositório do agente (segark-edr-agent).

## Estrutura

| Caminho | O que é |
|---|---|
| `manifest.json` | MV3; `key` fixa (id `mknglbhhkjgmpiimamcjljnhpdcjpgho`); permissões `storage`, `declarativeNetRequest`, `alarms`; CSP `script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` |
| `managed_schema.json` | esquema da política corporativa (`orgId`, `deviceRef`, `policy`, `report`) |
| `catalogo.json` | 38 apps de IA web, com os endereços conferidos em 22/12/2026; o `manifest.json` leva os mesmos hosts (o teste estático compara) |
| `src/sw.js` | service worker: política, estado de cobertura, DNR, fila e envio dos eventos |
| `src/conteudo.js` | content script: interceptação, decisão, mascaramento e aviso em Shadow DOM fechado; roda em todos os quadros do app, inclusive `about:blank` e `srcdoc` |
| `src/pagina.js` | no mundo da página: só apresenta ao content script o campo de arquivo que nunca entra no documento |
| `src/nucleo/` | módulos puros: `regex.js` (padrão sem retrocesso catastrófico), classificadores, validador, decisor, mascaramento, evento, `fila.js`, `arquivo.js`, `conversa.js` |
| `testes/` | `node --test` sem dependências; `testes/fixtures/lote-conversa.json` é um lote real da prova |
| `prova/` | provas no receptor sintético: `run.sh` (Playwright em contêiner) e `local.test.js` (Chromium já no cache do Playwright); matriz em `prova/MATRIZ.md` |
| `scripts/build-lab.mjs` | variante de laboratório: `http://127.0.0.1/*` e o Chromium do Playwright aceitos. Não distribuir |
| `scripts/conferir-seletores.mjs` | conferência periódica dos seletores de conta e resposta do catálogo |

## Uso

```bash
npm test                       # módulos puros e verificações estáticas (node --test); o `npm test` do console roda junto
npm run prova:local            # variantes de envio num Chromium do cache do Playwright, sem contêiner
sh prova/run.sh                # prova local completa num contêiner (Docker); evidência fora do git
sh prova/run.sh -g "pessoal"   # filtro do Playwright
```

A prova não instala nada no host e não usa o navegador do usuário: roda em `mcr.microsoft.com/playwright:v1.63.0-noble`
com perfis temporários e grava a política corporativa dentro do contêiner.

## Distribuição (gestão do navegador)

1. **Instalação forçada.** `ExtensionSettings` com `installation_mode: "force_installed"` e `update_url` (CRX
   hospedado pela empresa, ou a loja), por exemplo
   `{"mknglbhhkjgmpiimamcjljnhpdcjpgho":{"installation_mode":"force_installed","update_url":"https://<servidor>/updates.xml"}}`.
   No Edge, o mesmo `ExtensionSettings` em `HKLM\Software\Policies\Microsoft\Edge`. Publicada numa loja, o id pode
   mudar (a loja do Edge atribui o seu): a plataforma precisa conhecer cada id para o CORS da ingestão.
2. **Política da extensão (`storage.managed`).** Chave `3rdparty.extensions.<id>`:
   - Linux: JSON em `/etc/opt/chrome/policies/managed/` (Chrome), `/etc/chromium/policies/managed/` (Chromium);
     o Chrome for Testing lê `/etc/opt/chrome_for_testing/policies/managed/` (provado);
   - Windows: `HKLM\Software\Policies\Google\Chrome\3rdparty\extensions\<id>\policy` (Edge:
     `…\Microsoft\Edge\3rdparty\extensions\<id>\policy`, **não verificado**, sem documentação oficial);
   - macOS: perfil `.mobileconfig` no domínio `com.google.Chrome.extensions.<id>`.
3. **Ingestão.** `report.url` aponta para a plataforma; `POST /api/ext/browser/events` com o token de ingestão da
   organização. A extensão não tem `host_permissions`: a plataforma responde o pré-voo CORS para a origem
   `chrome-extension://<id>` (cabeçalhos `authorization` e `content-type`).

## Limites

- O catálogo casa por host, nunca por caminho: apps de IA dentro de um site maior (GitHub Copilot em `github.com`,
  Grok em `x.com`, HuggingChat, Replit) ficam fora, porque cobrir o host inteiro interceptaria o que não é IA. Quem
  quiser um deles acrescenta em `apps.custom`, com o limite seguinte.
- **`apps.custom` só é lido em host que já está no catálogo** (ou em subdomínio dele). A extensão roda só nos endereços
  do `manifest.json` e não pede acesso a outros: num host fora da lista, o app próprio pode ser **bloqueado**
  (`apps.blocked`), mas nada do que se cola, envia ou anexa ali é visto. O console diz quais são os dois casos.
- **Conta e resposta não são lidas em nenhum dos 38 apps.** Nenhum tem `accountSelector` nem `responseSelector`
  conferido, e a extensão não inventa: a conta sai `unknown` (valem as regras de conta desconhecida), a resposta não é
  relatada nem capturada, e com exclusão de captura por usuário na política só vai metadado. Um seletor entra no catálogo
  com `seletoresConferidosEm` e passa a ser conferido por `scripts/conferir-seletores.mjs`.
- Janela anônima e modo convidado: a extensão gerenciada não roda ali. O artefato da plataforma pode desligar os dois
  (`IncognitoModeAvailability`, `InPrivateModeAvailability`, `BrowserGuestModeEnabled`).
- `showOpenFilePicker` (o seletor de arquivo sem campo) não passa pela extensão, a menos que o site ponha o arquivo num
  campo.
- A extensão age só no que passa pelos eventos da página que ela intercepta (colar e soltar texto, imagem ou arquivo,
  digitar, enviar por formulário, Enter ou botão, campo de arquivo, mutação da área de resposta), também dentro de
  Shadow DOM aberto ou fechado e de `iframe` do próprio app. Envio por outro
  caminho (temporizador, worker, WebSocket a cada tecla) escapa e não conta como coberto.
- A saída (resposta em fluxo) é só relatada: trecho já entregue não pode ser bloqueado.
- Política inválida: vale a **última política válida**, com os bloqueios de rede dela, no estado `policy_stale`, que
  leva a data ao console; sem nenhuma anterior, `policy_invalid`.
- Sem política gerenciada, com política inválida e nenhuma anterior, com a extensão desligada ou em navegador sem suporte, o estado é
  **sem cobertura**, nunca bloqueado.
- O navegador remove os campos que o esquema não declara antes de entregar a política: a recusa por campo
  desconhecido acontece na plataforma.
- Texto digitado ou colado é classificado inteiro em até 250 ms; acima de `maxTextBytes`, ou sem terminar no prazo, sai
  como `size`. Anexo de texto (UTF-8, UTF-16 ou windows-1252) é classificado inteiro até `maxFileBytes`, em fatias; o
  resto sai como `size`. Imagem, PDF e outros formatos não são lidos: `format`.
- A fila sobrevive à queda da rede e ao fim do service worker: decisões e batimentos (só metadado) em `storage.local`,
  até 500 eventos; conversa só na memória do navegador. O que não coube ou foi recusado conta em `dropped`.
- **Ordem de atualização:** a plataforma primeiro. A extensão 0.7.0 manda `policy_stale`, `heartbeatS` e `policySince`
  no batimento, que uma plataforma anterior recusa. A extensão 0.6.0 continua aceita, mas recusa a política que usar o
  classificador `card`.
- Captura de conversa: só o prompt enviado pelos caminhos interceptados e a resposta de app com `responseSelector`
  (os apps do catálogo ainda não têm: só os `apps.custom` da política com o seletor); app que reescreve a área de
  resposta inteira ou virtualiza a lista pode repetir ou embaralhar respostas; navegação interna (SPA) não fecha a
  resposta em curso; a "sessão" é um carregamento da página. Detalhes e prova em `prova/MATRIZ.md`.

## Não verificado

Edge real; perfil gerenciado por GPO, MDM ou Google Admin reais; seletores e conta dos apps reais de IA (mudam sem
aviso); resposta em fluxo e captura de conversa em app real; as variantes de envio em página real (a prova usa páginas
fictícias com os mesmos padrões).
