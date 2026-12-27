# Matriz provada: conta × direção × ação (fase 4A)

Prova local no receptor de dados sintéticos (`prova/run.sh`), rodada em 20/12/2026: **34 de 34 testes do
Playwright passaram** e 14 de 14 testes do `node --test`. Navegador: Chromium do Playwright 1.63.0 (Chrome for
Testing 153.0.8010.12, marca `Chromium` no UA-CH), headless, dentro de `mcr.microsoft.com/playwright:v1.63.0-noble`.
A política corporativa real foi lida de `/etc/opt/chrome_for_testing/policies/managed/` (os caminhos
`/etc/chromium/...` e `/etc/opt/chrome/...` não são lidos por esse navegador). Evidência fora do git:
`relatorio.json` (células, corpos do receptor, lotes da plataforma falsa), `playwright.json` e `politica-lab.json`.

Política: `prova/apoio.js` (`politicaLab`). "Receptor" = o provedor fictício que grava o que chegou. Todos os
testes estão em `prova/navegador.spec.js`; o nome da coluna "Teste" é o título exato.

| Conta | Direção | Ação | Dado | Esperado | Efetivo | No receptor | Teste |
|---|---|---|---|---|---|---|---|
| corporativa | entrada | colar | CPF | mascarar | `mask` | só o CPF trocado por `[CPF]` | `corporativa · entrada · colar · CPF → mascarar` |
| corporativa | entrada | enviar | CNPJ | mascarar | `mask` | só o CNPJ trocado; antes e depois byte a byte iguais | `corporativa · entrada · enviar · CNPJ → mascarar só o trecho` |
| corporativa | entrada | enviar | segredo fictício | recusar | `block` | nada | `corporativa · entrada · enviar · segredo fictício → recusar` |
| corporativa | entrada | anexar | CSV com 2 CPFs | mascarar | `mask` | só as 2 células trocadas | `corporativa · entrada · anexar · CSV com CPF → mascarar só as células` |
| corporativa | entrada | digitar | CPF | só relatar | `report` | nada (não enviou) | `corporativa · entrada · digitar · CPF → só relatar` |
| corporativa | entrada | enviar | limpo | permitir | sem evento | íntegro | `corporativa · entrada · enviar · texto limpo → permitir íntegro, sem evento` |
| corporativa | saída | resposta em fluxo | CPF | só relatar | `report` | — (resposta intacta) | `corporativa · saída · resposta em fluxo · CPF → só relatar` |
| corporativa | entrada | anexar | `.bin` (formato sem suporte) | recusar | `block` (`format`) | nada | `corporativa · entrada · anexar · binário → formato sem suporte → recusar` |
| corporativa | entrada | enviar | acima do teto (tamanho sem suporte) | orientar | `warn_confirmed` (`size`) | íntegro após confirmar | `corporativa · entrada · enviar · acima do teto → tamanho sem suporte → orientar e confirmar` |
| corporativa | entrada | enviar | cirílico (idioma sem suporte) | só relatar | `report` (`language`) | íntegro | `corporativa · entrada · enviar · idioma sem suporte → só relatar, íntegro` |
| pessoal | entrada | colar | CPF | recusar | `block` | nada (campo vazio) | `pessoal · entrada · colar · CPF → recusar` |
| pessoal | entrada | enviar | CPF | recusar | `block` | nada | `pessoal · entrada · enviar · CPF → recusar (nada chega ao receptor)` |
| pessoal | entrada | enviar | padrão da política (`PROJ-X-…`) | recusar | `block` | nada | `pessoal · entrada · enviar · padrão da política (Projeto X) → recusar` |
| pessoal | entrada | anexar | CSV com CPF | recusar | `block` | nada | `pessoal · entrada · anexar · CSV com CPF → recusar` |
| pessoal | entrada | digitar | CPF | orientar (aviso) | `report` + aviso na página | nada | `pessoal · entrada · digitar · CPF → orientar (aviso, o envio decide)` |
| pessoal | saída | resposta em fluxo | CPF | recusar pedido → rebaixado | `report` (`stream`, `stream_report_only`) | — (resposta intacta) | `pessoal · saída · resposta em fluxo · CPF → recusa pedida, rebaixada a só relatar` |
| pessoal | entrada | enviar | limpo | permitir | sem evento | íntegro | `pessoal · entrada · enviar · texto limpo → permitir íntegro` |
| desconhecida | entrada | enviar | CPF | orientar, cancelar | `warn_cancelled` | nada | `desconhecida · entrada · enviar · CPF → orientar e cancelar (nada chega)` |
| desconhecida | entrada | enviar | CPF | orientar, confirmar | `warn_confirmed` | íntegro | `desconhecida · entrada · enviar · CPF → orientar e confirmar (chega íntegro)` |
| desconhecida | entrada | colar | CPF | orientar (aviso) | `report`, colagem segue | — | `desconhecida · entrada · colar · CPF → orientar (aviso), a colagem segue` |
| desconhecida | entrada | anexar | CSV com CPF | orientar, confirmar | `warn_confirmed` | íntegro | `desconhecida · entrada · anexar · CSV com CPF → orientar e confirmar` |
| desconhecida | entrada | digitar | CPF | só relatar (padrão) | `report` (`default_detected`) | nada | `desconhecida · entrada · digitar · CPF → só relatar (padrão com detecção)` |
| desconhecida | saída | resposta em fluxo | CPF | só relatar (padrão) | `report` | — | `desconhecida · saída · resposta em fluxo · CPF → só relatar` |
| qualquer | — | navegar | app bloqueado (`apps.blocked`) | recusar | `ERR_BLOCKED_BY_CLIENT` (DNR), sem evento | nenhuma requisição ao host bloqueado | `app bloqueado pela política → navegação recusada por DNR` |
| pessoal (audit) | entrada | enviar | CPF | `would_block` | `would_block` | íntegro | `auditoria · pessoal · enviar · CPF → would_block, chega íntegro` |
| corporativa (audit) | entrada | colar | CNPJ | `would_mask` | `would_mask` | colagem íntegra | `auditoria · corporativa · colar · CNPJ → would_mask, colagem íntegra` |

## Sem cobertura nunca vira bloqueado

| Situação | Estado da extensão | No receptor | Na plataforma | Teste |
|---|---|---|---|---|
| perfil não gerenciado (sem política) | `unmanaged_profile`, ícone `!` "sem cobertura (perfil não gerenciado)" | íntegro | nenhum relatório | `perfil não gerenciado → unmanaged_profile, chega íntegro, nenhum relatório` |
| extensão desligada (navegador sem a extensão) | — | íntegro | nenhum relatório | `extensão desligada → chega íntegro, nenhum relatório` |
| política inválida (`mode: "bloquear"`), sem nenhuma válida antes | `policy_invalid` com o motivo | íntegro | só o batimento `policy_invalid` | `política inválida → policy_invalid, batimento com o motivo, chega íntegro` |
| build de produção no Chromium | `unsupported_browser` | — | batimento `unsupported_browser` | `build de produção no Chromium → unsupported_browser (só Chrome e Edge contam)` |
| modo audit | `audit_only`, DNR sem regras | íntegro | `would_*` | `auditoria · app bloqueado não é bloqueado (só enforce aplica DNR)` |

## Privacidade

`nenhum marcador, dado fictício, nome de arquivo, conta pessoal ou caminho em nenhum relatório`: 33 lotes (36 na
rodada de 20/12 com a captura de conversa no código, que não liga a seção nesta matriz)
recebidos pela plataforma falsa, 76 marcadores procurados (marcadores únicos de cada conteúdo, CPFs e CNPJs com e
sem pontuação, o segredo fictício, nomes de arquivo, a parte local dos e-mails, o domínio pessoal, o caminho e a
consulta da URL), **0 encontrados**. Todo lote veio da origem `chrome-extension://<id>` com o token de ingestão e
só com os campos do contrato §7.

## Variantes de envio (0.7.0)

`npm run prova:local` (`prova/local.test.js` e `prova/pagina/variantes.js`), rodada em 24/12/2026 no macOS com o Chromium
do cache do Playwright, headless: **31 de 31**. O mesmo teste contra o content script da 0.6.0: **10 de 31**. A política
vai no pacote de laboratório, não no sistema.

A matriz de 20/12 acima e a da captura abaixo foram repetidas em 24/12 com a 0.7.0 no mesmo Chromium, com a política
embutida no pacote de laboratório: **40 de 40**. Ficou de fora `build de produção no Chromium`, que precisa da política
no sistema (só no contêiner de `prova/run.sh`, não repetido).

| Padrão | O que se prova | 0.6.0 |
|---|---|---|
| Enter dentro de `<form>` com envio no próprio `keydown`; React com `onKeyDown` | recusa, relato, máscara e aviso; um evento por envio | saía sem decisão |
| Botão submit que envia no `onClick` | idem | saía sem decisão |
| Enter que dispara `requestSubmit`; envio implícito de campo de uma linha; `contenteditable` | idem, sem decidir nem avisar duas vezes; dois envios iguais seguidos são dois | clicar no botão com um campo de uma linha saía sem decisão, e o segundo de dois envios iguais não era relatado |
| Shadow DOM aberto e fechado (texto e anexo) | idem | saía sem decisão |
| `<input type=file>` fora do documento; `input` antes de `change` | recusa e relato uma vez; anexo limpo íntegro | saía sem decisão |
| Colar imagem; soltar texto | recusa, relato e máscara | saía sem decisão |
| CPF no fim de um arquivo de 420 KB; UTF-16; arquivo acima de `maxFileBytes` | os dois primeiros são achados; o terceiro é `size` | saía como limpo |
| Texto trocado com o aviso aberto | é avaliado de novo (recusado) | saía sem avaliação |
| Tecla, clique e colagem criados pela página | não confirmam o aviso nem geram relato | geravam relato |
| `iframe` da mesma origem e `srcdoc` | o envio é decidido | a extensão não rodava |
| Exclusão por usuário com a conta desconhecida | só metadado | ia o texto |

## Captura de conversa (investigação de conversas com IA)

Rodada em 20/12/2026 junto com a matriz acima (`prova/run.sh`, imagem `oedr-conv-ext-prova:1`): **41 de 41 testes do
Playwright** (34 da 4A, sem mudança, e 7 novos em `prova/conversa.spec.js`) e 25 de 25 do `node --test`. Contrato:
`docs/features/investigacao-conversas-ia.md` §1.2 e §5 (repositório da plataforma). Política: a de `politicaLab`
sem a regra `segredo` (para o prompt com segredo ser de fato enviado ao provedor fictício) mais a seção
`conversationCapture`. Segredos fictícios procurados em todo corpo recebido pela plataforma falsa:
`AKIAFAKEFAKEFAKE1234`, `SenhaFicticia42`, `ghp_FAKEFICTICIO…` e `AKIAFICTICIO0000TEST`.

| Caso | Política | O que chegou à plataforma | Teste |
|---|---|---|---|
| prompt e resposta com segredo | `mode: full` | 1 evento `user` e 1 `assistant`, mesmo turno, `seq` 0 e 1; `[SEGREDO-aws_key]`, `[SEGREDO-password_assignment]`, `[SEGREDO-github_token]` no lugar dos valores; `contentSha256` = SHA-256 do conteúdo; `id` = SHA-256 de `extension\|sessão\|turno\|seq\|papel`; **0 segredos brutos** nos 4 corpos (o provedor fictício recebeu o prompt íntegro) | `(a)+(d) full: …` |
| resposta em fluxo (12 caracteres a cada 60 ms) | `full` | **um** evento `assistant`, `stream: complete`, igual à resposta inteira mascarada | `(a)+(d) full: …` |
| captura desligada | `mode: off` | só decisões e batimento; **nenhum** `conversation` | `(b) off: …` |
| política da 4A, sem a seção | — | **nenhum** `conversation` | `(b2) sem a seção …` |
| só metadados | `mode: metadata` | eventos sem `content`, com `contentSha256`, `contentLenOriginal` e `redactions`; o marcador do texto em nenhum corpo | `(c) metadata: …` |
| conta em `off` (`accounts[].sha256` do e-mail) | `full` | **nenhum** `conversation` | `(e) conta em off …` |
| envio recusado pela 4A (regra `segredo`) | `full` | a decisão `block`; nenhum prompt capturado; nada no provedor | `(e) conta em off …` |
| a página sai no meio do fluxo | `full` | `assistant` com `stream: partial` (145 de 1 668 bytes) | `(d2) a página sai no meio …` |
| resposta acima do limite | `full`, `maxContentBytes: 1024` | `truncated: true`, 1 024 bytes, `contentLenOriginal` 1 668, hash do texto inteiro mascarado | `corte no limite: …` |

Um lote real recebido está em `testes/fixtures/lote-conversa.json` (para o teste de ingestão da plataforma). A matriz
da 4A continua sem conteúdo: o teste de privacidade abaixo procurou 76 marcadores em 36 lotes (rodada de 20/12/2026,
com a captura de conversa no código) e achou 0.

**Limites da captura de conversa.**

- O prompt é o texto do campo de composição no momento do envio que a extensão intercepta (formulário, Enter,
  botão). Envio por outro caminho (WebSocket a cada tecla, temporizador, worker) não é capturado.
- A resposta é o texto acrescentado no `responseSelector` desde a última captura, gravado quando o fluxo para (1,5 s
  sem mutação). App sem `responseSelector` (os do catálogo, hoje) não tem resposta capturada; app que reescreve a
  área inteira ou virtualiza a lista pode gerar resposta fora de ordem ou repetida. Navegação dentro do app (SPA) não
  dispara `pagehide`: a resposta em curso só fecha quando o fluxo para.
- Uma "sessão" é um carregamento da página: nova conversa sem recarregar fica na mesma sessão; recarregar abre
  outra.
- `accounts` só vale quando a extensão lê o e-mail da conta corporativa pelo `accountSelector`.
- O navegador remove campo que o `managed_schema.json` não declara (achado abaixo): um campo desconhecido dentro de
  `conversationCapture` nunca chega à extensão, então a recusa estrita desse caso fica na plataforma.

## Achado: campo desconhecido aninhado

O navegador **remove** o campo que o `managed_schema.json` não declara antes de publicar em `storage.managed`
(teste `campo desconhecido aninhado: o que o navegador entrega à extensão (registro)`: a regra chegou sem o campo e
a política ficou `covered`). A extensão só consegue recusar o que chega: enumeração, regex, limites, ids e
obrigatórios. A recusa por campo desconhecido precisa acontecer na plataforma, antes de gerar o artefato de gestão.

## O que esta prova não cobre

- Edge real (Windows e macOS) e o `storage.managed` do Edge pelo caminho `3rdparty`.
- Perfil gerenciado por GPO, MDM ou Google Admin reais (a prova usa o arquivo JSON de política do Linux).
- Seletores e conta dos apps reais de IA; resposta em fluxo de app real; captura de conversa em app real.
- As variantes de envio em página real: as da prova são fictícias, com os mesmos padrões.
- `showOpenFilePicker`, worker, WebSocket a cada tecla: não passam pela extensão.
