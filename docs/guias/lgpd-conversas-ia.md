# Guia de LGPD: captura do conteúdo das conversas com IA

Este guia é para o encarregado de dados (DPO), o jurídico e o administrador da plataforma de cada organização. Ele mostra como usar a investigação de conversas com IA (`docs/features/investigacao-conversas-ia.md`) de acordo com a Lei 13.709/2018 (LGPD). Ele não substitui a análise jurídica da organização: os modelos abaixo são pontos de partida.

> **A captura vem ligada.** Sem nenhuma configuração, o agente captura o conteúdo das conversas (`full`, com os segredos mascarados) assim que é instalado. Avise os colaboradores e conclua o relatório de impacto (seção 7) **antes de instalar o agente**. Se isso ainda não aconteceu, publique antes a política com `mode: off` ou `metadata`.
>
> **No Windows, a escolha só vale em agente que lê a política.** O agente do Windows anterior ao anúncio `aiConversationPolicy` captura no padrão (`full`) mesmo com a organização em `off` ou `metadata`. Veja quais são na seção 5, item 3.

## 1. O que é tratado

| Dado | Exemplo | Onde fica |
|---|---|---|
| Conteúdo da conversa | pergunta, resposta, argumentos e resultado de ferramenta | banco próprio `<db>_conversas` (separado da telemetria), já com os segredos mascarados |
| Metadados | usuário, host, cliente de IA, horário, ferramenta, decisão, tamanho, hash | o mesmo banco |
| Contagens | tipos de segredo mascarado; CPF, CNPJ, cartão, e-mail e telefone encontrados (só a contagem) | o mesmo banco |
| Trilha de acesso | quem leu, quando, a sessão ou o termo buscado, a justificativa | PostgreSQL (`ai_content_access` e auditoria encadeada) |

Pode haver dado pessoal de terceiros (clientes, colegas) e, ocasionalmente, dado sensível (art. 5º, II) digitado pelo colaborador. Os segredos (chaves, tokens, senhas, strings de conexão) são mascarados no endpoint ou no navegador **antes** de sair da máquina. A plataforma confere outra vez e marca `late_mask` quando o produtor deixou passar algum.

## 2. Base legal (art. 7º)

O mais comum é o **legítimo interesse** do controlador (art. 7º, IX) para segurança da informação, prevenção de vazamento e investigação de incidentes, junto com o **cumprimento de obrigação legal ou regulatória** (art. 7º, II) quando houver norma setorial (por exemplo, a Resolução CMN 4.893 para instituições financeiras). O consentimento (art. 7º, I) **não** é recomendado: no vínculo de trabalho ele não é livre e pode ser revogado a qualquer momento.

Com legítimo interesse, registre o teste de balanceamento (LIA), com:
- a finalidade: segurança e investigação, nunca avaliação de desempenho;
- a necessidade: por que só metadados não bastam (cadeia de ferramentas, prova de exfiltração, contexto do incidente);
- as salvaguardas da seção 4;
- a expectativa do titular, garantida pelo aviso da seção 3.

Para dado sensível, a hipótese é o art. 11, II, "a" (obrigação legal) ou "g" (prevenção à fraude e segurança do titular), conforme o caso. Quando o risco não se justificar, reduza a captura a metadados para o grupo afetado (seção 5).

## 3. Aviso aos colaboradores (art. 9º)

Publique o aviso **antes de instalar o agente** (a captura já vem ligada), na política de uso aceitável e no termo de uso de ferramentas de IA. Modelo:

> **Monitoramento do uso de ferramentas de IA.** Para proteger as informações da empresa e investigar incidentes de segurança, a empresa registra as interações com ferramentas de IA nos equipamentos e navegadores corporativos: o que foi perguntado, o que a ferramenta respondeu e as ações que ela executou. Senhas, chaves e tokens são mascarados antes de qualquer envio. O conteúdo só é lido por pessoas autorizadas, com justificativa registrada, durante uma investigação; cada leitura fica registrada. Os registros são guardados por **[N] dias** e depois apagados. Use a conta corporativa só para fins de trabalho. Dúvidas e pedidos sobre seus dados: **[contato do encarregado]**.

Recomendações:
- **Ciência registrada:** registre que o colaborador leu o aviso, no onboarding ou no aceite da política.
- **Grupos sensíveis:** para jurídico, saúde ocupacional e RH, avalie `mode: metadata` ou `off` no override do grupo.
- **Conta pessoal no navegador:** a extensão só captura conta corporativa ou desconhecida em app permitido, conforme a política da fase 4A. Uma conta pessoal recusada não tem o conteúdo capturado.

## 4. Salvaguardas que a plataforma aplica

| Salvaguarda | Como |
|---|---|
| Minimização | Captura configurável por organização, grupo, usuário, cliente e diretório (`governance.conversation_capture`: `full`, `metadata` ou `off`, com `exclusions` e `conversation_capture_groups`); limite de bytes por mensagem (`max_content_bytes`); diretório de trabalho relativo ao home, em hash ou omitido (`cwd`) |
| Segredos | Mascarados no produtor e de novo na plataforma, inclusive dentro dos argumentos das ferramentas. A máscara reconhece formatos conhecidos: um segredo sem formato nem rótulo pode escapar, por isso o acesso ao conteúdo continua restrito |
| Acesso restrito | Permissão própria `ai_content:view`, concedida pelo administrador a pessoas nomeadas, com motivo e prazo; nenhum papel a tem por padrão |
| Necessidade a cada leitura | Justificativa de 10 a 500 caracteres; o acesso vale 30 minutos e só para aquela sessão |
| Registro | `ai_content.access`, `ai_content.view`, `ai_content.search` e `ai_content.export` na auditoria encadeada (quem, quando, sessão, justificativa) |
| Separação | O conteúdo não entra em `events`, na caça SQL nem na busca genérica; um caso recebe só metadados e hashes |
| Retenção | TTL por linha no ClickHouse; reduzir a retenção apaga na hora o que já venceu |
| Isolamento | Leitor do ClickHouse por organização (política de linha) |

## 5. Configuração recomendada

1. **Retenção:** em *Sessões de IA › Privacidade*, defina a retenção (entre 7 e 730 dias; padrão 90). Use o menor prazo que atenda à investigação de incidentes e à norma setorial.
2. **Captura:** na política `app_control` (seção `governance.conversation_capture`), defina o modo da organização, as exclusões por usuário, cliente ou diretório e as reduções por grupo (`conversation_capture_groups`). Exclusão e redução só restringem.
3. **Windows:** a primeira versão do agente que respeita a política é a que anuncia `aiConversationPolicy="1"` (a primeira publicada depois de 22/12/2026; o número está nas notas da versão). Em *Governança de IA › Políticas › Captura*, a console conta os hosts que aplicam a política, os que ainda esperam por ela e os que **não a suportam**, com a versão do agente de cada um. Enquanto houver host sem suporte:
   - não informe aos colaboradores que a captura está desligada ou reduzida;
   - atualize o agente ou, se a captura não puder ocorrer, retire o agente daquele host.
   Um agente novo que ainda não recebeu a política não captura: ele espera a decisão assinada da organização.
4. **Permissão:** conceda `ai_content:view` só à equipe de resposta a incidentes, com prazo. Revise as concessões todo trimestre.
5. **Trilha:** em *Privacidade › Quem viu o conteúdo*, revise os acessos todo mês, com o encarregado.

## 6. Direitos do titular (art. 18)

| Pedido | Como atender |
|---|---|
| Confirmação e acesso | O administrador localiza as sessões pelo filtro de usuário. O conteúdo é entregue pela exportação com justificativa (fica registrada) |
| Eliminação | *Privacidade › Exclusão por titular*: informe o usuário (como aparece nas sessões) e o motivo, por exemplo o número do protocolo. A plataforma apaga todos os eventos dele no armazenamento de conteúdo e registra a execução na auditoria (`ai_content.erase_subject.done`) |
| Oposição | Override do usuário com `mode: off` na política de captura |

Limites:
- A exclusão por titular apaga o conteúdo e os metadados das conversas. A trilha de auditoria de **quem acessou** é preservada, porque é registro do próprio controlador (art. 16, I).
- Um caso que recebeu a sessão guarda só hashes e metadados (usuário, host, contagens). Avalie se o caso também deve ser editado.
- Dados de terceiros citados numa conversa são apagados junto com a sessão do titular. Não existe exclusão por menção.

## 7. RIPD / DPIA (art. 38)

Elabore o relatório de impacto antes de instalar o agente: a captura de conteúdo já vem ligada. Roteiro mínimo:

1. **Descrição:** finalidade, categorias de dado (seção 1), titulares (colaboradores e terceiros citados), fluxo (endpoint ou navegador → gateway → ClickHouse próprio → console).
2. **Necessidade e proporcionalidade:** por que só metadados não bastam; retenção escolhida; grupos reduzidos ou excluídos.
3. **Riscos:**
   - acesso indevido ao conteúdo;
   - uso para fim diverso (desempenho);
   - vazamento de segredo;
   - retenção excessiva;
   - dado sensível de terceiros.
4. **Medidas:** as da seção 4, mais as concessões nominais com prazo, a revisão mensal da trilha e o treinamento da equipe de resposta.
5. **Risco residual e aprovação:** parecer do encarregado e da direção.

## 8. Incidente com os dados das conversas

Se o conteúdo das conversas for exposto, siga o plano de resposta a incidentes da organização. Avalie a comunicação à ANPD e aos titulares (art. 48) em prazo razoável, conforme a Resolução CD/ANPD nº 15/2024. A trilha `ai_content.*` mostra quem leu o quê e quando.
