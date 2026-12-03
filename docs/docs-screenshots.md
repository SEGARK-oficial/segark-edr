# Capturas de tela da documentação

As imagens do SEGARK EDR em **docs.segark.com** (repositório `segark-docs`, pasta `static/img/edr/`) saem
deste repositório, de forma reprodutível: nada é montado à mão nem tirado de um cliente.

```sh
e2e/run.sh down                                   # a captura precisa de uma pilha nova (o bootstrap só roda uma vez)
E2E_PROJECT=openedr-docs E2E_AGENT_PORT=9080 E2E_CONSOLE_PORT=9443 \
  e2e/run.sh docs-screenshots /tmp/capturas-edr   # sobe, semeia, captura; a pilha fica no ar
E2E_PROJECT=openedr-docs e2e/run.sh down          # derruba e apaga os volumes
```

As portas 9080/9443 são as da doc (o `docker compose ps` e o comando de instalação mostram as mesmas); qualquer
outra serve. `E2E_SKIP_BUILD=1` reaproveita as imagens `openedr/*:$OPENEDR_VERSION` já construídas. Requisitos:
Docker, `uv` e Node 22 (os do e2e, `e2e/README.md`).

Depois, no `segark-docs`: copie `/tmp/capturas-edr/edr/` para `static/img/edr/` e troque cada bloco
`:::info[Captura de tela]` pela imagem (README do `segark-docs`, seção "Capturas de tela").

## O que roda

| Passo | Onde | O que faz |
|---|---|---|
| chaves | `e2e/docs_seed.py keys` | Gera um emissor de licença e uma chave de release **descartáveis**; só as metades públicas vão para o `.env` da pilha (`$WORK/extra.env`) |
| pilha | `e2e/run.sh up` | A mesma do e2e (`deploy/docker-compose.yml` + `e2e/compose.e2e.yml`), com a empresa `suaempresa`, o administrador `admin@suaempresa` e o gateway público `edr.suaempresa.com.br:9080` |
| `compose ps` | `e2e/run.sh` | Grava a saída real de `docker compose ps` (serviço, estado, portas), que vira imagem |
| dados | `e2e/docs_seed.py seed` | Só pelas interfaces públicas: a API do console (com MFA) e a porta do agente (clientes sintéticos que falam o contrato do agente, como o `e2e/smoke.py`) |
| agente substituto | `e2e/docs_seed.py agent` | Mantém os dispositivos online e responde Live Discover (linhas prontas) e Live Response (um shell simulado pelo relay), enquanto as telas são capturadas |
| capturas | `web/scripts/docs-screenshots.mjs` | Playwright no console: PNG de 1600 px de largura (viewport de 1280 px × 1,25), tema claro |

Os dados semeados, todos fictícios:

- licença v2 de 100 agentes ligada a esta instalação, assinada pelo emissor descartável;
- versões 3.4.2, 3.5.0 e 3.6.0 do agente (x86_64 e aarch64), com arquivos substitutos (nunca instalados), e os anéis `piloto`,
  `geral` (padrão) e `criticos`;
- oito servidores Linux (`web-01`, `app-01`, `db-01`, `files-01`, `homolog-01`...) em 10.0.0.0/8;
- detecções: shell reversa com a árvore de processos (`web-01`), ransomware contido com rollback (`files-01`),
  regra comportamental L2 em alerta com a cadeia (`app-01`), observações em sombra, arquivo de teste EICAR;
- política "Proteção contra ameaças" com o motor comportamental em sombra e uma regra promovida, e uma política
  piloto com um valor fora do recomendado;
- um `sombra.json` (formato do `medir.py`) para a tela de promoção a alerta;
- o usuário `bruno@suaempresa`, que nunca entrou, para as telas de troca de senha e cadastro do MFA.

Endereços "externos" ficam na faixa de documentação 198.51.100.0/24 e os domínios em `example.net`/`example.org`.

## As imagens

| Arquivo | Página da doc |
|---|---|
| `edr/instalacao/compose-ps.png` | Instalação da plataforma |
| `edr/primeiro-acesso/login.png`, `mfa.png`, `licenca.png` | Primeiro acesso |
| `edr/agente-linux/gerar-comando.png`, `dispositivo-online.png` | Instalar o agente Linux |
| `edr/politicas/formulario.png` | Políticas |
| `edr/anti-ransomware/alerta.png` | Anti-ransomware |
| `edr/alertas/detalhe.png`, `cadeia-comportamental.png` | Alertas |
| `edr/resposta/live-response.png` | Resposta |
| `edr/live-query/resultado.png` | Live Query |
| `edr/atualizacoes/aneis.png` | Atualizações |
| `edr/comportamental/promocao.png`, `resposta.png`, `dispositivo.png` | Motor comportamental |
| `edr/investigacao/historia-do-incidente.png` | História do incidente |

Uma tela nova: semeie o que ela precisa em `docs_seed.py` (sempre pela API ou pela porta do agente) e acrescente
um `step(...)` no script de captura. Um passo que falha não derruba os outros; o script lista as falhas no fim e
sai com código 1.

## Segredos

O comando de instalação aparece com o segredo do link trocado por `SEGREDO-DO-LINK`, e o segredo do MFA (texto e
URI) mascarado; o QR code fica, porque é o que a tela mostra. São de uma pilha descartável, mas a regra da doc é não
mostrar segredo nenhum. As credenciais e as sessões dos dispositivos ficam só em `$WORK` (modo 0700, fora do git).
