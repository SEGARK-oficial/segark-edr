# API de integração com SIEM

Crie a conta em **Administração → Integrações**. Cada conta pertence à organização do administrador, tem validade de 1 a 365 dias e emite um token exibido uma vez. O servidor guarda apenas o hash. Para girar a credencial, use **Trocar token** (`POST /api/service-accounts/{id}/rotate`): o token anterior continua valendo por 24 horas.

Para SOAR, chamados e scripts que tratam alertas e casos ou disparam ações de resposta, use a
[API v1](api-v1.md) (`/api/v1`), com a mesma conta de serviço e escopos de escrita.

| Permissão | Recurso |
|---|---|
| `alerts:read` | Detecções da organização e estado atual, ordenados por última atualização. |
| `events:read` | Eventos do Data Lake por nome de feed. Configure a lista explícita de fontes autorizadas. |

A restrição opcional de IP/CIDR usa o endereço verificado pelo gateway da console. Tokens de serviço só são aceitos nos endpoints de integração. Eles não abrem sessão no console nem concedem acesso a casos, evidências, usuários, terminais ou ações remotas. A trilha registra criação, revogação e leituras com a identidade da conta.

## Consumo por janela

Envie `Authorization: Bearer <token>`. Use limites UTC `from` (inclusivo) e `to` (exclusivo).

| Método e rota | Ordenação | Limites |
|---|---|---|
| `GET /api/integrations/v1/alerts` | `updated_at`, `id` | Janela até 31 dias e até 200 itens por página. |
| `GET /api/integrations/v1/events` | `received_at`, `event_id` | Informe `feed`. Janela até 24 h e até 500 itens por página. |

A resposta JSON contém `items` e `next_cursor`. Envie o cursor como `cursor` e mantenha o mesmo intervalo e feed até receber `next_cursor: null`. Avance a janela somente após persistir a página final. Como as fontes são atualizadas durante a consulta, use janelas pequenas com sobreposição e deduplique no destino. Use `event_id` para telemetria e faça upsert por `id` em detecções, comparando `updated_at`. Consulte os eventos por recebimento para capturar sinais que chegaram depois de terem sido observados. O feed de detecções representa o estado atual de cada detecção, com a data de última atualização.

O SIEM inicia a leitura. Se o destino exigir push, syslog ou outro formato, adapte o coletor do destino. Faça a primeira consulta contra a instalação do cliente com o nome exato do feed que aparece na Busca no data lake e conceda acesso apenas aos feeds necessários.

## Campos exportados

Cada detecção traz os campos da lista (`id`, `device_id`, `hostname`, `device_os`, `title`, `severity`,
`source`, `status`, `policy_id`, `mitre`, `observed_at`, `first_seen`, `last_seen`, `updated_at`) e, de forma
aditiva, `created_at`, `closed_at`, `case_id`, `category`, `resolution`, `external_id` (id do alerta no agente),
`group_key` e `event_id` (a linha do Data Lake que gerou a detecção). Todas as datas estão em UTC com `Z`.

O objeto `detection` resume do que a detecção trata. Cada chave só aparece quando o valor existe e é válido:

| Bloco | Chaves |
|---|---|
| `process` | `pid`, `ppid`, `guid` (o `process_guid` do contrato de contexto), `path`, `cmdline`, `user`, `uid`, `start`, `sha256` (imagem do processo em detecções comportamentais) |
| `parent` | `pid`, `guid`, `path`, `cmdline` |
| `file` | `path`, `sha256`. Em antimalware é o arquivo detectado; em detecções comportamentais é o arquivo alvo (`target_kind=file`) |
| `threat` | `name`, `type`, `source`, `rule_id`, `reputation_score`, `reputation_origin`, `engine_generation`, `scan_type`, `blocked`, `detect_only`, `detect_only_reason` |
| `ml` | `score` (0 a 1), `band`, `model`, `mode`, `extractor`, `engine_verdict` |

A linhagem completa, o detalhe do RansomGuard e as features do ML (`features_b64`) não saem por esta API.
Os eventos trazem `device_os` (`linux` ou `windows`) ao lado de `hostname`.

## Autenticação de endpoints

No Linux, o agente pode ler `auth.log`, `secure` ou journal e guardar as linhas no EventStore. Quando a política de coleta exporta `priv_authentication_events` (ou seu nome qualificado) ou `syslog_events`, a plataforma correlaciona falhas SSH por endpoint e IP de origem. A regra `auth.ssh_repeated_failures` gera uma detecção de alta severidade após oito falhas distintas na mesma janela fixa de cinco minutos. A evidência aponta para o evento recebido pelo gateway. O acesso aos arquivos, a exportação do feed e o relógio do host afetam a cobertura.

No Windows, o evento 4625 do canal Security fornece a falha de logon. A versão do agente inspecionada não envia esse canal para a plataforma. Para correlação no SIEM, colete esse canal com a integração Windows do próprio SIEM. A cobertura nativa do SEGARK precisa de coleta, normalização e homologação no agente Windows.
