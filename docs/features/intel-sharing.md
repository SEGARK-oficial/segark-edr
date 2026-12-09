# Compartilhar inteligência com a SEGARK (contrato K7)

Status: implementado na plataforma (este repositório) e no serviço `intel` do `centralops-commercial`
(`billing_plane/intel`). **Desligado por padrão.** Nada sai da plataforma sem o aceite de um administrador
do cliente e sem a instalação configurada.

## 1. O que é

O administrador do cliente escolhe, em **Configurações → Compartilhar inteligência**, um nível:

| Nível | O que sai | O que o cliente ganha |
|---|---|---|
| 0 Desligado (padrão) | nada | — |
| 1 Metadados | hash, tipo, tamanho, veredito, ameaça, regra, score, bloco `ml` (K6), prevalência, ação do analista, caminho generalizado, primeiro/último dia | reputação global no lookup do agente |
| 2 + amostras automáticas | o arquivo detectado ou suspeito **já presente na plataforma** (coletado ou enviado da quarentena), ELF/sh/py/php/jar, até 32 MiB; com a coleta automática ligada na instalação (§5), a plataforma também pede ao agente o arquivo do alerta novo | idem, e o alerta retrospectivo (§5.4) |
| 3 + envio manual | botão **Enviar para análise** no alerta (mesmos limites) | idem |

Os níveis são cumulativos. Os termos são versionados em `backend/openedr/intel/terms.py`
(`CURRENT_VERSION`); versão nova = entrada nova, nunca edição da publicada.

Nunca sai: hostname, usuário, IP, linha de comando, árvore de processos, ids de alerta/dispositivo, o texto
da resolução e o uuid do tenant. Documentos, planilhas e imagens nunca são amostra.

## 2. Contrato K7 (lado da plataforma)

### Consentimento (`intel_sharing`, migração 0037)

`tenant_id`, `level` 0..3, `terms_version`, `accepted_by`, `accepted_at`, `revoked_at`, `revoked_by` +
estado do exportador (`export_cursor`, `declared_at`, `last_export_*`) e do apagamento (`erasure_*`).
Toda mudança vai para a trilha de auditoria: `intel.sharing_accept`, `intel.sharing_revoke`,
`intel.erasure`, `intel.submission`.

### API

| Rota | Papel | Efeito |
|---|---|---|
| `GET /api/intel/terms` | viewer | termos atuais e níveis |
| `GET /api/intel/sharing` | analyst | consentimento, configuração faltante, últimos envios, apagamento |
| `PUT /api/intel/sharing` `{"level","terms_version"}` | admin | aceita ou muda o nível. 409 `intel_not_configured`, `terms_outdated`, `erasure_pending` |
| `DELETE /api/intel/sharing` | admin | revoga: nível 0, lotes não enviados descartados, `DELETE /v1/intel/tenant` na hora e repetido pelo exportador até confirmar (o intel apaga os metadados e desvincula as amostras, §2 "Revogação") |
| `POST /api/intel/submissions` `{"alert_id"}` | responder | nível 3: põe na fila o arquivo do alerta. 409 `level_required`, `file_not_on_platform`, `type_not_accepted` |
| `GET /api/intel/submissions?alert_id=` | analyst | estado do envio |

### Lote (o que o intel recebe)

Envelope `{"payload": base64, "signature": base64, "public_key": hex}`. A assinatura Ed25519 (chave da
instalação, `OPENEDR_INTEL_SIGNING_KEY`) cobre os bytes exatos do payload (JSON canônico):

```json
{"v":1,"batch_id":"<uuid>","created_at":1762000000,"tenant":"<HMAC-SHA256 hex>",
 "consent":{"level":1,"terms_version":"2026-11-02","accepted_at":1761990000},
 "kind":"metadata","records":[{"sha256":"…","file_type":"elf","size":null,"verdict":"malicious",
 "threat_name":"…","threat_type":"trojan","threat_source":"rules","rule_id":"…","score":null,
 "ml":{"extractor":"elf-v1","features_b64":"…","score":0.91,"model":"…","mode":"report"},
 "prevalence":3,"analyst_action":"none","path_pattern":"/home/<user>/Downloads/<file>",
 "first_seen":1761955200,"last_seen":1762041600}]}
```

Amostra: `kind:"sample"` com `sample:{"sha256","size","file_type","origin":"auto"|"manual","hints"}`, enviada como
`application/octet-stream` com o envelope em `X-Intel-Envelope` (base64url). `hints` é opcional (§5.3). Detalhes e
códigos de erro no contrato do intel: `centralops-commercial/docs/intel/CONTRATO_K7.md`.

### Minimização (`openedr/intel/minimize.py`, `records.py`)

1. Registro montado campo a campo de uma lista permitida (nada de copiar o resumo do alerta).
2. Tenant pseudonimizado: `HMAC-SHA256(OPENEDR_INTEL_TENANT_HMAC_KEY, tenant uuid)`.
3. Caminho generalizado: `/home/<user>/…`, `/run/user/<id>/…`, ids (números, uuids, hex longo) → `<id>`,
   nome de arquivo fora de diretórios de sistema → `<file>.<ext>`.
4. Datas arredondadas para o dia.
5. `check_record` recusa (descarta e conta) qualquer registro com IP, e-mail, home não generalizada ou um
   valor do próprio tenant (hostnames dos dispositivos, usuários e linhas de comando vistos com o arquivo).
6. O intel confere de novo no recebimento (esquema estrito, mesmos detectores).

### Bloco `ml` (contrato K6)

O gateway aceita `ml` como objeto JSON ou texto JSON, normaliza para JSON compacto e descarta acima de
8 KiB (a linha continua). Vai para a coluna `ml` de `ev_av` e `ev_detection` (migração do datalake
`0010_ml_features.sql`) e para `alert.summary.ml`. Agentes antigos não mandam: coluna vazia. Para o intel só
vão os cinco campos do contrato (`extractor`, `features_b64`, `score`, `model`, `mode`).

### Reputação global

No lookup do agente (`POST /devices/{id}/reputation/lookup`), para tenant com nível ≥ 1 e
`OPENEDR_INTEL_ENABLED=true`, depois das listas, do pacote global (§6) e da frota: lê `intel_reputation_cache` (uma consulta
indexada). Falta ou expirado → marca `pending` num SAVEPOINT e responde `unknown` **agora** (nunca espera rede).
O exportador busca os pendentes. Erro em qualquer passo → `unknown` (falha aberta).

Um veredito global **nunca bloqueia** (auditoria A3, 05/11/2026). O agente recebe `source=intel` com nota da
faixa *não classificado* (30–69) e `category: unknown`: nem as faixas de malware/PUA (0–29), que bloqueiam, nem
≥ 70, que silencia.
* `known` (condenação global): nota 40 e um **alerta** da plataforma (`intel.global_reputation`, um por dispositivo
  e hash; alta para malware, média para PUA).
* `suspicious` (indício ainda sem condenação): nota 50, sem nome e sem alerta; só informativo no console
  (`global_status` na visão da reputação).
* `clean` global **nunca** silencia detecção local.

Como o intel decide (contrato C4 do SEGARK Labs, fase 1), nesta ordem:

1. revisão humana na SEGARK (`intel_reviews`): aprovada → `known`; rejeitada → nada (corrige um falso positivo do
   Labs);
2. senão, o veredito do Labs: nível `N2` com `malware` ou `pua` → `known` (com categoria e nome: a plataforma
   alerta); `N1` → `suspicious`; `N0` ou `benign` → sem efeito (o global nunca silencia);
3. senão, a agregação entre clientes (mínimo de clientes e revisão), como antes.

A plataforma não muda nada por isso: lê só `status`, `category`, `name` e `ttl` da resposta. Um `known` que chega
depois (veredito tardio do Labs) dispara a correlação retrospectiva (§5.4).

### Revogação no intel (contrato C5)

`DELETE /v1/intel/tenant` **apaga os registros de metadados** do tenant e **desvincula as amostras**: elas ficam na
coleção de análise da SEGARK, sem ligação com o cliente (o pseudônimo some delas). A resposta traz
`unlinked.samples`; `deleted.samples` continua por compatibilidade e vale sempre 0. O exportador guarda os dois na
auditoria `intel.erasure` (`detail.deleted`, `detail.unlinked`), e a tela de revogação diz isso.

O texto dos termos publicados (`2026-11-02`, seção "Revogação e apagamento") ainda fala em apagamento "de tudo o que
foi recebido (metadados e amostras)". Termos publicados não se editam: a correção entra na próxima versão dos termos
(termos v2 do ADR, com o jurídico), que pede novo aceite.

## 3. Operação

### Configurar (operador da instalação)

1. `openedr gen-secrets` já imprime `OPENEDR_INTEL_SIGNING_KEY`, a pública correspondente (comentário) e
   `OPENEDR_INTEL_TENANT_HMAC_KEY`. Guarde-as como os outros segredos (`deploy/.env`, 0600). **Trocar o HMAC
   muda o pseudônimo** (o intel passa a ver outro cliente; os dados antigos ficam órfãos até a retenção):
   revogue antes de trocar.
2. `OPENEDR_INTEL_LICENSE_TOKEN`: a licença do cliente (JWT do billing-plane).
3. `OPENEDR_INTEL_URL`: o endereço PRIVADO do intel (https; http só em `test`/`development`).
4. `OPENEDR_INTEL_ENABLED=true` e `docker compose up -d api gateway intel-exporter`.
5. O administrador do cliente aceita na tela.

### Ligar e desligar

* Instalação: `OPENEDR_INTEL_ENABLED=false` desliga tudo (exportador ocioso, lookup sem consulta global,
  aceite indisponível). O consentimento salvo não muda.
* Cliente: revogar na tela (efeito imediato; apagamento dos metadados e desvínculo das amostras pedidos).

### Métricas e status

* API `/metrics`: `openedr_intel_exports_waiting{state}`, `openedr_intel_export_oldest_seconds`,
  `openedr_intel_erasures_open`, `openedr_intel_reputation_pending`.
* Gateway: `openedr_gateway_reputation_verdicts_total{source="intel"}`.
* Exportador: log `intel.cycle` (built/sent/failed/discarded/fetched/erased, e `collect_requested` e
  `retro_alerts` do §5) e `intel.records_refused` (quantos registros a minimização barrou, por motivo); healthcheck
  pelo arquivo vivo. `intel.auto_collect_unavailable` avisa que falta `OPENEDR_PUBLIC_GATEWAY_URL` no exportador;
  `intel.retro_deferred`, que o data lake estava fora e a correlação ficou para o ciclo seguinte.
* Tela: último envio sem erro, último erro, lotes de 30 dias, estado do apagamento.

### Runbook

| Sintoma | Causa provável | Ação |
|---|---|---|
| `last_export_error` = `401 license_*` | licença vencida/trocada | atualizar `OPENEDR_INTEL_LICENSE_TOKEN`; os lotes ficam e são reenviados |
| `403 license_revoked` | licença revogada no billing | resolver no comercial; revogar o compartilhamento se for o caso |
| `403 key_mismatch` | `OPENEDR_INTEL_SIGNING_KEY` trocada | voltar a chave antiga; ou revogar (apaga os metadados, desvincula as amostras e libera a nova chave) e aceitar de novo |
| `403 consent_revoked` | lote anterior a um apagamento | normal após revogação; os lotes são descartados |
| `erasure_state=failed` | intel fora do ar | o exportador repete a cada ciclo; o re-aceite fica bloqueado até confirmar |
| `openedr_intel_export_oldest_seconds` crescendo | intel inacessível | conferir rede/URL; nada se perde (lotes guardados e assinados) |

### Rollback

* Desligar: `OPENEDR_INTEL_ENABLED=false` (sem perder dados nem consentimentos).
* Código: as tabelas novas não são lidas por nada antigo; `alembic downgrade 0033` remove-as (perde o
  registro de consentimento: exporte a trilha de auditoria antes). A coluna `ml` do ClickHouse é aditiva e pode
  ficar.
* SEGARK Labs fase 1 (§5): `OPENEDR_INTEL_AUTO_COLLECT_ENABLED=false` para a coleta; `alembic downgrade 0062`
  remove `intel_auto_collect` e as colunas `watch_until`/`retro_pending_at` (os alertas e as ações já criados
  ficam).

## 4. Decisões e limites

* Níveis cumulativos (3 ⊇ 2 ⊇ 1). "Só manual, sem automático" não existe: decisão a confirmar com o dono.
* Sem a coleta automática (padrão), amostras só de arquivos já na plataforma. Com ela (§5), a plataforma pede o
  arquivo com as ações de coleta que já existem (`UploadSafestoreFile`/`UploadFile`), marcadas com
  `purpose: "sample"`; nada muda no envio ao intel.
* A amostra fica presa ao alerta (nível 2 e nível 3): o arquivo precisa ter sido coletado **do mesmo dispositivo** do
  alerta e **depois** que a plataforma criou o alerta. O sha256 do alerta é o que o agente informa; sem esse vínculo,
  um agente poderia apontar o hash de um arquivo coletado de outro host do tenant (auditoria M5, 05/11/2026).
* Ação do analista: lista de bloqueio = `confirmed`; lista de permissão = `allowed`; alerta falso positivo =
  `false_positive`; resolvido com classificação "Verdadeiro positivo…" = `confirmed`, "Atividade esperada…" =
  `allowed`.
* Primeiro aceite exporta os últimos 30 dias; re-aceite após revogação começa do zero.
* `openedr purge-tenant` apaga as tabelas locais, mas não pede o apagamento no intel: revogue antes.
* O texto dos termos descreve fatos do software; a redação jurídica e o DPA são do jurídico antes de produção.

## 5. SEGARK Labs, fase 1 (plataforma)

ADR `segark-labs/docs/adr/0001-reputacao-coleta-segark-labs.md`; contratos C1, C2, C3 e C6 de
`segark-labs/docs/contratos/fase1.md` (o C4 e o C5 são do `intel`). Tudo é aditivo: agente sem a capacidade,
tenant abaixo do nível 2 ou instalação com a coleta desligada funcionam como antes.

### 5.1 C1: `purpose: "sample"` nas ações de coleta

- `UploadFile` e `UploadSafestoreFile` aceitam `"purpose": "sample"`; o `UploadFile` com `purpose` leva também
  `"expectedSha256"` (64 hex minúsculos), sempre os dois juntos. O modelo da plataforma
  (`backend/openedr/actions.py`) e o signer (`signer/src/response_payloads.rs`, `deny_unknown_fields`) recusam
  qualquer outro `purpose`, o hash sem `purpose` e esses campos nos outros tipos.
- A plataforma só manda `purpose` a dispositivo que anuncia a capacidade em `<capabilities schema="1"
  sample_collect="true">` do `computerStatus` (guardada em `device.status_snapshot.capabilities`; a grafia
  `sampleCollect` também vale). Sem ela, a API responde 400 `sample_collect_unsupported`: o agente antigo recusaria o
  campo desconhecido.
- Com `purpose`, o agente aplica os limites compilados (tipo pelos bytes, 32 MiB, caminhos proibidos, 20 por hora,
  SHA-256 conferido) e recusa com `sample_type_refused`, `sample_path_refused`, `sample_rate_limited`,
  `sample_hash_mismatch` ou `sample_too_large`. Sem `purpose`, a coleta manual do responder segue igual.

### 5.2 C2: coleta automática seletiva

Desligada por padrão (`OPENEDR_INTEL_AUTO_COLLECT_ENABLED=false`): os termos do nível 2 (`2026-11-02`) falam de
arquivos **já presentes** na plataforma. Ligue com os termos que cobrem a coleta (termos v2 do ADR).

Roda no ciclo do exportador (`backend/openedr/intel/collect.py`), para cada tenant no nível ≥ 2:

1. **Candidato:** alerta antimalware (`detection`/`av`) com `sha256`, criado depois do aceite e há no máximo
   `OPENEDR_INTEL_AUTO_COLLECT_WINDOW_S` (24 h), que não foi fechado como falso positivo. Fora: hash com permissão
   ativa, hash já exportado (ou avaliado e pulado), hash com cópia utilizável na plataforma, hash com pedido aberto,
   coletado ou recusado, AMSI (o hash é do buffer) e varredura de memória ou boot. Um alerta por hash, o mais novo
   (preferindo o que tem a quarentena).
2. **Dispositivo:** ativo e anunciando `sample_collect`.
3. **Ação:** `UploadSafestoreFile` com o `quarantine_id` do alerta (a cópia imutável do cofre) quando o agente pôs o
   arquivo em quarentena; senão `UploadFile` com o caminho do alerta e `expectedSha256`. As duas com
   `purpose: "sample"`, `maxSizeBytes` = `OPENEDR_INTEL_MAX_SAMPLE_BYTES` e a URL de envio de uso único de qualquer
   coleta (`file_transfers.mint_upload`: o exportador precisa de `OPENEDR_PUBLIC_GATEWAY_URL`). Validade de 900 s.
4. **Quem e por quê:** sem usuário (`requested_by` nulo), evento da ação com o ator `system:intel-auto`, motivo
   fixo ("Coleta automática de amostra para análise da SEGARK…") e auditoria `intel.auto_collect` (`actor_type`
   `system`, `actor_id` `intel-auto`; dispositivo, tipo, hash e alerta no detalhe).
5. **Cotas** por hora móvel: `OPENEDR_INTEL_AUTO_COLLECT_PER_HOUR` (20) por tenant e
   `OPENEDR_INTEL_AUTO_COLLECT_PER_DEVICE_HOUR` (5) por dispositivo.
6. **Acompanhamento** (`intel_auto_collect`, migração 0063): `requested` → `collected` (ação concluída),
   `refused` (recusa de amostra do agente, final para o hash) ou `failed` (offline, expirada, erro ou
   `sample_rate_limited`; o hash volta a ser pedido até 3 vezes).

O arquivo coletado chega a "Arquivos coletados" do dispositivo e o exportador o envia como qualquer amostra
automática: do mesmo dispositivo do alerta e depois do alerta (auditoria M5), tipo pelo conteúdo e no máximo
32 MiB. Nada muda no envio.

### 5.3 C3: `hints` na amostra

O cabeçalho da amostra ganha, quando o tenant tem observação do hash:

```json
{"local_sources": ["rules", "behavioral"], "first_seen_days": 2, "prevalence_band": "2-5"}
```

- `local_sources`: as fontes (`threat_source`) dos alertas do hash no tenant, só as do contrato (`vdl`, `rules`,
  `hash`, `ml`, `behavioral`, `reputation`, `blocklist`);
- `first_seen_days`: dias inteiros desde a primeira observação do hash no tenant (alertas e o índice de
  indicadores do data lake: eventos AV, detecções e execuções);
- `prevalence_band`: quantos dispositivos do tenant viram o hash, em faixa (`1`, `2-5`, `6-50`, `>50`).

Montado de lista permitida (`minimize.sample_hints`): sem id, nome, caminho ou data. Com o data lake fora, conta só
os alertas.

### 5.4 C6: correlação retrospectiva

Quando a reputação global de um hash **passa** a `known` (malware ou PUA; antes não era) em
`intel_reputation_cache`, o exportador marca `retro_pending_at` e, no mesmo ciclo, procura em cada tenant que
compartilha (nível ≥ 1) os dispositivos que já viram o hash: alertas do tenant e o índice de indicadores do data
lake (`av_events`, `detections` e `process_events`, dentro da retenção). Para cada um abre o alerta
`intel.global_reputation` (um por dispositivo e hash: quem já tem não ganha outro), com:

- `summary.retrospective = true` e `summary.first_observed_at` (a primeira observação naquele host);
- `first_seen` = a primeira observação, `last_seen` = agora;
- o mesmo texto de "nada foi bloqueado" (A3): é alerta, nunca bloqueio.

No máximo `OPENEDR_INTEL_RETRO_MAX_DEVICES` (500) dispositivos por tenant e hash. Data lake fora: o hash fica
pendente e o próximo ciclo repete (os alertas são idempotentes).

Para o veredito tardio do Labs chegar mesmo sem nova consulta do agente, o hash de toda amostra enviada fica
**vigiado** por `OPENEDR_INTEL_REPUTATION_WATCH_DAYS` (30) dias (`watch_until`): depois que o veredito em cache
expira, o exportador pergunta de novo.

### 5.5 Configuração

| Variável | Padrão | Efeito |
|---|---|---|
| `OPENEDR_INTEL_AUTO_COLLECT_ENABLED` | `false` | liga a coleta automática (C2) |
| `OPENEDR_INTEL_AUTO_COLLECT_PER_HOUR` | `20` | pedidos por tenant por hora móvel (0 desliga) |
| `OPENEDR_INTEL_AUTO_COLLECT_PER_DEVICE_HOUR` | `5` | pedidos por dispositivo por hora móvel (0 desliga) |
| `OPENEDR_INTEL_AUTO_COLLECT_WINDOW_S` | `86400` | idade máxima do alerta "novo" |
| `OPENEDR_INTEL_RETRO_MAX_DEVICES` | `500` | alertas retrospectivos por tenant e hash |
| `OPENEDR_INTEL_REPUTATION_WATCH_DAYS` | `30` | dias de vigia do hash de uma amostra (0 desliga) |

O `intel-exporter` do compose recebe também `OPENEDR_PUBLIC_GATEWAY_URL` e `OPENEDR_COLLECTED_FILE_MAX_BYTES`.

### 5.6 Limites

- O limite de 1 MiB para scripts e a regra de "contexto de servidor" do ADR não estão na plataforma: o tipo só se
  sabe pelos bytes, que o agente confere (C1) e o exportador confere de novo antes de enviar.
- PE fica para a fase 5 (o agente recusa com `sample_type_refused`).
- A cópia de um hash coletada de outro host para perícia não conta como "coletado": só a que o exportador pode
  enviar (do dispositivo de um alerta do hash, depois do alerta).

## 6. SEGARK Labs, fase 2: pacote global de reputação (plataforma)

ADR `segark-labs/docs/adr/0001-reputacao-coleta-segark-labs.md` §4; contrato **C10** de
`segark-labs/docs/contratos/fase2.md`, com o formato **C7** do mesmo arquivo (vetor de teste em
`docs/contratos/fase2-vetor.json`, copiado em `backend/tests/fixtures/intel_feed_vector.json`). O Labs monta o
pacote, o signer K2 assina (C8) e o `dist` serve (C9); a plataforma só baixa, confere e aplica. Código:
`backend/openedr/intel/feed.py`; migração 0064.

Independe do compartilhamento das seções anteriores: uma instalação que não compartilha nada (modo B) ou sem
internet (modo C) aplica o pacote do mesmo jeito. Sem pacote aplicado, nada muda (o veredito global da fase 1
continua só como alerta).

### 6.1 Como o pacote chega

| Modo | Como | Quem |
|---|---|---|
| A e B | a cada `OPENEDR_INTEL_FEED_INTERVAL_S` (300 s) o serviço `intel-feed` pergunta ao `dist` `GET /v1/intel-feed/<anel>/latest`, baixa `deltas?after=<seq aplicado>` (10 por página) e, sem base ou com um elo faltando, o `snapshot` seguido dos deltas depois dele | `python -m openedr.intel.feed` (compose `intel-feed`) |
| C | `openedr intel import ARQUIVO`: o envelope de um snapshot ou de um delta, levado à mão, com as mesmas conferências e sem rede | `docker compose run --rm -v /caminho/pacote.json:/tmp/pacote.json:ro intel-feed python -m openedr.cli intel import /tmp/pacote.json` |

- **Credencial:** a licença EDR guardada em Administração › Licença (válida ou em carência, desta instalação), como
  `Bearer`, só para a origem do `dist`. Sem licença o ciclo para e diz por quê (`last_error`); o último pacote
  aplicado continua valendo.
- **Servidor:** `OPENEDR_INTEL_FEED_URL`; vazio, o mesmo servidor das trilhas de release do `dist` já configuradas
  (`OPENEDR_AGENT_RELEASE_INDEX_URL` ou `_CONTENT_INDEX_URL`, a origem e o caminho antes de `/v1/`). Sem nenhum dos
  dois, só o modo C.
- **Anel:** `OPENEDR_INTEL_FEED_RING` (`internal`, `pilot` ou `stable`, padrão `stable`). Cada anel tem a sua
  sequência: trocar de anel exige um snapshot do anel novo (até ele chegar, as entradas do anel anterior seguem).
- Um ciclo por instalação (trava consultiva do PostgreSQL); a importação e o ciclo se revezam pela trava da linha
  de estado.

### 6.2 Conferências (sempre, antes de aplicar)

Na ordem; qualquer falha recusa o pacote inteiro e **o último válido continua valendo**:

1. envelope `{"manifest", "signature", "key_id"}` em base64; assinatura Ed25519 crua de 64 bytes;
2. **assinatura** dos bytes exatos do manifesto com uma chave fixada: as do código (`feed.DEFAULT_PUBKEYS`, vazio
   até a chave real existir) ou exatamente as de `OPENEDR_INTEL_FEED_PUBKEYS` quando definida (hex, várias para
   rotação). Nada do manifesto é lido antes disso;
3. **forma canônica** (chaves ordenadas, sem espaço, UTF-8, sem chave duplicada, inteiros sem expoente);
4. `type` = `segark-intel-feed/1`; `ring` igual ao configurado; `kind`, `seq`, `base_seq` (só no delta, menor que
   o `seq`), `suspended`, `key_id` e cada entrada nos tipos do C7 (`sha256` 64 hex minúsculos, `verdict` `malware`
   ou `pua`, `score` 0–100, `name` até 120 ou `null`, hash repetido recusado); snapshot sem remoções;
5. **limites e validade:** até 200 000 entradas no snapshot e 20 000 no delta, manifesto até 64 MiB; validade de no
   máximo 7 dias (snapshot) e 2 dias (delta); entrada de no máximo 90 dias; `expires_at` no futuro;
6. **sequência** (sob a trava): `seq` maior que o último aplicado do anel (anti-rollback; o mesmo manifesto de novo
   é `already_applied`, sem efeito) e delta só sobre o `base_seq` aplicado (`no_base`, `base_mismatch`). No ciclo,
   o delta sem o elo leva ao snapshot, sem auditoria de recusa.

Códigos de recusa: `invalid_envelope`, `too_large`, `no_trusted_key`, `bad_signature`, `not_canonical`,
`wrong_type`, `wrong_ring`, `invalid_manifest`, `invalid_validity`, `expired`, `rollback`, `no_base`,
`base_mismatch`.

### 6.3 Estado e entradas (migração 0064)

- `intel_feed_state` (uma linha): anel, `seq`, `snapshot_seq`, tipo, `key_id`, SHA-256 do manifesto, suspenso,
  `issued_at`/`expires_at` do último manifesto aplicado, quando e de onde (`dist` ou `import`), entradas ativas e a
  última verificação (`last_outcome` `applied`/`up_to_date`/`rejected`/`error`, `last_error`, falhas seguidas).
- `intel_feed_entry`: `sha256`, `verdict`, `name`, `score` (o escore do Labs), `score_version`, `reason_id`,
  `version`, `published_at`, `expires_at`, o `seq` que a gravou e `retro_pending_at`.
- Snapshot substitui todas as entradas; delta grava as suas e apaga as remoções. Entrada já vencida não é gravada.
  **Entrada vencida deixa de valer na hora** (toda leitura filtra `expires_at`); o serviço apaga as vencidas a cada
  ciclo.
- **Suspensão de emergência** (`suspended: true`, um delta sem entradas): as entradas ficam, mas só alertam, até um
  manifesto com `suspended: false`. Um último manifesto aplicado **vencido** (ninguém conseguiu renovar: sem notícia
  de suspensão nem de remoção) também volta ao só alerta.

### 6.4 No lookup do agente

Ordem das fontes (C10): 1) lista do tenant (permissão > bloqueio); 2) **pacote global**; 3) vereditos da frota;
4) cache do K7 (§2, só para quem compartilha); 5) desconhecido.

| Situação | Resposta ao agente | Na plataforma |
|---|---|---|
| política do dispositivo com "Aplicar a inteligência da SEGARK na prevenção" ligada **e** pacote em vigor (aplicado, não suspenso, último manifesto válido) | `known`, nota **10** (`malware`) ou **25** (`pua`), categoria e nome da entrada | o agente detecta e remedia; a detecção dele vira o alerta |
| opção desligada, pacote suspenso ou vencido | `known`, nota **40**, categoria `unknown` (faixa não classificada: nem bloqueia nem silencia) | alerta `intel.global_reputation` (um por dispositivo e hash, `summary.intel_origin = intel_feed`) |

A origem é `source=intel_feed` nos dois casos (console e métricas; o agente não recebe `source`). A TTL nunca passa
da validade da entrada. As proteções do agente continuam: em caminho de sistema, veredito só da nuvem fica em
somente detecção; o disjuntor de quarentenas por minuto também vale. A permissão do tenant vence o pacote na hora.
`OPENEDR_INTEL_FEED_ENABLED=false` (gateway e API) ignora o pacote.

### 6.5 A opção de política

"Aplicar a inteligência da SEGARK na prevenção" (`reputation.intel_prevention`), na seção Reputação na nuvem da
política de proteção contra ameaças:

- **de risco:** mudar fica na auditoria com o que mudou e, com o segundo administrador exigido pela empresa, a
  publicação espera a aprovação dele, como as outras opções de proteção;
- **ligada** na política recomendada (toda política nova e a base de um tenant novo); a migração 0064 gravou
  **desligada** em todas as versões já existentes (adesão). Desligada aparece como "Não recomendado";
- é da plataforma: o chunk `av_reputation` do agente nunca a leva (o esquema do agente é estrito). Desde a
  migração 0073 ela também decide se as entradas `malware` do pacote entram na `av_blocklist` do dispositivo (§6.10):
  mudar a opção recompila os dispositivos como qualquer publicação.

### 6.10 Prevenção antes da execução: o pacote na `av_blocklist` (migração 0073)

O lookup não segura o exec: num cache vazio o agente libera a primeira execução e o veredito chega depois. Por isso,
nas mesmas condições da linha "prevenção" do §6.4, as entradas **`malware`** do pacote vão também na `av_blocklist` do
dispositivo (o on-access confere antes do exec, inclusive offline). `pua` nunca vai. Primeiro as entradas de bloqueio do
próprio tenant (o nome dele vale), depois as do pacote, das mais novas, dentro do teto do chunk (10 000 / 1 MiB).
**Exceção do tenant:** `sha256_allow` da política de exclusões e as entradas de permissão ativas da página de
reputação (incluir, aprovar, remover ou vencer uma permissão recompila o tenant). **Proveniência:** o chunk leva só hash e
nome; a plataforma sabe a origem (`tenant` ou `intel_feed`) e mostra na política efetiva do dispositivo quantos hashes
vieram do pacote e quantos a empresa excetuou. O serviço `intel-feed`, ao fim de cada ciclo (e o `openedr intel import`
depois de um pacote aplicado), recompila os tenants quando o que o pacote bloqueia mudou
(`intel_feed_state.block_digest`). Processo de publicação de uma ameaça conhecida: `docs/features/reputation.md`
("Publishing a known threat"). Nenhum hash vem embutido na plataforma.

### 6.6 Correlação retrospectiva (C6) e auditoria

- Um hash **novo** no pacote (não uma renovação) é marcado `retro_pending_at`. O serviço procura, em **todos os
  tenants da instalação** (ativos), os dispositivos que já viram o hash (alertas e o índice do data lake, como no
  §5.4) e abre o alerta retrospectivo `intel.global_reputation` (`retrospective`, `first_observed_at`,
  `intel_origin = intel_feed`). Tenant com permissão do hash (lista de permissão ou política de exclusões) fica de
  fora. Data lake fora: espera o próximo ciclo. No máximo `OPENEDR_INTEL_RETRO_MAX_DEVICES` por tenant e hash, 50
  hashes por ciclo.
- Auditoria (cadeia da empresa numa stack de uma empresa, da plataforma na multiempresa): `intel_feed.apply`
  (anel, `seq`, tipo, entradas novas/atualizadas/removidas, origem), `intel_feed.reject` (código e o que o pacote
  diz de si; o mesmo pacote recusado de novo não repete o registro) e `intel_feed.suspended` (ao suspender e ao
  retomar). Ator `system:intel-feed` no ciclo e `operator:cli:<usuário>` na importação.

### 6.7 Console, API e métricas

- **Resposta › Reputação de arquivos:** o cartão "Pacote global de reputação da SEGARK" (situação, anel,
  sequência, idade, validade, entradas ativas, origem, recebimento, última verificação e último erro); na consulta
  de hash, a origem "Pacote global SEGARK", a nota com e sem prevenção e as políticas que ligam a prevenção.
- `GET /api/reputation/intel-feed` (analista ou acima) e o bloco `intel_feed` de `GET /api/reputation/verdict`.
- Métricas: `openedr_intel_feed{what=seq|age_seconds|suspended|expired|entries|error}` (API, a cada 30 s; −1 sem
  pacote), `openedr_gateway_reputation_intel_feed_total{mode=prevention|alert}` e a fonte `intel_feed` em
  `openedr_gateway_reputation_verdicts_total`.

### 6.8 Configuração

| Variável | Padrão | Efeito |
|---|---|---|
| `OPENEDR_INTEL_FEED_ENABLED` | `true` | desligada, o lookup ignora o pacote e o serviço fica parado |
| `OPENEDR_INTEL_FEED_URL` | vazio | servidor do `dist` (vazio: o das trilhas de release configuradas) |
| `OPENEDR_INTEL_FEED_RING` | `stable` | anel seguido (`internal`, `pilot`, `stable`) |
| `OPENEDR_INTEL_FEED_INTERVAL_S` | `300` | intervalo do ciclo (60–86 400) |
| `OPENEDR_INTEL_FEED_PUBKEYS` | vazio | chaves confiáveis (hex); vazio = as do código |

### 6.9 Limites

- Até a chave real existir, `DEFAULT_PUBKEYS` está vazio: todo pacote é recusado (`no_trusted_key`) e o ciclo
  fica parado, salvo com `OPENEDR_INTEL_FEED_PUBKEYS`. A troca de chave entra numa versão da plataforma (a nova
  antes, a antiga sai depois) ou pela variável.
- O pacote no agente offline: desde a migração 0073 as entradas `malware` vão na `av_blocklist` (§6.10), até o teto
  do chunk; acima dele só o lookup (que o on-access não espera) cobre as mais antigas.
- A importação pelo console (upload) não existe: o modo C é só pela linha de comando.
