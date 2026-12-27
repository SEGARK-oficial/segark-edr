# Contrato de licenciamento SEGARK EDR — v2 (Fase 2) — 2026-11-11

Fonte da verdade entre a plataforma (OpenEDR) e o billing-plane (centralops-commercial). As duas pontas implementam
EXATAMENTE isto; mudança aqui exige mudar as duas. Copie este arquivo para `docs/licensing-contract-v2.md` em cada repo.

A licença preserva a proteção dos agentes já matriculados. O modo local mantém o fluxo por arquivo e não envia dados de licenciamento. A sincronização de licenças é independente do consentimento para compartilhar inteligência. Tokens v1 continuam aceitos na primeira vinculação.

### Sincronização opcional da instalação · 20/12/2026

Nas novas ativações a opção vem marcada. Atualizar o software em uma instalação já licenciada mantém o modo local. O operador pode bloquear o recurso antes da inicialização com `OPENEDR_LICENSE_SYNC_ENABLED=false`. O modo local não bloqueia outros serviços como a distribuição de versões.

1. Após validar o token localmente, o servidor envia o pedido assinado da seção 3 a `POST https://www.segark.com/api/licensing/v1/sync/edr/register`, autenticado com a licença no cabeçalho Bearer. A janela para esse pedido online é de dez minutos. A conta é a da licença. Apenas a primeira instalação pode consumir um token v1. A máquina não pode trocar a chave vinculada.
2. A instalação valida o pacote da seção 5, inclusive a identidade, antes de aplicá-lo. A repetição após perda de resposta recupera o pacote da mesma instalação.
3. O relatório assinado da seção 6 vai a `POST /api/licensing/v1/sync/edr/usage` com a licença vinculada. O servidor confirma a sequência com `stored` ou `duplicate`. O cliente repete o documento pendente até confirmação ou cancelamento do modo conectado. O próximo ciclo normal começa seis horas depois. A importação manual continua disponível.
4. Uma recusa, indisponibilidade ou resposta inválida não autoriza troca de chave nem remoção da licença local. O administrador confere o estado em **Licença**. A transmissão de uso não altera a cobrança.

## 1. Chaves e tipos (separados)
| Artefato | Quem assina | Chave | `typ` do header JWS |
|---|---|---|---|
| Licença v2 | billing-plane | chave de **licença** (kid atual `segark-lic-2026-12`; `segark-2026-11` segue confiável para as licenças que já assinou) | `segark-license+jwt` |
| Credencial de manutenção | billing-plane | chave de **manutenção** (kid próprio, prefixo `segark-maint-`) | `segark-maintenance+jwt` |
| Pedido da instalação | plataforma | chave Ed25519 **da instalação** | (JSON assinado, §3) |
| Relatório de uso | plataforma | chave Ed25519 **da instalação** | (JSON assinado, §6) |

Todos: JWS compacto `alg=EdDSA` (Ed25519), `kid` obrigatório, chaveiro de PÚBLICAS no verificador. Um verificador de
licença nunca aceita `typ` de manutenção e vice-versa. Rotação: novo `kid`; o antigo fica no chaveiro até expirar o
último token emitido com ele; revogação offline continua pela lista de revogação assinada existente.

## 2. Licença v2 (claims)
Obrigatórios: `ver`=2, `iss`=`segark-billing`, `aud`=`segark-edr`, `product`=`edr`, `sub` (id opaco do cliente),
`jti`, `iat`, `nbf`, `exp`, `plan`, `features` (lista), `seats` (capacidade TOTAL desta instalação, inteiro ≥0, sem piso),
`grace_days` (0–45), `rev` (inteiro ≥1, cresce a cada reemissão da mesma alocação).
Vínculo (presentes juntos ou ausentes juntos): `inst` (install_id, UUID v4 em string) e `inst_key` (impressão da
chave pública da instalação = base64url sem padding de SHA-256 da chave pública Ed25519 crua de 32 bytes).
Semântica única da carência: entre `exp` e `exp + grace_days` a PLATAFORMA admite matrícula dentro de `seats`; o `dist`
não estende `exp` (manutenção é a credencial do §4).
Plataforma, verificação v2: `typ`, `ver`, `iss`, `aud`, `product` exatos; se tiver `inst`, tem que ser igual ao
install_id local E `inst_key` igual à impressão local, senão estado `bound_elsewhere` (0 vagas novas; frota intacta).
Uma licença com `rev` MENOR que a última importada para o mesmo `sub`+`inst` é recusada no import (`stale_revision`).
v1 (sem `ver`): regras da Fase 1 (PR #64).

## 3. Identidade e pedido da instalação
A plataforma gera, uma única vez, `install_id` (UUID v4) e um par Ed25519; a privada fica protegida no armazenamento
de segredos da plataforma (nunca sai, nunca em log). Rebind após DR = novo pedido + reemissão (a licença antiga
`bound_elsewhere` não abre vagas novas, não afeta a frota).
Pedido (`segark-edr-request.json`), gerado pelo console, revisável antes de baixar:
```json
{"v":1,"kind":"segark-edr-request","install_id":"<uuid>","install_pubkey":"<base64url 32 bytes>",
 "created_at":"<RFC3339 UTC>","nonce":"<base64url 16 bytes>","platform_version":"<semver>",
 "current_license_jti":"<jti ou null>","seats_in_use":<int>}
```
Assinatura: `{"payload": <objeto acima>, "sig": "<base64url Ed25519 sobre o JSON canônico do payload>"}`.
JSON canônico = chaves ordenadas, sem espaços, UTF-8 (RFC 8785 subset: só strings, inteiros, null, bool, objetos, listas).
Sem hostname, IP, usuário, e-mail ou evento de EDR.

## 4. Credencial de manutenção (claims)
`ver`=1, `iss`=`segark-billing`, `aud`=`segark-dist`, `sub` (cliente), `inst` e `inst_key` (iguais à licença), `jti`,
`iat`, `exp` = fim da janela de suporte (padrão: `exp` da licença + `EDR_MAINTENANCE_WINDOW_DAYS`=180, configurável),
`scope` = `["agent-stable","content-stable"]`, `published_until` = RFC3339: releases publicadas até este instante.
No `dist`: aceita SÓ as trilhas de `scope`, só releases com `published_at <= published_until`, inclusive os índices,
`timestamp.json` e assets; nunca trilhas beta, nunca rotas de publicação; é independente da validade da licença
comercial. Não concede vagas. A oferta GPL continua pública.
Plataforma: o importador de releases aceita a credencial de manutenção como bearer para essas trilhas quando a licença
comercial não autoriza mais.

## 5. Bundle (resposta do portal, arquivo)
`segark-edr-bundle.json`:
```json
{"v":1,"kind":"segark-edr-bundle","install_id":"<uuid>","issued_at":"<RFC3339>",
 "license":"<JWS v2>","maintenance":"<JWS>","keys":{"<kid>":"<PEM pública>"}}
```
A plataforma importa pelo console (upload), valida tudo como no fluxo conectado e mostra o que mudou (vagas, validade,
janela de manutenção, rev). `keys` só ACRESCENTA públicas cuja cadeia já é confiável (não substitui a embutida).
Bundle de releases para air-gap: o `dist` oferece `GET /v1/bundle/<trilha>/<release-id>.tar` (mesma autorização da
trilha; licença ou manutenção) com `release.json`, `.sig`, assets e `timestamp.json(.sig)` da trilha; a plataforma
importa esse tar pelo console/CLI com a mesma verificação do `release_sync`.

## 6. Relatório de uso (sincronização ou arquivo)
`segark-edr-usage.json`, assinado pela instalação. Na exportação manual o console apresenta o conteúdo antes do download.
```json
{"v":1,"kind":"segark-edr-usage","install_id":"<uuid>","license_jti":"<jti>","seq":<int ≥1, monotônico>,
 "period_start":"<RFC3339 UTC>","period_end":"<RFC3339 UTC>","seats_start":<int>,"seats_end":<int>,
 "peak_concurrent":<int>,"admissions":<int>,"retirements":<int>,"refusals":<int>,
 "gaps":[{"from":"<RFC3339>","to":"<RFC3339>","reason":"restore|clock|missing"}]}
```
Assinado como o pedido (§3). Sem hostnames, IPs, usuários, IDs de endpoint ou eventos. Portal: valida com a chave
pública vinculada ao `install_id`, deduplica por (`install_id`,`seq`), mostra lacunas e sequência faltante. Não fatura
nada sozinho.

## 7. Capacidade, instalações e compra (billing-plane)
- Capacidade do cliente = 50 incluídas + endpoints adicionais contratados (US$ 2/endpoint/mês, quantidade inteira).
- Instalações: cada `install_id` vinculado a um cliente; a soma das alocações ≤ capacidade do cliente. Uma licença EDR
  ativa por (cliente, instalação). Cliente com uma instalação recebe tudo nela por padrão.
- Compra: o portal mostra quantidade, preço total/mês e capacidade final antes; checkout Stripe (assinatura, `quantity`
  = endpoints adicionais); o webhook consulta o estado ATUAL da assinatura no Stripe (não confia na ordem dos eventos),
  é idempotente por id do evento e por (assinatura, versão), nunca reduz capacidade por evento antigo, nunca toca licença
  Pipeline; pagamento pendente não concede; falha de emissão após cobrança fica pendente e reprocessável.
- Emissão manual auditada (admin): define endpoints adicionais com motivo obrigatório, mesma trilha de auditoria.
- Toda mudança de capacidade gera `rev+1` e um bundle novo para download.

## 8. Vetores de teste

Arquivos determinísticos em `backend/tests/fixtures/licensing_v2/` (gerados por `python -m tests.licensing_v2_fixtures`; chaves SÓ de teste, a semente é o SHA-256 de um rótulo público): `keys.json`, `request.json`, `usage.json`, `bundle.json`, `license-v2.jwt`, `maintenance.jwt`. Instante de referência: `2026-11-11T12:00:00Z`.

**JSON canônico**: chaves ordenadas por ponto de código, sem espaços, UTF-8 sem escapar `\u` (`json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False)`); só strings, inteiros, booleanos, null, objetos e listas (float é erro). JCS (ordem UTF-16) dá bytes idênticos enquanto todas as chaves forem ASCII, o que vale para todos os documentos deste contrato (há teste). Vetor: `{"b":"é","a":[1,null,true]}` -> `{"a":[1,null,true],"b":"é"}`.

**Impressão da chave** (`inst_key`): `base64url_sem_padding(SHA-256(32 bytes crus da chave pública))`.

- semente da chave da instalação (hex): `230078d74a522162e2018d4fb826f19ad1ab266d69e5b9c41cb885e6abd976ce` (= SHA-256 de `segark-edr-test-installation-key`)
- chave pública (base64url): `8QWIrRVALV6jMNiNH2EePpM936OnU2ET0dc-MpNIHms`
- `inst_key`: `NNC-988Os73gGX3awbj1w6p7-eUMi74b48eh59odErM`

**Assinatura do pedido**: Ed25519 (determinística) sobre os bytes canônicos do `payload`, em base64url sem padding.

payload canônico de `request.json`:
```
{"created_at":"2026-11-11T12:00:00Z","current_license_jti":null,"install_id":"2f6c0b1e-8f5a-4c3e-9a57-0d1c2b3a4f5e","install_pubkey":"8QWIrRVALV6jMNiNH2EePpM936OnU2ET0dc-MpNIHms","kind":"segark-edr-request","nonce":"AAECAwQFBgcICQoLDA0ODw","platform_version":"0.2.0","seats_in_use":42,"v":1}
```
- SHA-256 dos bytes canônicos: `8d4fc8f96001374d516338ea9b7081092871db4d2636ca7ba309526e8e5032be`
- `sig`: `bFhWaR5IbR7I63V3FWTgcRs-mM-wTJ8UVAC8uRLFaUlJ6eTyKsQqr2uqfZw1XhuPEOkce-QK7v2K1cVS3lm5CA`

Licença v2 (`typ` `segark-license+jwt`, kid `segark-test-license`) e credencial de manutenção (`typ` `segark-maintenance+jwt`, kid `segark-maint-test`) estão em `license-v2.jwt` e `maintenance.jwt`; as chaves públicas em `keys.json`. O pacote `bundle.json` junta ambas.
