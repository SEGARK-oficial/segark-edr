# Políticas de controle: dispositivos, firewall e criptografia de disco

Estado: em implementação (dez/2026). Este documento é o **contrato interno** entre o assinador, o backend e a
console para as três políticas novas do agente. O formato no fio é o do agente (repositório
`segark-edr-agent`): `docs/contratos/controle-dispositivos.md`, `docs/contratos/firewall-politica.md`,
`docs/contratos/criptografia-disco.md` e `docs/CONTRATO_BACKEND_v1.md` §19 e §26. Em divergência, vale o agente.

## 1. Tipos de política e chunks

| Tipo de política (`policy.type`) | Chunk assinado (`ChunkKind`) | Plataformas | Versões do esquema |
|---|---|---|---|
| `device_control` | `device_control` | Windows e Linux | v1; v2 só para quem anuncia `deviceControlPolicyVersions` contendo `2` em `<capabilities>` (hoje só Windows) |
| `firewall` | `firewall_rules` | Windows e Linux | v1 |
| `disk_encryption` | `disk_encryption` | Windows (BitLocker) e Linux (postura LUKS) | v1; v2 só para quem anuncia `diskEncryptionPolicyVersions` contendo `2` em `<policy>` |

- Ordem de assinatura dos chunks (enum do agente, nunca reordenar): `… behavior, device_control, firewall_rules,
  disk_encryption`. O assinador ordena pela declaração do enum vendorizado.
- **Rebaixamento por capacidade** (precedente: `behaviorPolicyVersions` em `compiler.py`): agente sem a v2 recebe a
  v1. No `device_control` a v1 é congelada (campo v2 recusa o chunk inteiro). O rebaixamento remove as exceções
  `serial_pattern`/`usb_class`/`bt_address`/`expires_at`, as categorias v2 e `portable_read_only_fallback`/
  `messages`. Remover exceção pode deixar a política **mais restritiva** nesses agentes: a API de impacto e a
  console avisam ("N dispositivos recebem a versão reduzida").
- A plataforma **só envia** os três chunks depois que o assinador vendorizado os conhece (release do assinador
  antes; ver §6).

## 2. Campos compostos dos formulários (metadados de `GET /policy-types`)

Os formulários são gerados pelos metadados (`types.py` `_sections()`). Campos escalares usam os tipos existentes.
Tipos compostos novos:

| `type` do campo | Valor (JSON) | Widget na console |
|---|---|---|
| `device_exceptions` | lista de `{id, vid?, pid?, serial?, serial_pattern?, usb_class?:{class,subclass?,protocol?}, bt_address?, instance_id?, categories?:[…], access:"allow"\|"read_only"\|"block", expires_at?, label?}` | tabela no padrão `FimRules` |
| `device_category_defaults` | objeto `categoria → "allow"\|"read_only"\|"block"` (categorias conforme a versão; o modo de auditoria é o `mode` da política, não um valor por categoria) | grade categoria × ação |
| `firewall_rules_list` | lista de `{id, name?, direction:"in"\|"out", action:"allow"\|"block", protocol?, local_ports?:[…], remote_ports?:[…], remote_addresses?:[…], local_addresses?:[…], program?, profiles?:[…], enabled?}` | tabela no padrão `IsolationRules` |
| `localized_messages` | objeto `idioma → texto` (`pt-BR`, `en`, `es`) | três campos de texto |

Metadados dos campos compostos:

- `device_category_defaults` e `device_exceptions` trazem `categories: [{value, label, v2, read_only}]`: `v2` = a
  categoria só existe na v2 do chunk; `read_only` = a categoria aceita `read_only`. `device_exceptions` traz também
  `v2_fields` (os campos que o rebaixamento remove).
- `localized_messages` traz `languages: [{value, label}]`.
- Os textos livres `message` (`device_control` v1 e `disk_encryption` v2) **não** aparecem no formulário: a console
  não tem tipo de campo de texto longo. Ficam editáveis pela API (`PUT` da versão) e com o valor recomendado. No
  `device_control`, o formulário edita `messages` (por idioma); sem `message`, o agente v1 recebe o texto `pt-BR`.

Os nomes exatos dos campos de cada chunk são os do contrato do agente. O backend valida com o espelho Pydantic e o
assinador revalida com o parser do agente.

## 3. Status por dispositivo (`device.status_snapshot`)

O gateway converte os elementos do `computerStatus` em chaves do snapshot. **Regra única de conversão:**

- nome da chave = nome do elemento (`deviceControl`, `firewallPolicy`, `diskEncryption`);
- atributos mantêm o nome do XML (camelCase);
- `"true"`/`"false"` viram booleano; inteiros viram número; o resto fica texto; atributo desconhecido é mantido;
- **identificadores ficam texto** mesmo quando só têm dígitos: `rev`, `id`, `rule`, `mount`, `recoveryKeyIds`,
  `unsupportedRules` e `conflicts` (lista de ids de regra);
- filhos viram listas: `<hit>` → `hits: [{rule, packets}]`; `<volume>` → `volumes: [{…atributos do volume…}]`, até
  64 cada; acima disso a lista para em 64 e `hitsTruncated`/`volumesTruncated` = `true`;
- `recoveryKeyIds` acima de 4096 caracteres é descartado inteiro (nunca uma lista cortada: a plataforma marcaria
  senhas válidas como substituídas, §5).

Exemplos:

```json
"deviceControl": {"rev": "r9", "mode": "enforce", "running": true, "blocked": 2, "readOnly": 1, "errors": 0,
                  "layer": "pnp", "policyVersion": 2, "stale": false, "updatedAt": 1765188000}
"deviceControl": {"platform": "linux", "rev": "r9", "mode": "audit", "devices": 4, "enforced": 0}
"firewallPolicy": {"state": "applied", "mode": "audit", "rev": "r7", "applied": 12, "unsupported": 1,
                   "conflicts": "0", "wouldBlock": 43, "hits": [{"rule": "default:out", "packets": 40}]}
"diskEncryption": {"rev": "r3", "mode": "enforce", "tpm": "ready", "managedBy": "none", "state": "protected",
                   "volumes": [{"id": "{guid}", "mount": "C:", "kind": "os", "protection": "on",
                                "conversion": "fully_encrypted", "percent": 100, "recoveryKeyIds": "{p1},{p2}",
                                "escrowed": true}]}
```

Na console, a aba **"Controles do host"** do dispositivo mostra as três seções quando a chave existe no snapshot.
Sem a chave = "não relatado". Com `stale: true` ou `tamper` = alerta visual. A aba aparece para o papel `viewer` ou
acima. Cada seção mostra primeiro o que decide (os periféricos vistos no host, as regras com mais pacotes, os volumes)
e guarda revisão, esquema, camada e contadores em "Detalhes técnicos". A visão geral do dispositivo tem a linha
"Proteção do host" com os três estados.

### 3.1 Visões da frota (10/12/2026)

A política continua no sistema de políticas (mesma ordem, versões, aprovação e assinatura); o que os hosts relatam
tem área própria no menu **Proteção** (a criptografia com o painel da frota e a busca da senha de recuperação; o USB
com a exceção criada a partir do dispositivo visto):

- **USB e periféricos** (`/device-control`, `analyst`+): `GET /api/device-control/devices` (inventário agregado por
  identidade `usb:<vid>:<pid>:<serial>` ou `inst:<instance_id>`, janela de 1 a 31 dias) e `GET
  /api/device-control/events` (os dois feeds normalizados, cursor). "Definir acesso" (`admin`) escreve a exceção na
  política `device_control` escolhida (a em vigor no host que viu o periférico vem primeiro) como **nova versão
  publicada** pelo caminho normal: com a aprovação de dois administradores ligada, a versão espera o segundo. Se a
  política tiver rascunho não publicado ou versão aguardando aprovação, a console recusa (publicaria junto). Uma
  exceção com a mesma identidade é atualizada, não duplicada (`web/src/pages/deviceControl/exceptionFor.ts`).
  Conferido em 10/12/2026 com o código do agente (não há captura real gravada; o teste de ponta a ponta pelo gateway
  usa o formato de `27_device_control/events.rs`, `uploader.rs` e `usb_control.rs`):
  - no Windows, `connected` é a chegada, emitida junto com a decisão no mesmo segundo: não conta como liberado nem
    vira `last_result` (o evento aparece com `result` vazio, "Conectado" na console); no Linux, `connected` só sai
    quando o dispositivo foi permitido e conta como liberado;
  - `would_*` em imposição que falhou (Windows `device_layer` em `failed|owned_full|protected_uplink|unsupported` ou
    `device_mode=enforce`; Linux `reason` não vazio) é `not_enforced` ("Não imposto"), não auditoria; os eventos trazem
    `layer` e `reason`;
  - o horário de um evento Linux é o `event_ts` do agente (o `observed_at` é o do envio);
  - `security_policy_events` sem `eid` (controle de dispositivos e criptografia do Windows) tem chave natural
    `journal|<win_subject>|<journal_seq>|<timestamp>` no gateway: o reenvio de um lote não duplica;
  - Bluetooth do Windows (`BTHENUM\…`) tem chave `bt:` (o VID do Bluetooth SIG colidia com o VID USB).
  Fora do escopo: tipar `device_devnode`/`device_bus`/`device_description` (o `write_denied` de um volume sem
  identidade USB ainda não entra no inventário).
- **Criptografia** (`/encryption`, `viewer`+; senhas `responder`+): `GET /api/disk-encryption/devices` com o resumo
  da frota calculado com os mesmos predicados do filtro `state` (o total clicável abre a lista com o mesmo número), a
  busca da senha pela ID da chave em todos os dispositivos (revelação `admin`, MFA e motivo, como no dispositivo) e o
  link para a auditoria `device.recovery_key.reveal`.

## 4. Eventos e alertas

- **Feeds:**
  - Windows: `security_policy_events`, com coluna `module` = `device_control` | `disk_encryption`.
  - Linux: feed `device_control`, com `event_type`, `vendor_id`, …, `seq`, `producer`; chave natural
    `producer` + `seq`.
  - Os dois ficam pesquisáveis no data lake com as colunas tipadas `device_*` e `disk_*`.
- **Fonte do alerta:** `policy`. O `ck_alert_source` é ampliado na migração do backend.
- **Categorias:** `device_control`, `disk_encryption`, `firewall`.

| Evento | Severidade | Alerta? |
|---|---|---|
| `disk_encryption`: `decryption_started`, `protection_disabled`, `protector_removed_externally` | high | sim |
| `disk_encryption`: `unknown_recovery_password` | critical | sim |
| `disk_encryption`: `escrow_missing_on_platform` | medium | sim |
| `disk_encryption`: `encryption_blocked_by_boot_config` (a BCD acha o Windows por `locate` ou não foi lida: o agente não arma o volume do sistema; correção `bcdboot` no `detail`) | medium | sim |
| `device_control`: `access_requested` (pedido de liberação do usuário) | medium | sim (acionável) |
| `device_control`: `blocked`, `write_denied` | low | sim, com deduplicação por dispositivo + instância + rev em janela de 1 h |
| `would_*`, `connected`, `allowed_by_exception`, demais | — | só data lake |
| `firewall` (status): `state=error`, `stale`, `conflicts>0` | medium | alerta `platform` / saúde do dispositivo (não há feed de firewall na v1) |

- **Identificadores:** `alert.policy_id` = `<módulo>.<evento>` (por exemplo `device_control.blocked`,
  `disk_encryption.unknown_recovery_password`, `firewall.conflicts`). A deduplicação dos `low` usa o `external_id`
  `<policy_id>:<instância>:<rev>:<hora>`. O alerta de firewall nasce só na **transição** para o problema (o mesmo
  problema nos status seguintes não repete).
- **Linux:** as colunas do feed `device_control` (`vendor_id`, `product_id`, `serial`, `instance_id`, `name`,
  `exception_id`, `layer`, `policy_rev`, `category`) entram no alerta com os nomes `device_*` do Windows.

- **Ao abrir casos:** o `access_requested` e os `low` de controle de dispositivo nunca abrem caso automático
  (`NEVER_OPENS`). Os `high`/`critical` de criptografia seguem a correlação normal.
- **Detalhe do alerta:** `alert.details = {module, event}` na lista, no detalhe e na prévia dos alertas:
  `details.module` é o módulo e `details.event` traz as colunas do evento como vieram (cada valor até 512
  caracteres). Nos demais alertas, `details` é `null`. A console mostra o card `PolicyEventCard` com os campos conhecidos quando presentes:
  - `device_name`, `device_vid`/`device_pid`/`device_serial`, `category`, `action`, `user`, `process`, `file`, `count`;
  - `volume_id`/`mount`, `protector_id`, `reason`, `rev`.

## 5. Guarda das senhas de recuperação (BitLocker)

**Agente → gateway** (contrato do agente §26):

- `POST /devices/{id}/recovery-keys`, corpo `{volume_id, mount_point, protector_id, kind:
  "bitlocker_numerical_password", secret, created_at}` (teto 4 KiB): upsert idempotente por (dispositivo, volume,
  `protector_id`). A resposta 200 sai só depois do commit e ecoa `{"protector_id": "…"}` como veio.
  `Cache-Control: no-store`. O corpo nunca vai ao log, à auditoria nem à mensagem de erro (os erros 400 citam só o
  nome do campo). Uma guarda nova é auditada (`device.recovery_key.escrow`, sem o segredo).
- `GET /devices/{id}/recovery-keys/ids` → `{"protector_ids": [...]}`: **todos** os protetores guardados do
  dispositivo (ativos, revelados e substituídos), até 1024, como pede o contrato do agente §26.2 (o agente só
  reenvia o que falta; nunca apaga).
- `X-Device-Id`/`X-Tenant-Id`, quando vêm, têm de bater com a credencial (400/403).

**Armazenamento** (migração 0072, `openedr/recovery_keys.py`):

- Criptografia de envelope por tenant:
  - tabela `tenant_data_key`: DEK do tenant (32 bytes) cifrada pela KEK da instalação, `OPENEDR_RECOVERY_KEK` (32
    bytes base64, gerada por `openedr gen-secrets`; gateway e API), com `kek_id` (começo do SHA-256 da KEK);
    provedor de KMS plugável depois;
  - tabela `recovery_key`: device, volume_id, mount, protector_id (minúsculo), `key_id` (os 8 primeiros
    hexadecimais, maiúsculos), created_at, state `active|superseded|revealed`, ciphertext, nonce, `dek_id`,
    revealed_at, revealed_by. AES-256-GCM com AAD = tenant, dispositivo, volume e protetor.
- Sem a KEK configurada (ou com outra KEK que não abre as DEKs), o gateway responde 503
  `recovery_keys_unavailable` + `Retry-After` ao POST. O agente re-tenta; ele nunca cifra sem guarda confirmada.
- Um protetor ausente do `recoveryKeyIds` de um volume do status vira `superseded`; se voltar (ou for reenviado),
  volta a `active` (ou `revealed`). Só os volumes que o status traz, e só com o atributo presente. Nada é apagado
  pela plataforma; a purga do dispositivo excluído leva as senhas junto (como os demais dados dele).

**Console → API** (`openedr/api/routes_recovery_keys.py`):

- `GET /api/devices/{id}/recovery-keys[?key_id=]` → lista JSON sem envelope `[{id, volume_id, mount, protector_id,
  key_id, created_at, escrowed_at, state, superseded_at, revealed_at, revealed_by: {id, username} | null}]`, **sem
  segredo**, `Cache-Control: no-store`. Papel `responder` ou acima. `key_id` aceita a ID de 8 caracteres da tela
  de recuperação do Windows (com ou sem chaves e hífens).
- `GET /api/recovery-keys?key_id=` (responder): a mesma busca no tenant inteiro, com `device_id` e
  `device_hostname` em cada item.
- `POST /api/devices/{id}/recovery-keys/{key_id}/reveal` (`key_id` = o `id` da lista), corpo `{reason, code}` →
  `{recovery_password, rotation_action_id}` e `Cache-Control: no-store`. Exige:
  - papel `admin`;
  - conta com MFA (403 `mfa_required`) e `code` TOTP novo (403 `mfa_invalid`; mesmo passo das fichas de manutenção,
    com anti-replay); com o passo bloqueado por falhas, 429 `too_many_attempts` + `Retry-After`;
  - `reason` de 8 a 500 caracteres;
  - chave desconhecida ou de outro dispositivo: 404; sem a KEK: 503 (antes de gastar o código).

  Grava auditoria (`device.recovery_key.reveal`: dispositivo, volume, protetor, `key_id`, motivo, ação de rotação;
  nunca o segredo) e marca `revealed`. Com `recovery.rotate_after_use` (padrão) num dispositivo **Windows ativo**,
  enfileira a ação assinada `RotateRecoveryKey {volumeId}` pelo caminho normal das ações (catálogo, plataforma,
  aprovação; vai ao assinador como qualquer outra). `rotation_action_id` é o id dela ou `null`.
- Dispositivo excluído: lista e revelação valem dentro da janela de retenção (sem rotação).
- Ações novas no catálogo (`CORE`, papel `responder`, sem segundo operador, **só Windows**: 400 `windows_only` nos
  demais): `RotateRecoveryKey {volumeId?, reason?}`, `ResumeProtection {volumeId?, reason?}` e
  `ResetStartupPin {volumeId, reason?}`; `volumeId` token `[A-Za-z0-9{}:_-]` de 1 a 64, `reason` de 1 a 32.
- A console usa `SecretReveal` + `actionReason` e mostra o segredo uma vez, com aviso de rotação.

## 6. Ordem de entrega

1. Assinador: vendorizar o `17_sensor_wire` do agente (`device_control`, `firewall_rules`, `disk_encryption`,
   `policy`), estender `SUPPORTED_KINDS`, `validate_content` e as ações `RotateRecoveryKey`, `ResumeProtection` e
   `ResetStartupPin`. Release da imagem do assinador.
2. Backend: tipos, migração, compilador com rebaixamento, status, alertas, guarda de chaves.
3. Console: editores, aba "Controles do host", cards de alerta, revelação.
4. Release do OpenEDR → snapshot para o `segark-edr`.

## 7. Desvios do contrato original (07/12/2026, backend)

Registrados aqui porque o código os segue:

1. **Nomes do agente:** exceção de dispositivo com `label` (não `note`); regra de firewall com `name` (não `note`) e
   os campos `local_addresses`, `profiles`, `enabled`; volume com `escrowed` (não `escrowConfirmed`).
2. **Sem `audit` por categoria:** o `device_category_defaults` aceita só `allow`, `read_only` e `block`; o modo de
   auditoria é o `mode` da política.
3. **Lista de ids da guarda** devolve todos os protetores (ativos, revelados e substituídos), não só os ativos:
   é o que o agente pede (§26.2) e ele nunca apaga pelo que falta.
4. **Rebaixamento:** `reduced_version_devices` na lista de políticas e `devices.device_control_v1`/
   `devices.disk_encryption_v1` no impacto contam só os dispositivos que **perdem** algo com a v1 (um campo ou
   uma exceção v2 em uso), não todos os que não anunciam a v2.
5. **Textos `message`** fora do formulário (§2).
6. **Status:** identificadores ficam texto; listas de filhos limitadas a 64 (§3).
7. **Busca no tenant** pela ID da chave (`GET /api/recovery-keys?key_id=`) e `rotation_action_id` na resposta da
   revelação: aditivos.
8. **Não feito nesta entrega:** as visões de caça (hunting SQL) não ganharam `ev_device_control` nem as colunas
   novas de `ev_secpolicy`; as linhas antigas de `ev_secpolicy` ficam com as colunas novas vazias (sem backfill).
