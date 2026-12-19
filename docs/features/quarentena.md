# Quarentena: o arquivo da detecção e a consulta da frota

## O que o agente faz com um arquivo detectado

O antimalware do agente Linux **não apaga** o arquivo detectado. Ele o coloca em quarentena:

- cifra o conteúdo (AES-256-GCM) num cofre do host (`/var/lib/sensor-spl/quarantine`);
- remove o original do lugar (`unlink`) e manda um `av_events kind=clean result=quarantined` com o `quarantine_id`.

Para quem olha o disco, isso parece exclusão. No modo bloqueio, qualquer abertura dispara a varredura, inclusive uma
leitura como `cat` (contrato do agente §7.1). O desenho completo está no ADR do agente
`docs/ADR_QUARENTENA_E_EVIDENCIA.md`, no `segark-edr-agent`.

## No console

### Cartão "Arquivo em quarentena"

Aparece na detecção de antimalware (`av_events kind=clean`) e mostra:

- a situação do arquivo: no cofre, restaurado (com a data e o motivo: uma ação ou a revarredura do agente) ou
  excluído do cofre;
- o caminho original, o SHA-256 e o ID no cofre.

Enquanto o arquivo está no cofre, um `responder` pode:

| Ação | O que é | Segundo operador |
|---|---|---|
| **Restaurar** | `QuarantineRestore` (app `AV`) | Só se a empresa exigir (abaixo) |
| **Restaurar e permitir** | Permissão do SHA-256 na Reputação e na política assinada (abaixo); nenhuma ação vai ao agente | Só se a empresa exigir (abaixo) |
| **Excluir** | `QuarantineDelete` (app `AV`) | Só se a empresa exigir (abaixo) |
| **Coletar amostra** | `UploadSafestoreFile` (app `CORE`), com `authorizeExport=true` e justificativa | Não |

Restaurar e excluir pedem a aprovação de um segundo administrador, independente de quem pediu, só quando a
empresa liga "Exigir aprovação de um segundo administrador" (Políticas › Configurações,
`policy_settings.require_second_approval`, desligado por padrão desde 30/11/2026, decisão do dono: prática de
mercado, o papel decide). O assinador lê a mesma configuração e recusa sem aprovação quando ela está ligada.

### Restaurar e permitir (falso positivo)

Restaurar sozinho não cria exceção: no modo bloqueio, o arquivo restaurado volta à quarentena na abertura seguinte. O
diálogo de **Restaurar** tem a opção **Restaurar e permitir este arquivo**, que mostra o SHA-256 e pede:

- **onde vale:** só este dispositivo, o grupo estático do dispositivo (`device.group_name`) ou toda a organização (esta só para administrador: o responder permite no dispositivo ou no grupo);
- **validade:** sem prazo (padrão) ou 7, 30, 90 dias ou 1 ano;
- o **motivo** (4 a 256 caracteres), que vai para a auditoria e vira o comentário da permissão.

O que acontece:

1. O SHA-256 entra na **lista de permissão da Reputação** (nota 100, nome = nome do arquivo) com o escopo, a validade
   e a origem (`quarantine_id`, dispositivo). Uma entrada só para o hash, como qualquer outra da página.
2. O compilador junta o hash à `allowlists.sha256_allow` da política de exclusões efetiva de **cada dispositivo do
   escopo**, seja qual for a política de exclusões que vence nele (a política guardada não muda), e o tira da
   `av_blocklist` desses dispositivos. A política assinada vale com a consulta de reputação na nuvem ligada ou não, e
   o `sha256_allow` vence assinaturas, ML, reputação e lista de bloqueio no agente Linux.
3. **Nenhum `QuarantineRestore` é enviado.** O agente Linux revarre o cofre a cada 30 s e, quando a lista de
   permissões muda, devolve ao lugar o que ela passou a permitir (evento `restore`, gatilho `rescan_allowlist`; agente
   `crates/linux/02_fanotify_on_access/response_actions.rs`, `rescan`). Assim o arquivo nunca volta antes da
   política que o permite (sem a corrida restaurar → abrir → requarentenar). A linha mostra "Permitido … o agente
   devolve o arquivo ao receber a política" até o evento chegar; depois, "Restaurado pela revarredura do agente,
   depois que o arquivo foi permitido".

Regras:

- **Papel e quatro olhos da restauração:** `responder`. Com "Exigir aprovação de um segundo administrador" ligado, a
  permissão nasce `pending_approval` e só vale quando outro administrador, independente de quem pediu, a aprova na
  página Reputação (a mesma regra de uma entrada de permissão ou de uma política com `sha256_allow`).
- **Recusas (409):** `no_sha256` (o agente não informou o hash; dá para restaurar, não para permitir),
  `already_allowed` (o hash já tem entrada viva de permissão), `hash_blocked` (está na lista de bloqueio),
  `invalid_state` (uma restauração ou exclusão do arquivo já está em andamento), `invalid_scope` (dispositivo sem grupo
  estático) e `allow_unsupported`: **agente Windows** (ele recebe `allowlists`, mas só aplica `sha256_allow` aos
  alertas do ML de PE, não às varreduras nem à quarentena: o arquivo voltaria à quarentena) ou agente que não anuncia
  o chunk `allowlists`. Para esses, use só Restaurar.
- **Onde aparece e como desfazer:** na página **Reputação**, lista de permissão ("Da quarentena · na política
  assinada · <escopo>"; o link "Ver na Reputação" filtra pelo hash) e em `hash_allows` da política efetiva do
  dispositivo. Remover a entrada na Reputação (ou a validade vencer: a manutenção da API a remove em até 30 s) tira o
  hash das políticas e recompila os dispositivos; o arquivo já restaurado fica no disco e volta a ser detectado no
  próximo acesso. Estender a validade de uma permissão aprovada exige remover e criar de novo.
- **Grupos:** renomear o grupo leva o escopo junto; excluir um grupo com permissões vivas é recusado (409
  `group_in_use`).
- **Auditoria:** `quarantine.allow` (alvo `hash_list_entry`) com `sha256`, `scope`, `scope_target`, `expires_at`,
  `quarantine_id`, dispositivo, caminho, ameaça, motivo, estado e quantos dispositivos mudaram; o resto da vida da
  entrada é `reputation.hash_approve|hash_update|hash_remove|hash_expire`.

Sobre a coleta da amostra:

- o arquivo chega a "Arquivos coletados" do dispositivo;
- só funciona com o cofre de exportação (`safestore`) configurado no `agentd.json`, que vem desligado; sem ele, o
  agente recusa a ação como indisponível;
- é malware: o analista deve abri-lo só em ambiente isolado.

Se o agente não conseguiu pôr o arquivo em quarentena (`succeeded=false`), o cartão diz que o arquivo continua no
disco e o motivo (`too_large`, `container_refused`, `content_changed`, `file_changed`).

### Página "Quarentena" (`/quarantine`)

Para `analyst` ou acima. Lista os arquivos da frota que passaram pelo cofre no período, com:

- situação e data;
- ameaça, com link para a detecção;
- caminho e SHA-256;
- dispositivo e data da quarentena;
- as mesmas ações do cartão.

Os filtros ficam na URL:

| Parâmetro | Valores |
|---|---|
| `state` | `in_vault`, `restored` ou `deleted` |
| `q` | busca no caminho, na ameaça, no SHA-256, no ID e no host |
| `device_id` | um dispositivo |
| `days` | 7, 30, 90 (padrão) ou 365 |

## API

`GET /api/quarantine` (analyst) aceita `days`, `state`, `q`, `device_id`, `quarantine_id`, `limit` e `offset`.

A resposta traz `items`, `total`, `counts` por estado, `window_days` e `truncated`. Cada item tem:

- `device_id`, `hostname`, `quarantine_id`;
- `state`, `state_at`, `restored_by`;
- `threat_name`, `threat_type`, `path`, `sha256`, `trigger`;
- `quarantined_at`, `event_id`, `alert_id`;
- `pending_action`;
- `allow`: a permissão viva ("Restaurar e permitir") do SHA-256 que cobre o dispositivo, `{id, state, scope,
  scope_target, expires_at}`, ou `null`.

`POST /api/devices/{id}/quarantine/{quarantine_id}/allow` (responder; `scope: "tenant"` exige admin, 403 `forbidden`) com `{scope: "device"|"group"|"tenant",
expires_at?, reason}` cria a permissão (201, a entrada da Reputação com `devices_changed` e `approval_required`).

O inventário é derivado, como o de `GET /api/devices/{id}/quarantine`, a partir de duas fontes:

- **eventos do agente:** o último `clean` ou `restore` bem-sucedido de cada (dispositivo, `quarantine_id`), com no
  máximo 5.000 por resposta, os mais recentes;
- **ações da plataforma:** `QuarantineRestore` e `QuarantineDelete` que terminaram com sucesso.

## Limites conhecidos (dependem do agente; propostos no ADR)

- **Metadados do arquivo:** dono, permissões, datas, tamanho e rótulo SELinux ficam no objeto do cofre e não chegam
  à plataforma, porque `av_events` só leva caminho, hash e ameaça. O cartão diz isso e aponta a coleta da amostra ou
  o `sensor-quarantine show` no host.
- **Descarte automático do cofre:** acima de 1 GiB ou 5.000 objetos, e também a restauração ou exclusão pela
  ferramenta local, não geram evento. A plataforma pode mostrar como "no cofre" um objeto que já não existe.
- **Amostra:** é entregue como veio; a proposta é um ZIP com senha (`infected`), como fazem os EDRs de mercado.
- **Restaurar sem permitir:** um falso positivo restaurado só com **Restaurar** volta à quarentena na abertura
  seguinte; para isso existe **Restaurar e permitir** (acima), que ainda não vale para o agente Windows.
