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
| **Excluir** | `QuarantineDelete` (app `AV`) | Só se a empresa exigir (abaixo) |
| **Coletar amostra** | `UploadSafestoreFile` (app `CORE`), com `authorizeExport=true` e justificativa | Não |

Restaurar e excluir pedem a aprovação de um segundo administrador, independente de quem pediu, só quando a
empresa liga "Exigir aprovação de um segundo administrador" (Políticas › Configurações,
`policy_settings.require_second_approval`, desligado por padrão desde 30/11/2026, decisão do dono: prática de
mercado, o papel decide). O assinador lê a mesma configuração e recusa sem aprovação quando ela está ligada.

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
- `pending_action`.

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
- **Restaurar e liberar o hash:** são passos separados. Sem a liberação na reputação, um falso positivo restaurado
  volta à quarentena na abertura seguinte.
