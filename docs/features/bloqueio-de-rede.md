# Bloqueio de rede por IOC

Estado: em implementação (dez/2026). Contrato interno entre o assinador, o backend e a console. O formato no fio é o
do agente (repositório `segark-edr-agent`, `docs/contratos/bloqueio-rede.md`, PRs #236 Linux, #237 Windows e #238
eBPF). Em divergência, vale o agente.

## 1. Tipo de política e chunk

| Tipo de política (`policy.type`) | Chunk assinado (`ChunkKind`) | Plataformas | Versão |
|---|---|---|---|
| `network_block` ("Bloqueio de rede") | `network_block` | Windows e Linux | v1 |

- Ordem de assinatura: depois de `… firewall_rules, disk_encryption` no enum do agente; só `app_control` (fase 3A) vem depois. O
  assinador ordena pela declaração do enum vendorizado (`signer/vendor`, agente em `b3d3f12`) e revalida o conteúdo
  com `NetworkBlockPolicy::parse`.
- **Só vai a quem anuncia** `network_block` em `chunkKinds` (`compiler.SUPPORTED_KINDS` + `announced_kinds`). Um tipo
  desconhecido invalida o manifesto **inteiro** de um agente antigo. O agente Windows só o anuncia quando o valida
  (`WINDOWS_CHUNK_KINDS`, PR #237).
- **Padrão: desligado.** A base nasce com `mode=off`, sem entradas, e com os bloqueios por detecção desligados
  (`dynamic.mode=off`). Prevenção de rede é decisão explícita: comece pela auditoria num grupo piloto, e com os
  bloqueios dinâmicos em auditoria antes de impor. Desligado, o chunk vai mesmo assim (`mode=off`) a quem anuncia: a
  ausência do chunk depois de uma política ligada seria tratada pelo vigia do agente como regressão.
- Migração `0074`: só amplia o check do tipo. As bases nascem sob demanda (`policy.base.ensure_base_policies`).

### 1.1 Esquema (espelho estrito em `backend/openedr/policy/network_block.py`)

`{"v":1,"mode":"off|audit|enforce","entries":[…],"never_block":[ip/cidr],"dynamic":{…}}`. As regras são as do agente,
uma a uma (os vetores de `network_block_tests.rs` estão em `backend/tests/test_network_block.py`):

- entrada com exatamente um entre `address` e `domain`; `id` `[A-Za-z0-9._:-]{1,64}`, único;
- `address`: IP ou CIDR de rede (bits de host zerados), no máximo `/8` (IPv4) ou `/16` (IPv6), sem tocar
  `RESERVED_NETS` (0/8, 127/8, 169.254/16, 224/4, 240/4, `::`, `::1`, `fe80::/10`, `ff00::/8`); IPv4 mapeado vira
  IPv4; `direction` `in|out|both`;
- `domain`: minúsculas, LDH, 2+ rótulos, IDN em punycode, sem ponto final; `include_subdomains`; `direction` só
  `out`;
- `expires_at` (epoch em segundos, até o ano 2200), `reason` (1 a 128 caracteres sem controle);
- até 4096 endereços, 1024 domínios, 256 `never_block`; `dynamic`: 60 ≤ `default_ttl_secs` ≤ `max_ttl_secs` ≤ 30 dias,
  `max_entries` 1–4096, `max_per_minute` 1–600; chunk até 512 KiB.

### 1.2 Lista opcional "Bloquear resolvedores DoH públicos"

O campo `entries` (`network_block_entries`) traz `presets`: a lista `public_doh` acrescenta, só na saída, os endereços
dos resolvedores públicos de DNS cifrado (DoH/DoT) da Cloudflare (padrão e "for Families"), Google, Quad9 (com e sem
filtro), AdGuard (padrão, família e sem filtro) e OpenDNS (padrão e FamilyShield, só IPv4). Conferidos nas páginas
oficiais em 12/12/2026 (fontes citadas em `network_block.py`). Ficam de fora o NextDNS (não publica endereços fixos)
e os nomes de host do DoH (vários servem por IPs de CDN compartilhados).

**Cuidado:** a lista corta também o DNS comum (porta 53) desses resolvedores. Host, VPN, roteador ou aplicação que os
use de propósito perde a resolução de nomes. Confira o DNS configurado no parque e comece em auditoria.

O bloqueio por endereço não impede um navegador de usar DoH por um resolvedor fora da lista. Sinalizar aos navegadores
que a rede tem DNS próprio é configuração do resolvedor da empresa (e das políticas do navegador), não do agente:
`network_block` bloqueia tráfego para IPs, não responde consultas DNS.

## 2. Status (`<networkBlock>` → `status_snapshot.networkBlock`)

`status_xml.parse_network_block` guarda só o reconhecido (atributo desconhecido sai):

| Chave | Valor |
|---|---|
| `state` | `applied`, `off`, `error`, `pending`, `stale`, `unavailable`; outro texto vira `unknown` |
| `mode`, `dynamicMode` | `off`, `audit`, `enforce` (outro valor sai) |
| `rev` | identificador (até 128) |
| `addresses`, `domains`, `expired`, `overridden`, `dynamic`, `resolved`, `reimposed`, `filters`, `audited` (Windows), `blocked{Policy,Dynamic,Domain}` (`enforce`), `wouldBlock{Policy,Dynamic,Domain}` (`audit`), `countersSince`, `updatedAt` | inteiros não negativos |
| `overriddenEntries` | lista de ids (até 32) |
| `refused` | objeto `motivo → contagem` (até 16) |
| `consoleActions` | lista com `block` e/ou `unblock` |
| `lastError` | texto sem controle, até 512 |
| `recent` | até 16 `{ip, origin: dynamic\|domain\|console\|other, source?, expiresAt?, detection?}`; IP inválido sai; `recentTruncated: true` quando o agente mandou mais |

Saúde (`device_health.network_block_check`, com o gêmeo SQL em `control_warning_expr`): `state=error` ou `lastError`
= aviso `network_block_error`; `stale` = aviso `network_block_stale`; ausente, `unavailable`, `off` ou modo `off` não
contam. A console mostra o bloco no detalhe do host, com os bloqueios recentes.

Alerta da plataforma (`alerts.network_block_status_alerts`, como o do firewall): quando o host **entra** em
`network_block.error` (`state=error` ou `lastError`) ou `network_block.stale`, um alerta `platform` medium, categoria
`network_block`, com `{state, mode, dynamicMode, rev, lastError, updatedAt}` em `details.event`; o mesmo problema nos
status seguintes não repete; desligado ou indisponível não alerta.

## 3. Ação da console `NetworkBlock`

Envelope assinado de ação remota, `appId` `ISOLATION`, `kind` `NetworkBlock`, payload estrito
`{"op":"block"|"unblock","ips":[1..32 IPs de host],"ttlSecs"?:60..2592000,"reason"?:≤128}`:

- `ttlSecs` só no `block` (ausente = 24 h no agente); IPs sem CIDR, sem zona, sem repetição (IPv4 mapeado conta como
  o mesmo host); no `block`, nunca loopback, multicast, link-local, 0.0.0.0/8 ou 240.0.0.0/4 (o `never_blockable` do agente);
- `reason`: a plataforma copia o motivo da ação (controles viram espaço, até 128 caracteres);
- papel `responder` (o mesmo do isolamento do host), sem segundo operador, motivo obrigatório, auditoria
  `action.create` com `op`, `ips` e `ttl_secs`;
- só a um host cujo `<networkBlock>` anuncia a operação em `consoleActions` e com a política ligada (`audit` ou
  `enforce`, estado diferente de `off`/`unavailable`); senão `409 network_block_unavailable`. Não depende do modo
  dinâmico (é decisão do operador);
- o assinador valida o payload com o `NetworkBlockAction` do agente e o `validate()` dele (`signer/src/actions.rs` `validate_network_block`);
- resultado (`data`): `{op, mode, blocked, unblocked, renewed, refused:[{ip, reason}]}`, com `mode` o da política nas
  duas operações. Em `audit` o IP entra e só é contado: a console mostra "auditoria", nunca "bloqueado". No `unblock`
  a console lê só `unblocked` (os IPs que estavam em algum bloqueio temporário e deixaram de estar); vazio vira o aviso
  "nenhum dos IPs estava bloqueado", não um erro.

## 4. Alertas da resposta de rede

Os alertas `RESPONSE:<regra>` com `acao=block-remote-ip`, `isolate-host` ou `isolate-process-network` não matam
processo: o desfecho (`summary.response_outcome`) é `applied`, `refused`, `audit` ou `off`, nunca "nenhum processo
encerrado". O relatório guarda `remote_ip` (`ip_remoto=`) e `cgroup` (`cgroup=`) e o título diz o que foi (ou seria)
feito e o motivo da recusa.
