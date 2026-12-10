import type { ReactNode } from 'react';
import { Link } from 'react-router';
import {
  flag,
  num,
  section,
  when,
  type DeviceControlStatus,
  type DiskEncryptionStatus,
  type DiskVolume,
  type FirewallPolicyStatus,
} from '../../api/hostControls';
import type { Device } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { KnownFacts } from '../../components/KnownFacts';
import { Badge, Card, Mono, Time, type Tone } from '../../components/ui';
import { deviceOs } from '../../lib/deviceOs';
import { formatNumber } from '../../lib/format';
import { DEVICE_CATEGORY_LABEL } from '../policies/policyLabels';
import { HostPeripherals } from '../deviceControl/HostPeripherals';
import { RecoveryKeysCard } from './RecoveryKeysCard';

/**
 * "Controles do host" (docs/features/politicas-de-controle.md §3): what the agent reports about device control, the
 * host firewall and disk encryption, read from the device's last status. A section the agent did not report says so;
 * a stale or tampered service, a refused policy or a recovery password not yet kept by the platform is a warning.
 */

const MODE_LABEL: Record<string, string> = { off: 'Desligado', audit: 'Só auditoria', enforce: 'Imposição' };

const DC_LAYER_LABEL: Record<string, string> = {
  pnp: 'Plug and Play (desabilita o dispositivo)',
  minifilter: 'Minifiltro (por arquivo)',
};

const FW_STATE: Record<string, [string, Tone]> = {
  applied: ['Aplicada', 'success'],
  off: ['Desligada', 'neutral'],
  error: ['Com erro', 'danger'],
  pending: ['Ainda não sincronizada', 'pending'],
  stale: ['Desatualizada (vigia parada)', 'danger'],
  unavailable: ['Indisponível', 'warning'],
};

const DISK_STATE: Record<string, [string, Tone]> = {
  protected: ['Protegido', 'success'],
  pending: ['Em andamento', 'pending'],
  unprotected: ['Desprotegido', 'danger'],
  not_supported: ['Não suportado', 'neutral'],
};

const TPM_LABEL: Record<string, string> = {
  ready: 'Pronto',
  absent: 'Ausente',
  not_ready: 'Não pronto',
  disabled: 'Desabilitado',
};

const MANAGED_BY_LABEL: Record<string, string> = {
  none: 'Agente (sem MDM nem GPO)',
  mdm: 'MDM (o agente não escreve)',
  gpo: 'GPO (valores que o agente não escreveu)',
};

const VOLUME_KIND_LABEL: Record<string, string> = { os: 'Sistema', fixed: 'Dados (fixo)', removable: 'Removível' };
const PROTECTION_LABEL: Record<string, [string, Tone]> = {
  on: ['Ligada', 'success'],
  off: ['Desligada', 'danger'],
  suspended: ['Suspensa', 'warning'],
  unknown: ['Desconhecida', 'neutral'],
};
const CONVERSION_LABEL: Record<string, string> = {
  fully_encrypted: 'Cifrado',
  fully_decrypted: 'Não cifrado',
  encryption_in_progress: 'Cifrando',
  decryption_in_progress: 'Decifrando',
  encryption_paused: 'Cifragem pausada',
  decryption_paused: 'Decifragem pausada',
};

const ESCROW_VERIFY_LABEL: Record<string, string> = {
  never: 'Ainda não verificada',
  ok: 'Conferida com a plataforma',
  error: 'Falhou (o agente tenta de novo)',
  unsupported: 'Plataforma sem verificação',
};

function lbl(map: Record<string, string>, value: string | undefined): string | null {
  if (!value) return null;
  return map[value] ?? value;
}

function count(value: unknown): string | null {
  const n = num(value);
  return n === null ? null : formatNumber(n);
}

function yesNo(value: unknown): ReactNode {
  const b = flag(value);
  return b === null ? null : b ? 'Sim' : 'Não';
}

function categories(list: unknown): string | null {
  if (typeof list !== 'string' || !list) return null;
  // `removable_storage` or `removable_storage:read_only`
  return list
    .split(',')
    .filter(Boolean)
    .map((token) => {
      const [cat, level] = token.split(':');
      const name = DEVICE_CATEGORY_LABEL[cat] ?? cat;
      return level ? `${name} (${level})` : name;
    })
    .join('; ');
}

function updated(value: unknown): ReactNode {
  const at = when(value);
  return at === null ? null : <Time value={at} />;
}

/** The gateway keeps at most 64 children of an element (`hitsTruncated`, `volumesTruncated`). */
function Truncated({ value }: { value: unknown }) {
  if (flag(value) !== true) return null;
  return (
    <>
      {' '}
      <Badge tone="warning" title="O status trouxe mais itens do que a plataforma guarda (até 64)">
        lista truncada
      </Badge>
    </>
  );
}

/** What only matters when something goes wrong (revisions, schema, layers, raw counters): closed by default. */
function TechDetails({ children }: { children: ReactNode }) {
  return (
    <details className="details hc-tech">
      <summary>Detalhes técnicos</summary>
      {children}
    </details>
  );
}

function NotReported({ title, what }: { title: string; what: string }) {
  return (
    <Card title={title} actions={<Badge tone="neutral">Não relatado</Badge>}>
      <p className="muted">
        O agente não relatou {what}: a política não está atribuída, o agente ainda não tem esse módulo ou o status
        ainda não chegou.
      </p>
    </Card>
  );
}

function Warnings({ items }: { items: (ReactNode | null | false)[] }) {
  const shown = items.filter(Boolean);
  if (!shown.length) return null;
  return (
    <div className="state state-warning" role="alert">
      <ul className="host-ctl-warnings">
        {shown.map((w, i) => (
          <li key={i}>{w}</li>
        ))}
      </ul>
    </div>
  );
}

function tamperText(tamper: string | undefined): string {
  if (tamper === 'service_not_running') return 'o serviço do agente não está rodando';
  return tamper ?? '';
}

// ------------------------------------------------------------------ device control

export function DeviceControlSection({ status, seen }: { status: DeviceControlStatus | null; seen?: ReactNode }) {
  if (!status) return <NotReported title="USB e periféricos" what="o controle de dispositivos" />;
  const linux = status.platform === 'linux';
  const stale = flag(status.stale) === true;
  const running = flag(status.running);
  const conflicts = typeof status.conflicts === 'string' && num(status.conflicts) === null ? status.conflicts : count(status.conflicts);
  return (
    <Card
      title="USB e periféricos"
      actions={
        <span className="badge-row">
          {status.mode ? <Badge tone={status.mode === 'enforce' ? 'success' : 'info'}>{lbl(MODE_LABEL, status.mode)}</Badge> : null}
          {stale || status.tamper ? <Badge tone="danger">Adulteração ou serviço parado</Badge> : null}
        </span>
      }
    >
      <Warnings
        items={[
          (stale || status.tamper) && (
            <>
              <strong>Estado desatualizado</strong>
              {status.tamper ? `: ${tamperText(status.tamper)}` : ''}. O que está imposto pode não valer mais.
            </>
          ),
          !stale && running === false && !linux && 'O serviço de controle de dispositivos não está rodando.',
          status.state === 'unavailable' && 'O responder do agente não publicou o estado do controle de dispositivos.',
          status.policyError && (
            <>
              <strong>Política recusada pelo agente</strong> (a anterior continua): <Mono>{status.policyError}</Mono>
            </>
          ),
          status.lastError && (
            <>
              Último erro: <Mono>{status.lastError}</Mono>
            </>
          ),
        ]}
      />
      {categories(status.auditOnly) ? (
        <p className="small">
          <strong>Só reportado, sem bloqueio neste sistema:</strong> {categories(status.auditOnly)}.
        </p>
      ) : null}
      {seen}
      <TechDetails>
      <KnownFacts
        items={[
          ['Revisão da política', status.rev ? <Mono>{status.rev}</Mono> : null],
          ['Versão do esquema', count(status.policyVersion)],
          ['Serviço em execução', linux ? null : yesNo(status.running)],
          ['Camada de imposição', lbl(DC_LAYER_LABEL, status.layer)],
          ['Dispositivos vistos', count(status.devices)],
          ['Com restrição imposta', count(status.enforced)],
          ['Bloqueados', count(status.blocked)],
          ['Em somente leitura', count(status.readOnly)],
          ['Erros', count(status.errors)],
          ['Impostas pelo agente', categories(status.enforceable)],
          ['Conflitos (ex.: GPO)', conflicts && conflicts !== '0' ? conflicts : null],
          ['Atualizado em', updated(status.updatedAt)],
        ]}
      />
      </TechDetails>
    </Card>
  );
}

// ------------------------------------------------------------------ firewall

export function FirewallSection({ status }: { status: FirewallPolicyStatus | null }) {
  if (!status) return <NotReported title="Firewall" what="a política de firewall" />;
  const [stateText, stateTone] = status.state ? (FW_STATE[status.state] ?? [status.state, 'neutral']) : [null, 'neutral' as Tone];
  const stale = status.state === 'stale' || flag(status.stale) === true;
  const hasError = status.state === 'error' || flag(status.hasError) === true;
  const conflictCount = num(status.conflicts);
  const conflictText = conflictCount === null && typeof status.conflicts === 'string' && status.conflicts ? status.conflicts : null;
  const audit = status.mode === 'audit';
  const hits = [...(status.hits ?? [])]
    .filter((h) => h && typeof h.rule === 'string')
    .sort((a, b) => (num(b.packets) ?? 0) - (num(a.packets) ?? 0));
  return (
    <Card
      title="Firewall"
      actions={
        <span className="badge-row">
          {status.mode ? <Badge tone={status.mode === 'enforce' ? 'success' : 'info'}>{lbl(MODE_LABEL, status.mode)}</Badge> : null}
          {stateText ? <Badge tone={stateTone}>{stateText}</Badge> : null}
        </span>
      }
    >
      <Warnings
        items={[
          stale && (
            <>
              <strong>Estado desatualizado</strong>
              {status.tamper ? `: ${tamperText(status.tamper)}` : ': a vigia do firewall parou de relatar'}.
            </>
          ),
          hasError && (
            <>
              <strong>Erro no firewall</strong>
              {status.lastError ? (
                <>
                  : <Mono>{status.lastError}</Mono>
                </>
              ) : (
                '.'
              )}
            </>
          ),
          !hasError && status.lastError && (
            <>
              Último erro: <Mono>{status.lastError}</Mono>
            </>
          ),
          ((conflictCount ?? 0) > 0 || conflictText) && (
            <>Conflitos com outra configuração do firewall nativo{conflictText ? `: ${conflictText}` : ` (${formatNumber(conflictCount ?? 0)})`}.</>
          ),
        ]}
      />
      {count(status.applied) !== null || count(audit ? status.wouldBlock : (status.blocked ?? status.wouldBlock)) !== null ? (
        <p className="hc-lead">
          {count(status.applied) !== null ? <>{count(status.applied)} regras impostas</> : null}
          {count(status.applied) !== null && count(audit ? status.wouldBlock : (status.blocked ?? status.wouldBlock)) !== null ? ' · ' : null}
          {count(audit ? status.wouldBlock : (status.blocked ?? status.wouldBlock)) !== null ? (
            <>
              {count(audit ? status.wouldBlock : (status.blocked ?? status.wouldBlock))}{' '}
              {audit ? 'pacotes seriam bloqueados' : 'pacotes bloqueados'}
              {when(status.countersSince) !== null ? (
                <>
                  {' '}
                  desde <Time value={when(status.countersSince)} />
                </>
              ) : null}
            </>
          ) : null}
        </p>
      ) : null}
      {hits.length ? (
        <div className="table-wrap">
          <CardTable className="table table-compact">
            <caption>
              Regras com mais pacotes
              <Truncated value={status.hitsTruncated} />
            </caption>
            <thead>
              <tr>
                <th scope="col">Regra</th>
                <th scope="col">Pacotes</th>
              </tr>
            </thead>
            <tbody>
              {hits.map((h) => (
                <tr key={h.rule}>
                  <td>
                    {h.rule === 'default:in' ? 'Padrão de entrada' : h.rule === 'default:out' ? 'Padrão de saída' : <Mono>{h.rule}</Mono>}
                  </td>
                  <td>{count(h.packets) ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </CardTable>
        </div>
      ) : null}
      <TechDetails>
      <KnownFacts
        items={[
          ['Revisão da política', status.rev ? <Mono>{status.rev}</Mono> : null],
          ['Regras impostas', count(status.applied)],
          [
            'Regras sem suporte neste sistema',
            num(status.unsupported) ? (
              <>
                {count(status.unsupported)}
                {status.unsupportedRules ? (
                  <>
                    {' '}
                    (<Mono>{status.unsupportedRules}</Mono>)
                  </>
                ) : null}
              </>
            ) : null,
          ],
          ['Permissões de entrada ignoradas (bloquear tudo)', num(status.overridden) ? count(status.overridden) : null],
          ['Reimposições', num(status.reimposed) ? count(status.reimposed) : null],
          ['Pendentes', num(status.pending) ? count(status.pending) : null],
          [audit ? 'Pacotes que seriam bloqueados' : 'Pacotes bloqueados', count(audit ? status.wouldBlock : (status.blocked ?? status.wouldBlock))],
          ['Contadores desde', updated(status.countersSince)],
          ['Atualizado em', updated(status.updatedAt)],
        ]}
      />
      </TechDetails>
    </Card>
  );
}

// ------------------------------------------------------------------ disk encryption

function escrowOf(v: DiskVolume): boolean | null {
  return flag(v.escrowed ?? v.escrowConfirmed);
}

function keyIds(v: DiskVolume): string[] {
  return (v.recoveryKeyIds ?? '').split(',').map((x) => x.trim()).filter(Boolean);
}

/** A volume whose recovery password exists on the host but the platform has not confirmed keeping. */
function escrowMissing(v: DiskVolume): boolean {
  return escrowOf(v) === false && (keyIds(v).length > 0 || v.protection === 'on' || (v.conversion ?? '').startsWith('encryption'));
}

export function DiskEncryptionSection({ status }: { status: DiskEncryptionStatus | null }) {
  if (!status) return <NotReported title="Criptografia de disco" what="a criptografia de disco" />;
  const linux = status.platform === 'linux';
  const [stateText, stateTone] = status.state ? (DISK_STATE[status.state] ?? [status.state, 'neutral']) : [null, 'neutral' as Tone];
  const volumes = Array.isArray(status.volumes) ? status.volumes : [];
  const missing = volumes.filter(escrowMissing);
  const stale = flag(status.stale) === true;
  const compliant = flag(status.compliant);
  return (
    <Card
      title="Criptografia de disco"
      actions={
        <span className="badge-row">
          {status.mode ? <Badge tone={status.mode === 'enforce' ? 'success' : 'info'}>{lbl(MODE_LABEL, status.mode)}</Badge> : null}
          {stateText ? <Badge tone={stateTone}>{stateText}</Badge> : null}
          {compliant === false ? <Badge tone="warning">Fora da política</Badge> : null}
        </span>
      }
    >
      <Warnings
        items={[
          (stale || status.tamper) && (
            <>
              <strong>Estado desatualizado</strong>
              {status.tamper ? `: ${tamperText(status.tamper)}` : ''}.
            </>
          ),
          missing.length > 0 && (
            <>
              <strong>Senha de recuperação sem guarda confirmada</strong> em {missing.map((v) => v.mount || v.id).join(', ')}:
              a plataforma ainda não confirmou a guarda. Sem ela, a recuperação do volume depende do host.
            </>
          ),
          status.policyError && (
            <>
              <strong>Política recusada pelo agente</strong> (a anterior continua): <Mono>{status.policyError}</Mono>
            </>
          ),
          status.error && (
            <>
              Erro: <Mono>{status.error}</Mono>
            </>
          ),
          status.thirdPartyFde && `Criptografia de outro produto presente (${status.thirdPartyFde}): o agente não escreve nada.`,
          status.gpoConflict && (
            <>
              Conflito com a GPO: <Mono>{status.gpoConflict}</Mono>
            </>
          ),
        ]}
      />
      {volumes.length ? null : <DiskFacts status={status} linux={linux} />}
      {volumes.length ? (
        <div className="table-wrap">
          <CardTable className="table table-compact">
            <caption>
              Volumes
              <Truncated value={status.volumesTruncated} />
            </caption>
            <thead>
              <tr>
                <th scope="col">Volume</th>
                <th scope="col">Tipo</th>
                <th scope="col">Proteção</th>
                <th scope="col">Conversão</th>
                <th scope="col">Guarda confirmada</th>
                <th scope="col">Senhas de recuperação</th>
              </tr>
            </thead>
            <tbody>
              {volumes.map((v, i) => {
                const [prot, protTone] = v.protection ? (PROTECTION_LABEL[v.protection] ?? [v.protection, 'neutral']) : ['—', 'neutral' as Tone];
                const escrow = escrowOf(v);
                const percent = num(v.percent);
                return (
                  <tr key={v.id ?? i}>
                    <td>
                      <strong>{v.mount || '—'}</strong>
                      {v.id ? <div className="cell-sub mono">{v.id}</div> : null}
                    </td>
                    <td>{lbl(VOLUME_KIND_LABEL, v.kind) ?? '—'}</td>
                    <td>
                      <Badge tone={protTone}>{prot}</Badge>
                    </td>
                    <td>
                      {lbl(CONVERSION_LABEL, v.conversion) ?? '—'}
                      {percent !== null ? ` (${percent}%)` : ''}
                      {v.reason ? <div className="cell-sub mono">{v.reason}</div> : null}
                    </td>
                    <td>
                      {escrow === null ? (
                        '—'
                      ) : escrow ? (
                        <Badge tone="success">Sim</Badge>
                      ) : (
                        <Badge tone={escrowMissing(v) ? 'warning' : 'neutral'}>Não</Badge>
                      )}
                    </td>
                    <td>{formatNumber(keyIds(v).length)}</td>
                  </tr>
                );
              })}
            </tbody>
          </CardTable>
        </div>
      ) : null}
      {volumes.length ? (
        <TechDetails>
          <DiskFacts status={status} linux={linux} />
        </TechDetails>
      ) : null}
    </Card>
  );
}

/** The posture facts: the Linux posture when there is no volume list, the technical details otherwise. */
function DiskFacts({ status, linux }: { status: DiskEncryptionStatus; linux: boolean }) {
  return (
      <KnownFacts
        items={[
          ['Revisão da política', status.rev ? <Mono>{status.rev}</Mono> : null],
          ['Modo efetivo', linux ? lbl(MODE_LABEL, status.effectiveMode) : null],
          ['Esperado pela política', status.expected === 'protected' ? 'Protegido' : status.expected === 'none' ? 'Nada exigido' : null],
          ['Motivo', status.reason ? <Mono>{status.reason}</Mono> : null],
          ['TPM', lbl(TPM_LABEL, status.tpm)],
          ['Quem gere o BitLocker', lbl(MANAGED_BY_LABEL, status.managedBy)],
          ['Verificação da guarda', lbl(ESCROW_VERIFY_LABEL, status.escrowVerify)],
          ['Verificada em', updated(status.escrowVerifiedAt)],
          ['Reinício pendente', status.rebootPending ? yesNo(status.rebootPending) ?? <Mono>{String(status.rebootPending)}</Mono> : null],
          ['Volume do sistema cifrado', linux ? yesNo(status.osEncrypted) : null],
          ['Protetor do volume do sistema', linux && status.osProtector ? <Mono>{status.osProtector}</Mono> : null],
          [
            'Volumes de dados cifrados',
            linux && num(status.dataVolumes) !== null ? `${count(status.dataEncrypted) ?? '0'} de ${count(status.dataVolumes)}` : null,
          ],
          [
            'Contêineres LUKS (fechados)',
            linux && num(status.luksVolumes) !== null ? `${count(status.luksVolumes)} (${count(status.luksClosed) ?? '0'})` : null,
          ],
        ]}
      />
  );
}

// ------------------------------------------------------------------ overview line

/**
 * "Proteção do host" on the device overview: disk encryption, USB and firewall in one line, each a link to the tab
 * (what a technician checks first on a laptop). Nothing when the agent reports none of the three.
 */
export function HostProtectionSummary({ status }: { status: Record<string, unknown> | null | undefined }) {
  const disk = section<DiskEncryptionStatus>(status ?? null, 'diskEncryption');
  const usb = section<DeviceControlStatus>(status ?? null, 'deviceControl');
  const fw = section<FirewallPolicyStatus>(status ?? null, 'firewallPolicy');
  if (!disk && !usb && !fw) return null;
  const blocked = usb ? num(usb.blocked) : null;
  const items: ReactNode[] = [];
  if (disk) {
    const [text, tone] = disk.state ? (DISK_STATE[disk.state] ?? [disk.state, 'neutral' as Tone]) : ['Sem estado', 'neutral' as Tone];
    items.push(
      <span key="disk">
        Criptografia <Badge tone={tone}>{text}</Badge>
      </span>,
    );
  }
  if (usb) {
    items.push(
      <span key="usb">
        USB <Badge tone={usb.mode === 'enforce' ? 'success' : 'neutral'}>{lbl(MODE_LABEL, usb.mode) ?? 'Sem modo'}</Badge>
        {blocked ? <span className="muted small"> {formatNumber(blocked)} bloqueados</span> : null}
      </span>,
    );
  }
  if (fw) {
    const [text, tone] = fw.state ? (FW_STATE[fw.state] ?? [fw.state, 'neutral' as Tone]) : ['Sem estado', 'neutral' as Tone];
    items.push(
      <span key="fw">
        Firewall <Badge tone={tone}>{text}</Badge>
      </span>,
    );
  }
  return (
    <span className="hc-summary">
      {items}
      <Link to="?tab=controls" className="small">
        Ver controles do host
      </Link>
    </span>
  );
}

// ------------------------------------------------------------------ tab

export function DeviceHostControlsTab({ device }: { device: Device }) {
  const auth = useAuth();
  const status = device.status ?? null;
  const disk = section<DiskEncryptionStatus>(status, 'diskEncryption');
  // BitLocker recovery passwords exist only on Windows (Linux reports LUKS posture, nothing is kept).
  const keys = auth.can('responder') && (deviceOs(device) === 'windows' || (disk !== null && disk.platform !== 'linux'));
  const usb = section<DeviceControlStatus>(status, 'deviceControl');
  return (
    <>
      <DeviceControlSection status={usb} seen={usb ? <HostPeripherals deviceId={device.id} /> : null} />
      <FirewallSection status={section<FirewallPolicyStatus>(status, 'firewallPolicy')} />
      <DiskEncryptionSection status={disk} />
      {keys ? <RecoveryKeysCard deviceId={device.id} hostname={device.hostname} /> : null}
    </>
  );
}
