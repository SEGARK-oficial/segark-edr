import { useState, type ReactNode } from 'react';
import { devicesApi } from '../../api/endpoints';
import type { AlertContext, AlertDetail, LineageNode, ProcessInfo, ProcessTree } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { DeviceRef } from '../../components/DeviceRef';
import { Badge, Card, InlineError, KeyValue, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { MIN_POLL_MS, usePolling } from '../../hooks/usePolling';
import { capabilities, fieldApplies, type DeviceOs } from '../../lib/deviceOs';
import { stringify } from '../../lib/format';
import { INTEGRITY_LABEL } from '../../lib/labels';
import { ContainerIsolationActions, ContainerIsolationFacts, ContainerRegistryLocked } from '../devices/ContainerIsolation';

/**
 * The detection's context (contract deteccao-contexto): who and where ("Ativos afetados"), the chain of
 * processes that led to it with the one that fired highlighted ("História do alerta", from the agent's
 * process lineage) and what it acted on ("Alvo"). An agent without the context still gets a short story (parent →
 * process) from the legacy columns.
 */

/** The keys of "O que aconteceu" the context cards already show (never twice on the page). */
export const CONTEXT_SHOWN_KEYS = new Set(['pid', 'ppid', 'exe', 'parent_exe', 'cmdline', 'user', 'container_id']);

export function hasContext(ctx: AlertContext | null | undefined): ctx is AlertContext {
  return !!ctx && (!!ctx.process?.exe || ctx.process?.pid != null || (ctx.lineage?.length ?? 0) > 0);
}

const TARGET_KIND_LABEL: Record<string, string> = {
  file: 'Arquivo',
  mount: 'Ponto de montagem',
  network: 'Conexão de rede',
  process: 'Processo',
  registry: 'Chave do registro',
  boot: 'Setor de boot',
};

type ScanTarget = { kind?: string | null; path?: string | null; region?: string | null; pid?: number | string | null };

/** O alvo de uma detecção da varredura de memória/boot do Windows (PR #137 do agente) numa linha, ou '' para o
 *  resto: "Memória do processo 4242 C:\…\notepad.exe região 0x1f0000", "Setor de boot \\.\PhysicalDrive0 (mbr)". */
export function scanTargetText(t: ScanTarget | null | undefined, scanType?: string | null): string {
  if (!t) return '';
  const path = (t.path ?? '').trim();
  const region = (t.region ?? '').trim();
  if (t.kind === 'process' && (scanType === 'memory' || region)) {
    const pid = t.pid !== null && t.pid !== undefined && t.pid !== '' ? ` ${t.pid}` : '';
    return `Memória do processo${pid}${path ? ` ${path}` : ''}${region ? ` região ${region}` : ''}`;
  }
  if (t.kind === 'boot') return `Setor de boot${path ? ` ${path}` : ''}${region ? ` (${region})` : ''}`;
  return '';
}

const ELEVATION_LABEL: Record<string, string> = { default: 'padrão', full: 'completo', limited: 'limitado' };

const CONTEXT_SOURCE_NOTE: Record<string, string> = {
  engine: 'Capturado pelo motor do agente no instante da detecção.',
  proc: 'Lido do sistema pelo agente ao exportar a detecção (/proc no Linux; token e Toolhelp no Windows): o processo pode ter mudado.',
  partial: 'Parte do contexto não estava disponível no agente.',
  legacy: 'Agente sem o contexto completo da detecção: só o processo e o pai informados.',
};

/** Where the agent of each system reads a process it did not capture in the engine. */
const PROC_SOURCE_NOTE: Record<DeviceOs, string> = {
  linux: 'Lido do /proc pelo agente ao exportar a detecção: o processo pode ter mudado.',
  windows: 'Lido do token e do Toolhelp pelo agente ao exportar a detecção: o processo pode ter mudado.',
};

export function contextSourceNote(source: string, os: DeviceOs | null): string {
  if (source === 'proc' && os) return PROC_SOURCE_NOTE[os];
  return CONTEXT_SOURCE_NOTE[source] ?? '';
}

/** The user rows of each system: uid/euid/loginuid/tty are Linux credentials, SID/integrity/token elevation are
 *  Windows'. With the system unknown, both, and each only when the agent sent it. */
type UserRow = [label: string, value: ReactNode, owner?: DeviceOs];

/** Rows whose value is known (a missing container or target field is not worth a "—"). */
function known(items: [ReactNode, ReactNode][]): [ReactNode, ReactNode][] {
  return items.filter(([, v]) => v !== null && v !== undefined && v !== '');
}

function withId(name: string, id: string): string {
  if (name && id && name !== id) return `${name} (${id})`;
  return name || id;
}

function startTime(start: number | null | undefined): ReactNode {
  return start ? <Time value={new Date(start * 1000).toISOString()} /> : null;
}

/** The chain from the root down to the process: the agent's lineage, else the legacy parent → process. */
export function storyNodes(ctx: AlertContext): LineageNode[] {
  if (ctx.lineage.length > 0) return [...ctx.lineage].reverse();
  const nodes: LineageNode[] = [];
  const parent = ctx.parent;
  if (parent.exe || parent.pid) {
    nodes.push({
      guid: parent.guid || undefined,
      pid: parent.pid ?? undefined,
      exe: parent.exe || undefined,
      cmdline: parent.cmdline || undefined,
      user: parent.user || undefined,
    });
  }
  const p = ctx.process;
  nodes.push({
    guid: p.guid || undefined,
    pid: p.pid ?? undefined,
    ppid: p.ppid ?? undefined,
    exe: p.exe || undefined,
    cmdline: p.cmdline || undefined,
    user: ctx.user.user || undefined,
    start: p.start ?? undefined,
  });
  return nodes;
}

/** The isolation of the detection's container (agent contract `container_isolation`): its state from the platform
 *  and the action that changes it, when the device's agent supports it. Responder and above. */
function AlertContainerIsolation({ alert, container }: { alert: AlertDetail; container: NonNullable<AlertContext['container']> }) {
  const list = useAsync((signal) => devicesApi.containers(alert.device_id, {}, signal), [alert.device_id]);
  const items = list.data?.items ?? [];
  const id = container.id;
  const found = items.find(
    (i) => i.container_id === id || i.container_id.startsWith(id) || (id.length >= 12 && id.startsWith(i.container_id)),
  );
  const state = found?.state ?? 'not_isolated';
  const pending = state === 'isolation_pending' || state === 'release_pending';
  usePolling(list.reload, MIN_POLL_MS, pending);
  if (!list.data) return list.error ? <InlineError error={list.error} /> : null;
  const summary = list.data.container_isolation;
  if (!summary.supported && state !== 'isolated') return null;
  const label = container.name || id.slice(0, 12);
  return (
    <div className="asset-actions" aria-label="Isolamento do contêiner">
      <KeyValue items={[['Isolamento', <ContainerIsolationFacts key="s" container={found ?? { container_id: id, short_id: id.slice(0, 12), state }} />]]} />
      {summary.locked ? (
        <ContainerRegistryLocked reason={summary.reason} />
      ) : (
        <ContainerIsolationActions
          target={{ deviceId: alert.device_id, hostname: alert.hostname ?? undefined, containerId: found?.container_id ?? id, label }}
          state={state}
          defaultReason={`Detecção: ${alert.title || alert.id}`.slice(0, 400)}
          onCreated={list.reload}
        />
      )}
    </div>
  );
}

export function AffectedAssetsCard({ alert, ctx, os = null }: { alert: AlertDetail; ctx: AlertContext; os?: DeviceOs | null }) {
  const auth = useAuth();
  const u = ctx.user;
  const effectiveDiffers = !!u.euid && u.euid !== u.uid;
  // Containers and pods exist on the Linux sensor only.
  const c = !os || capabilities(os).containers ? ctx.container : null;
  const rows: UserRow[] = [
    ['Usuário', (os === 'windows' ? u.user : withId(u.user, u.uid)) || null],
    [
      'Efetivo',
      u.euid || u.euser ? (
        <span key="e">
          {withId(u.euser, u.euid)} {effectiveDiffers ? <Badge tone="warning">diferente do real</Badge> : null}
        </span>
      ) : null,
      'linux',
    ],
    ['Quem logou', withId(u.login_user, u.loginuid) || null, 'linux'],
    ['SID', u.user_sid ? <span key="sid" className="mono">{u.user_sid}</span> : null, 'windows'],
    ['Integridade', u.integrity ? INTEGRITY_LABEL[u.integrity] ?? u.integrity : null, 'windows'],
    [
      'Token elevado',
      u.elevated ? (
        <span key="el">
          {u.elevated === 'true' ? 'Sim' : 'Não'}
          {u.elevation_type ? ` (${ELEVATION_LABEL[u.elevation_type] ?? u.elevation_type})` : ''}{' '}
          {u.elevated === 'true' ? <Badge tone="warning">administrador</Badge> : null}
        </span>
      ) : null,
      'windows',
    ],
    ['Sessão', u.session_id || null],
    ['Terminal', u.tty || null, 'linux'],
  ];
  // Rows of the device's system stay (an empty one reads "—"); with the system unknown, only what was sent.
  const userRows = rows
    .filter(([, value, owner]) => fieldApplies(owner, os) && (os || value !== null))
    .map(([k, v]) => [k, v] as [ReactNode, ReactNode]);
  return (
    <Card title="Ativos afetados">
      <div className="assets">
        <section aria-label="Dispositivo">
          <h3 className="field-label">Dispositivo</h3>
          <DeviceRef deviceId={alert.device_id} hostname={alert.hostname} deleted={alert.device_deleted} />
          {c ? (
            <KeyValue
              items={known([
                ['Contêiner', <Mono key="c">{c.name || c.id.slice(0, 12)}</Mono>],
                ['Imagem', c.image ? <Mono key="i">{c.image}</Mono> : null],
                ['Pod', c.pod ? `${c.namespace ? `${c.namespace}/` : ''}${c.pod}` : null],
              ])}
            />
          ) : null}
          {c?.id && os !== 'windows' && auth.can('responder') ? <AlertContainerIsolation alert={alert} container={c} /> : null}
        </section>
        <section aria-label="Usuário">
          <h3 className="field-label">Usuário</h3>
          <KeyValue items={userRows} />
        </section>
      </div>
    </Card>
  );
}

function NodeCard({ node, current, os }: { node: LineageNode; current: boolean; os: DeviceOs | null }) {
  const windows = os === 'windows' || (!os && !!(node.user_sid || node.integrity));
  return (
    <div
      className={`proc ${current ? 'proc-current' : ''}`}
      aria-current={current ? 'true' : undefined}
      aria-label={current ? 'Processo que disparou a detecção' : undefined}
    >
      <div className="proc-head">
        <strong className="mono">{node.exe || '(processo)'}</strong>
        <span className="muted">
          {' '}
          PID {node.pid ?? '?'}
          {windows
            ? `${node.user || node.user_sid ? ` · usuário ${node.user || node.user_sid}` : ''}${
                node.integrity ? ` · integridade ${(INTEGRITY_LABEL[node.integrity] ?? node.integrity).toLowerCase()}` : ''
              }`
            : `${node.user || node.uid != null ? ` · usuário ${withId(node.user ?? '', node.uid != null ? String(node.uid) : '')}` : ''}${
                node.euid != null && node.uid != null && node.euid !== node.uid ? ` · efetivo ${node.euid}` : ''
              }`}
        </span>
        {node.start ? <> · {startTime(node.start)}</> : null}
        {current ? (
          <span className="proc-flag">
            <Badge tone="danger">disparou a detecção</Badge>
          </span>
        ) : null}
      </div>
      {node.cmdline ? <div className="mono pre-wrap proc-cmd">{node.cmdline}</div> : null}
      {node.guid ? <div className="muted small mono">guid {node.guid}</div> : null}
    </div>
  );
}

function childFields(p: ProcessInfo): { path: string; cmdline: string; pid: string; at: string } {
  const cols = (p.columns ?? {}) as Record<string, unknown>;
  const s = (k: string) => (cols[k] === undefined || cols[k] === null ? '' : stringify(cols[k]));
  return { path: s('path'), cmdline: s('cmdline'), pid: s('pid'), at: typeof p.observed_at === 'string' ? p.observed_at : '' };
}

export function AlertStoryCard({ alert, ctx, os = null }: { alert: AlertDetail; ctx: AlertContext; os?: DeviceOs | null }) {
  const auth = useAuth();
  const nodes = storyNodes(ctx);
  const guid = ctx.process.guid;
  const pid = ctx.process.pid;
  const [children, setChildren] = useState<ProcessTree['children'] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const canLoad = auth.can('analyst') && (!!guid || pid != null);
  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const query = guid
        ? { guid, alert_id: alert.id }
        : { pid: String(pid), at: alert.observed_at ?? alert.first_seen ?? undefined };
      const tree = await devicesApi.processTree(alert.device_id, query);
      setChildren(tree.children ?? []);
    } catch (e) {
      setError(e);
    } finally {
      setLoading(false);
    }
  };
  const depth = nodes.length;
  return (
    <Card title="História da detecção">
      <p className="muted small">{contextSourceNote(ctx.source, os)}</p>
      <ol className="tree" aria-label="Cadeia de processos até a detecção">
        {nodes.map((n, i) => (
          <li key={`${n.guid ?? n.pid ?? 'n'}-${i}`} style={{ marginInlineStart: `${Math.min(i, 4) * 0.75}rem` }}>
            <NodeCard node={n} current={i === nodes.length - 1} os={os} />
          </li>
        ))}
        {(children ?? []).map((c, i) => {
          const f = childFields(c);
          return (
            <li key={`c-${i}`} style={{ marginInlineStart: `${Math.min(depth, 4) * 0.75}rem` }}>
              <div className="proc">
                <div className="proc-head">
                  <strong className="mono">{f.path || '(processo)'}</strong>
                  <span className="muted"> PID {f.pid || '?'}</span>
                  {f.at ? (
                    <>
                      {' '}
                      · <Time value={f.at} />
                    </>
                  ) : null}
                </div>
                {f.cmdline ? <div className="mono pre-wrap proc-cmd">{f.cmdline}</div> : null}
              </div>
            </li>
          );
        })}
      </ol>
      {children !== null && children.length === 0 ? <p className="muted">Sem processos filhos registrados.</p> : null}
      {error ? <InlineError error={error} /> : null}
      {canLoad && children === null ? (
        <button type="button" className="btn" onClick={load} disabled={loading}>
          {loading ? 'Carregando os filhos…' : 'Carregar processos filhos'}
        </button>
      ) : null}
    </Card>
  );
}

export function TargetCard({ ctx }: { ctx: AlertContext }) {
  const t = ctx.target;
  if (!t) return null;
  const where = t.address ? `${t.address}${t.port ? `:${t.port}` : ''}` : '';
  const scanned = scanTargetText(t);
  return (
    <Card title="Alvo">
      {scanned ? <p className="mono">{scanned}</p> : null}
      <KeyValue
        items={known([
          ['Tipo', t.kind ? (TARGET_KIND_LABEL[t.kind] ?? t.kind) : null],
          [t.kind === 'boot' ? 'Disco' : 'Caminho', t.path ? <Mono key="p">{t.path}</Mono> : null],
          ['PID varrido', t.pid ? <Mono key="pid">{String(t.pid)}</Mono> : null],
          ['Região', t.region ? <Mono key="r">{t.region}</Mono> : null],
          ['Destino', where ? <Mono key="d">{where}</Mono> : null],
        ])}
      />
    </Card>
  );
}
