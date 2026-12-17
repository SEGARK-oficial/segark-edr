import type { ReactNode } from 'react';
import type {
  IncidentStory,
  Prevalence,
  StoryBucket,
  StoryConnection,
  StoryDetection,
  StoryDns,
  StoryFile,
  StoryLink,
  StoryNode,
  StoryObservation,
} from '../../api/story';
import { Confidence } from '../../components/Confidence';
import { ContextLink } from '../../components/ContextLink';
import { CommandLine } from '../../components/CommandLine';
import { Icon } from '../../components/icons';
import { Badge, Mono, SeverityBadge, Time, type Tone } from '../../components/ui';
import { formatBytes, formatNumber } from '../../lib/format';
import { ALERT_STATUS_LABEL, INTEGRITY_LABEL, label, THREAT_SOURCE_LABEL } from '../../lib/labels';
import { mitreShown, mitreTitle } from '../../lib/mitre';
import { processStoryHref, processTreeHref } from '../../lib/routes';
import { ChainSteps } from '../devices/DeviceBehaviorCard';
import { EVIDENCE_TEXT, KIND_ICON, KIND_LABEL, tallyText } from './StoryGraph';
import {
  artifactId,
  elapsed,
  evidenceOf,
  fileActionLabel,
  isProcessGuid,
  processId,
  processLabel,
  type ArtifactKind,
} from './storyGraphModel';
import { isPrivateAddress, processSignals, type Signal } from './storySignals';

/**
 * The inspector of the detection graph: what the selected node is and what it tells an analyst. A process shows the
 * hints worth checking first, its identity, command line, prevalence in the organisation, what it did and where to
 * pivot; a group of activity shows its items, each one with how it is tied to the process.
 */

export type Selection =
  | { type: 'process'; node: StoryNode }
  | { type: 'group'; node: StoryNode; kind: ArtifactKind }
  | { type: 'trigger'; node: StoryNode; detection: StoryDetection };

/** Reads a graph node id (`p:<guid>`, `a:<kind>:<guid>`) against the story. Null when it names nothing in it. */
export function resolveSelection(story: IncidentStory, id: string | null): Selection | null {
  if (!id) return null;
  const byGuid = new Map(story.nodes.map((n) => [n.guid, n]));
  if (id.startsWith('p:')) {
    const node = byGuid.get(id.slice(2));
    return node ? { type: 'process', node } : null;
  }
  const m = /^a:(trigger|detections|observations|files|network|dns):(.+)$/.exec(id);
  const node = m ? byGuid.get(m[2]!) : undefined;
  if (!m || !node) return null;
  if (m[1] === 'trigger') {
    const detection = node.detections.items.find((d) => d.trigger);
    return detection ? { type: 'trigger', node, detection } : null;
  }
  return { type: 'group', node, kind: m[1] as ArtifactKind };
}

const iocHref = (type: 'ip' | 'domain' | 'sha256' | 'path' | 'user', value: string) =>
  `/investigation?tab=ioc&type=${type}&value=${encodeURIComponent(value)}`;


const SOURCE_TEXT: Record<StoryNode['source'], string> = {
  telemetry: 'telemetria do endpoint',
  lineage: 'cadeia registrada num alerta do host',
  guid: 'só o identificador: processo anterior à telemetria do agente',
  inferred: 'inferido: o PPID 1 é o init do host',
};

const PARENT_LINK_TEXT: Record<NonNullable<StoryNode['link_to_parent']>, string> = {
  guid: 'observada pelo GUID do pai',
  lineage: 'cadeia do agente (pai conferido pelo início)',
  ppid: 'associada pelo PPID e horário (pode ser outro processo com o mesmo PID)',
  inferred: 'inferida (PPID 1)',
};

function processEventsHref(deviceId: string, guid: string): string {
  const p = new URLSearchParams({ device_id: deviceId, feed: 'process_events', run: '1' });
  p.append('f', `process_guid~eq~${guid}`);
  return `/investigation?${p.toString()}`;
}

const SIGNAL_TONE: Record<Signal['tone'], Tone> = { danger: 'danger', warning: 'warning', info: 'info', neutral: 'neutral' };

function LinkStrength({ link }: { link: StoryLink }) {
  if (link === 'guid') {
    return (
      <Badge tone="success" title="Processo identificado pelo agente: a linha traz o GUID deste processo">
        observado
      </Badge>
    );
  }
  if (link === 'alert') {
    return (
      <Badge tone="info" title="Dados do alerta do console: a telemetria não tem a linha deste evento (fora da retenção ou ainda não gravada)">
        registro da detecção
      </Badge>
    );
  }
  return (
    <Badge
      tone="warning"
      title="Associado por PID e horário: a linha não traz o GUID do processo; o PID coincide com a vida do processo no host. Não prova autoria"
    >
      associado
    </Badge>
  );
}

function Section({ title, children, hint }: { title: string; children: ReactNode; hint?: string }) {
  return (
    <section className="si-section">
      <h3 className="si-title" title={hint}>
        {title}
      </h3>
      {children}
    </section>
  );
}

function Rows({ items }: { items: [string, ReactNode][] }) {
  const shown = items.filter(([, v]) => v !== null && v !== undefined && v !== '' && v !== false);
  if (shown.length === 0) return null;
  return (
    <dl className="si-rows">
      {shown.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function prevalenceRow(name: string, p: Prevalence | null, pivot?: string): [string, ReactNode] {
  if (!p) return [name, null];
  const rare = p.hosts === 1;
  return [
    name,
    <span key={name} className="si-prevalence">
      <strong>{formatNumber(p.hosts)}</strong> {p.hosts === 1 ? 'host' : 'hosts'} · {formatNumber(p.occurrences)}{' '}
      {p.occurrences === 1 ? 'ocorrência' : 'ocorrências'}{' '}
      {rare ? (
        <Badge tone="warning" title="Só este host na janela de prevalência">
          raro
        </Badge>
      ) : null}{' '}
      {pivot ? <ContextLink to={pivot}>caçar na frota</ContextLink> : null}
    </span>,
  ];
}

function lifeText(node: StoryNode): ReactNode {
  if (!node.start) return 'início desconhecido';
  const end =
    node.end_reason === 'exit' ? (
      <>
        encerrou <Time value={node.end} /> ({elapsed(node.start, node.end).replace('+', 'após ')})
      </>
    ) : node.end_reason === 'pid_reused' ? (
      <>
        PID reutilizado <Time value={node.end} />
      </>
    ) : (
      'sem saída registrada na janela'
    );
  return (
    <>
      <Time value={node.start} /> · {end}
    </>
  );
}

/**
 * How many processes it started, as far as the story knows (`children_total`), and how many of them the story holds:
 * a sibling's children are counted, never walked. Null when the story does not know (older backend, a full page).
 */
export function childrenText(story: IncidentStory, node: StoryNode): string | null {
  const total = node.children_total;
  if (total === undefined || total === null) return null;
  const inStory = story.nodes.filter((n) => n.parent_guid === node.guid).length;
  if (total === 0) return 'nenhum na janela';
  if (inStory >= total) return formatNumber(total);
  return `${formatNumber(total)} (${formatNumber(inStory)} nesta história${node.relation === 'sibling' ? ': abra a história a partir dele para vê-los' : ''})`;
}

function ProcessInspector({ story, node, alertId, onSelect }: { story: IncidentStory; node: StoryNode; alertId: string | null; onSelect: (id: string) => void }) {
  const signals = processSignals(node);
  const sha = node.prevalence.sha256?.value ?? '';
  const kinds = (Object.keys(KIND_LABEL) as ArtifactKind[]).filter((k) => node[k].total > 0);
  const parent = story.nodes.find((n) => n.guid === node.parent_guid);
  return (
    <>
      <header className="si-head">
        <span className="si-icon" aria-hidden="true">
          <Icon name="cpu" size={18} />
        </span>
        <div className="si-head-text">
          <span className="si-kicker">
            Processo
            {node.relation === 'root'
              ? ' investigado'
              : node.relation === 'ancestor'
                ? ` · ${-node.level}º ancestral`
                : node.relation === 'sibling'
                  ? ` · fora do caminho, iniciado pelo ${1 - node.level}º ancestral`
                  : ` · ${node.level}º nível abaixo`}
          </span>
          <h2 className="si-name">{processLabel(node)}</h2>
          <Mono>{node.path || '—'}</Mono>
        </div>
      </header>

      {signals.length > 0 ? (
        <Section title="Pistas" hint="Sinais lidos da própria história para orientar a triagem. Não são veredictos: as detecções é que são.">
          <ul className="si-signals" aria-label="Pistas deste processo">
            {signals.map((s) => (
              <li key={s.key}>
                <Badge tone={SIGNAL_TONE[s.tone]}>{s.label}</Badge>
                <span className="si-signal-detail">{s.detail}</span>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      {node.cmdline ? (
        <Section title="Linha de comando">
          <CommandLine value={node.cmdline} />
        </Section>
      ) : null}

      <Section title="Identidade">
        <Rows
          items={[
            ['Usuário', node.user || node.uid ? `${node.user || '—'}${node.uid ? ` (uid ${node.uid})` : ''}` : null],
            ['Grupo', node.groupname || null],
            ['SID', node.user_sid ? <Mono key="sid">{node.user_sid}</Mono> : null],
            ['Integridade', node.integrity ? INTEGRITY_LABEL[node.integrity] ?? node.integrity : null],
            ['SHA-256', node.sha256 ? <Mono key="sha" title={node.sha256}>{node.sha256}</Mono> : null],
            ['PID / PPID', `${node.pid || '?'} / ${node.ppid || '?'}`],
            [
              'Iniciado por',
              parent ? (
                <button type="button" className="btn-link" onClick={() => onSelect(processId(parent.guid))}>
                  {processLabel(parent)} (PID {parent.pid || '?'})
                </button>
              ) : node.parent_guid ? (
                <span className="muted">fora desta história</span>
              ) : null,
            ],
            ['Processos iniciados', childrenText(story, node)],
            ['Vida', lifeText(node)],
            ['Ligação ao pai', node.link_to_parent ? PARENT_LINK_TEXT[node.link_to_parent] : null],
            ['GUID', isProcessGuid(node.guid) ? <Mono key="g">{node.guid}</Mono> : <span className="muted">sem identificador</span>],
            ['Origem', SOURCE_TEXT[node.source] ?? SOURCE_TEXT.telemetry],
          ]}
        />
      </Section>

      <Section title={`Prevalência na organização (${story.limits.prevalence_days} dias)`}>
        <Rows
          items={[
            prevalenceRow('Hash', node.prevalence.sha256, sha ? iocHref('sha256', sha) : undefined),
            prevalenceRow('Imagem', node.prevalence.path, node.path ? iocHref('path', node.path) : undefined),
            prevalenceRow('Linha de comando', node.prevalence.cmdline),
          ]}
        />
        {!node.prevalence.sha256 ? (
          <p className="muted small">
            Sem hash: o agente ainda não tinha o hash deste binário quando ele executou (a primeira execução de um arquivo novo
            costuma vir sem) e nenhuma detecção ou observação do processo o trouxe. A consulta ao vivo &quot;Processos em execução
            (detalhado)&quot; lê o hash na hora.
          </p>
        ) : null}
      </Section>

      {kinds.length > 0 ? (
        <Section title="O que este processo fez">
          <ul className="si-activity">
            {kinds.map((kind) => (
              <li key={kind}>
                <button type="button" className="si-activity-row" onClick={() => onSelect(artifactId(node.guid, kind))}>
                  <Icon name={KIND_ICON[kind]} size={14} />
                  <span>
                    {formatNumber(node[kind].total)} {KIND_LABEL[kind][node[kind].total === 1 ? 0 : 1]}
                  </span>
                  <Icon name="chevronRight" size={14} />
                </button>
              </li>
            ))}
          </ul>
        </Section>
      ) : (
        <p className="muted small si-none">Nenhuma atividade deste processo na janela da história.</p>
      )}

      <Section title="Investigar a partir daqui">
        <ul className="si-pivots">
          <li>
            <ContextLink to={processEventsHref(story.device_id, node.guid)}>Eventos deste processo</ContextLink>
          </li>
          <li>
            <ContextLink to={processTreeHref(story.device_id, { guid: node.guid, at: node.start })}>Árvore de processos deste nó</ContextLink>
          </li>
          {node.relation !== 'root' ? (
            <li>
              <ContextLink to={processStoryHref(story.device_id, { guid: node.guid, alert: alertId, at: node.start })}>
                Abrir a história a partir deste processo
              </ContextLink>
            </li>
          ) : null}
          {node.user ? (
            <li>
              <ContextLink to={iocHref('user', node.user)}>Atividade do usuário {node.user} na frota</ContextLink>
            </li>
          ) : null}
        </ul>
      </Section>
    </>
  );
}

function ItemMeta({ at, link, exe, exeMatch }: { at: string | null; link: StoryLink; exe?: string; exeMatch?: boolean }) {
  return (
    <span className="si-item-meta">
      <Time value={at} /> <LinkStrength link={link} />{' '}
      {exe && exeMatch === false ? (
        <Badge tone="danger" title={`O executável da linha é ${exe}: provável PID reutilizado que a telemetria não viu`}>
          executável diferente
        </Badge>
      ) : null}
    </span>
  );
}

function FileItem({ f }: { f: StoryFile }) {
  return (
    <li>
      <div className="si-item-main">
        <Badge tone={f.action === 'delete' || f.action === 'unlink' ? 'warning' : 'neutral'}>{fileActionLabel(f.action)}</Badge>{' '}
        <Mono>{f.target_path}</Mono>
        {f.dest_path ? (
          <>
            {' '}
            → <Mono>{f.dest_path}</Mono>
          </>
        ) : null}
        {f.count > 1 ? <span className="muted small"> ×{formatNumber(f.count)}</span> : null}
      </div>
      <ItemMeta at={f.observed_at} link={f.link} exe={f.exe} exeMatch={f.exe_match} />
      <ContextLink className="si-item-pivot" to={iocHref('path', f.target_path)}>
        caçar caminho
      </ContextLink>
    </li>
  );
}

function ConnectionItem({ c }: { c: StoryConnection }) {
  const internal = isPrivateAddress(c.remote_address);
  return (
    <li>
      <div className="si-item-main">
        <Badge tone="neutral">{c.direction === 'in' ? 'entrada' : 'saída'}</Badge> <Mono>{`${c.remote_address}:${c.remote_port}`}</Mono>{' '}
        <span className="muted small">{c.protocol}</span>{' '}
        <Badge tone={internal ? 'neutral' : 'info'} title={internal ? 'Endereço privado, de loopback ou link-local' : 'Endereço fora das faixas privadas'}>
          {internal ? 'interno' : 'externo'}
        </Badge>
        {c.sni ? (
          <div className="small">
            SNI <Mono>{c.sni}</Mono>
          </div>
        ) : null}
        <div className="muted small">
          enviados {formatBytes(c.bytes_sent)} · recebidos {formatBytes(c.bytes_received)}
          {c.count > 1 ? ` · ${formatNumber(c.count)} vezes` : ''}
        </div>
      </div>
      <ItemMeta at={c.observed_at} link={c.link} exe={c.exe} exeMatch={c.exe_match} />
      <ContextLink className="si-item-pivot" to={iocHref('ip', c.remote_address)}>
        caçar IP
      </ContextLink>
    </li>
  );
}

function DnsItem({ q }: { q: StoryDns }) {
  return (
    <li>
      <div className="si-item-main">
        <Mono>{q.query}</Mono> <span className="muted small">{q.query_type}</span>
        {q.count > 1 ? <span className="muted small"> ×{formatNumber(q.count)}</span> : null}
        {q.resolver ? <div className="muted small">resolvedor {q.resolver}</div> : null}
      </div>
      <ItemMeta at={q.observed_at} link={q.link} exe={q.exe} exeMatch={q.exe_match} />
      <ContextLink className="si-item-pivot" to={iocHref('domain', q.query)}>
        caçar domínio
      </ContextLink>
    </li>
  );
}

function DetectionBody({ d }: { d: StoryDetection }) {
  return (
    <>
      <div className="si-item-main">
        <SeverityBadge severity={d.severity || 'unknown'} /> <Confidence value={d.confidence} />{' '}
        {d.trigger ? (
          <Badge tone="critical" title="A detecção que abriu esta investigação">
            abriu esta investigação
          </Badge>
        ) : null}
        <div className="si-detection-name">
          {d.alert_id ? <ContextLink to={`/alerts/${encodeURIComponent(d.alert_id)}`}>{d.name || d.policy_id}</ContextLink> : d.name || d.policy_id}
          {d.alert_status ? <span className="muted small"> · {label(ALERT_STATUS_LABEL, d.alert_status)}</span> : null}
        </div>
      </div>
      <Rows
        items={[
          ['Regra', d.rule_id || d.policy_id ? <Mono key="r">{d.rule_id || d.policy_id}</Mono> : null],
          [
            'MITRE ATT&CK',
            d.mitre.length ? (
              <span key="m" className="tag-list">
                {/* the data lake keeps the ids as received: shown in ATT&CK v20.1 (lib/mitre.ts) */}
                {mitreShown(d.mitre).map(({ id, from }) => (
                  <ContextLink key={id} className="tag" title={mitreTitle(id, from)} to={`/alerts?status=&mitre=${encodeURIComponent(id)}`}>
                    {id}
                  </ContextLink>
                ))}
              </span>
            ) : null,
          ],
          ['Origem da detecção', d.threat_source ? label(THREAT_SOURCE_LABEL, d.threat_source) : null],
          [
            'SHA-256',
            d.sha256 ? (
              <span key="s">
                <Mono title={d.sha256}>{`${d.sha256.slice(0, 16)}…`}</Mono> <ContextLink to={iocHref('sha256', d.sha256)}>caçar na frota</ContextLink>
              </span>
            ) : null,
          ],
          ['Executável', d.exe ? <Mono key="e">{d.exe}</Mono> : null],
        ]}
      />
      {d.cmdline ? <CommandLine key="c" value={d.cmdline} label="Linha de comando da detecção" /> : null}
      <ItemMeta at={d.observed_at} link={d.link} />
      {d.outside_window ? (
        <p className="muted small">Este evento está fora da janela da história e foi buscado à parte.</p>
      ) : null}
      {d.event_id ? (
        <ContextLink className="si-item-pivot" to={`/investigation/events/${encodeURIComponent(d.event_id)}/related`}>
          eventos relacionados
        </ContextLink>
      ) : null}
    </>
  );
}

function ObservationItem({ o }: { o: StoryObservation }) {
  return (
    <li>
      <div className="si-item-main">
        <SeverityBadge severity={o.severity === 'info' ? 'informational' : o.severity || 'unknown'} /> <Confidence value={o.confidence} />
        <div className="si-detection-name">
          <Mono>{o.rule_id || '—'}</Mono> {o.rule_title}
        </div>
      </div>
      <ItemMeta at={o.observed_at} link={o.link} />
      <details className="details">
        <summary>{o.chain ? `Cadeia: ${formatNumber(o.chain.steps.length)} passos` : 'Cadeia'}</summary>
        <ChainSteps chain={o.chain} rejected={o.chain_rejected} />
      </details>
    </li>
  );
}

/** How the items of each kind are tied to the process; the inspector states the count of each tie above the list. */
const GROUP_NOTE: Record<ArtifactKind, string> = {
  files:
    'Observado: a linha do arquivo traz o GUID deste processo. Associado: só o PID e o horário coincidem com a vida do processo no host, o que não prova autoria.',
  network:
    'Observada: a linha da conexão traz o GUID deste processo. Associada: só o PID e o horário coincidem com a vida do processo no host, o que não prova autoria.',
  dns: 'Observada: a consulta traz o GUID deste processo. Associada: só o PID e o horário coincidem. Com um resolvedor intermediário, quem aparece é quem perguntou a ele.',
  detections:
    'Observada: a detecção traz o GUID deste processo. Associada: só o PID e o horário coincidem. Registro da detecção: dados do alerta do console, sem linha na telemetria.',
  observations: 'Observações do motor comportamental em modo sombra: a regra viu a sequência, mas não gera alerta nem resposta.',
};

/** The links of a group's listed items: how many each kind of tie holds, and whether the list was cut. */
function GroupEvidence({ links, truncated }: { links: StoryLink[]; truncated: boolean }) {
  if (links.length === 0) return null;
  const { evidence, tally } = evidenceOf(links);
  return (
    <p className={`si-evidence ev-${evidence}`} role="note">
      <strong>{EVIDENCE_TEXT[evidence].label}</strong>
      {' · '}
      {tallyText(tally)}
      {truncated ? ` (entre os ${formatNumber(links.length)} listados)` : ''}
    </p>
  );
}

function GroupInspector({ node, kind, onSelect, onMore }: { node: StoryNode; kind: ArtifactKind; onSelect: (id: string) => void; onMore?: () => void }) {
  const bucket = node[kind] as StoryBucket<unknown>;
  const title = `${formatNumber(bucket.total)} ${KIND_LABEL[kind][bucket.total === 1 ? 0 : 1]}`;
  return (
    <>
      <header className="si-head">
        <span className={`si-icon kind-${kind}`} aria-hidden="true">
          <Icon name={KIND_ICON[kind]} size={18} />
        </span>
        <div className="si-head-text">
          <span className="si-kicker">Atividade do processo</span>
          <h2 className="si-name">{title}</h2>
          <button type="button" className="btn-link" onClick={() => onSelect(processId(node.guid))}>
            {processLabel(node)} (PID {node.pid || '?'})
          </button>
        </div>
      </header>
      <GroupEvidence links={(bucket.items as { link: StoryLink }[]).map((i) => i.link)} truncated={bucket.truncated} />
      <p className="si-note">{GROUP_NOTE[kind]}</p>
      <ul className="si-items" aria-label={title}>
        {kind === 'files' ? node.files.items.map((f) => <FileItem key={f.event_id} f={f} />) : null}
        {kind === 'network' ? node.network.items.map((c) => <ConnectionItem key={c.event_id} c={c} />) : null}
        {kind === 'dns' ? node.dns.items.map((q) => <DnsItem key={q.event_id} q={q} />) : null}
        {kind === 'detections'
          ? node.detections.items.map((d) => (
              <li key={d.event_id} className={d.trigger ? 'is-trigger' : undefined}>
                <DetectionBody d={d} />
              </li>
            ))
          : null}
        {kind === 'observations' ? node.observations.items.map((o) => <ObservationItem key={o.detection_id || o.event_id} o={o} />) : null}
      </ul>
      {bucket.truncated ? (
        <p className="state state-warning si-truncated" role="status">
          Mostrando {formatNumber(bucket.items.length)} de {formatNumber(bucket.total)}, os mais antigos primeiro.{' '}
          {onMore ? (
            <button type="button" className="btn btn-small" onClick={onMore}>
              Listar até 100 por processo
            </button>
          ) : null}
        </p>
      ) : null}
    </>
  );
}

export function StoryInspector({
  story,
  selected,
  onSelect,
  onMore,
}: {
  story: IncidentStory;
  selected: string | null;
  onSelect: (id: string) => void;
  /** Asks the story again with the highest item limit (offered when a list was cut). */
  onMore?: () => void;
}) {
  const selection = resolveSelection(story, selected);
  return (
    <aside className="si" aria-label="Detalhes do item selecionado">
      {!selection ? (
        <div className="si-empty">
          <Icon name="target" size={20} />
          <p>Selecione um processo ou uma atividade no grafo para ver os detalhes.</p>
          <p className="muted small">
            Teclado: Tab entra no grafo; as setas andam pela árvore (esquerda volta ao pai, direita segue para o próximo passo).
          </p>
        </div>
      ) : selection.type === 'process' ? (
        <ProcessInspector story={story} node={selection.node} alertId={story.alert?.id ?? null} onSelect={onSelect} />
      ) : selection.type === 'trigger' ? (
        <>
          <header className="si-head">
            <span className="si-icon kind-trigger" aria-hidden="true">
              <Icon name="warning" size={18} />
            </span>
            <div className="si-head-text">
              <span className="si-kicker">{story.trigger?.source === 'alert' ? 'Registro da detecção' : 'Evento que abriu a investigação'}</span>
              <h2 className="si-name">{selection.detection.name || selection.detection.policy_id || 'Detecção'}</h2>
              <button type="button" className="btn-link" onClick={() => onSelect(processId(selection.node.guid))}>
                {processLabel(selection.node)} (PID {selection.node.pid || '?'})
              </button>
            </div>
          </header>
          {story.trigger?.source === 'alert' ? (
            <p className="state state-warning" role="note">
              A telemetria não tem a linha deste evento (fora da retenção, ou a ingestão ainda não a gravou): os dados abaixo vêm do
              registro do alerta.
            </p>
          ) : null}
          <div className="si-trigger">
            <DetectionBody d={selection.detection} />
          </div>
          {story.alert?.chain ? (
            <Section title="Cadeia comportamental">
              <ChainSteps chain={story.alert.chain} rejected="" />
            </Section>
          ) : null}
        </>
      ) : (
        <GroupInspector node={selection.node} kind={selection.kind} onSelect={onSelect} onMore={onMore} />
      )}
    </aside>
  );
}
