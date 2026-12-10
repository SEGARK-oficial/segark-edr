import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import type { EffectivePolicies } from '../../api/policies';
import { installFetch, json } from '../../test/mockFetch';
import { diffContent, effectiveAt, fieldDeviates, labelForPath, restoreField, setAt } from './content';
import { EffectivePoliciesPanel } from './EffectivePolicies';
import { FieldRow } from './fields';
import { RECOMMENDED, typesFixture } from '../../test/policyFixtures';

const EFFECTIVE: EffectivePolicies = {
  device_id: 'd1',
  hostname: 'web-01',
  device_type: 'server',
  device_type_label: 'Servidores',
  os: 'linux',
  group: 'web',
  types: [
    {
      type: 'threat_protection',
      label: 'Proteção contra ameaças',
      policy: { id: 'pa', name: 'Servidores web', is_base: false },
      version: 3,
      why: 'Via grupo "web"',
      why_code: 'group',
      matched_target: { type: 'group', value: 'web' },
      chunks: ['feature_flags', 'antimalware'],
      skipped: [{ id: 'px', name: 'Kiosques', reason: 'disabled' }],
      desired_rev: '7-abc',
      applied_rev: '6-def',
      in_sync: false,
    },
    {
      type: 'isolation',
      label: 'Isolamento',
      policy: { id: 'base-iso', name: 'Política base', is_base: true },
      version: 1,
      why: 'Política base dos servidores: nenhuma outra política deste tipo se aplica',
      why_code: 'base',
      matched_target: null,
      chunks: ['isolation_exceptions'],
      skipped: [],
      desired_rev: '7-abc',
      applied_rev: '7-abc',
      in_sync: true,
    },
  ],
  manifest: { status: 'signed', rev: '7-abc', seq: 7, signed_at: '2026-10-21T10:00:00Z', error: null, chunks: [] },
  applied: { rev: '6-def', has_error: false, rollbacks: 0, last_check: '2026-10-21T10:05:00Z' },
  in_sync: false,
  announced_kinds: ['feature_flags', 'antimalware', 'isolation_exceptions'],
  not_announced: ['telemetry_pack'],
  blocklist: { entries: 12, excluded_by_allowlist: 1, capped: 0 },
};

describe('EffectivePoliciesPanel', () => {
  it('shows per type the policy, why it applies, skipped policies and desired vs applied', async () => {
    const mock = installFetch([['GET', '/api/devices/d1/effective-policies', () => json(200, EFFECTIVE)]]);
    render(
      <MemoryRouter>
        <EffectivePoliciesPanel deviceId="d1" />
      </MemoryRouter>,
    );
    expect(await screen.findByText('Aplicação pendente')).toBeInTheDocument();
    expect(screen.getByText(/Valem as políticas de servidores/)).toBeInTheDocument();
    const table = screen.getByRole('table', { name: 'Política efetiva por tipo' });
    const tp = within(table).getByRole('row', { name: /Proteção contra ameaças/ });
    expect(within(tp).getByRole('link', { name: 'Servidores web' })).toHaveAttribute('href', '/policies/pa');
    expect(within(tp).getByText('Via grupo "web"')).toBeInTheDocument();
    expect(within(tp).getByText('Grupo')).toBeInTheDocument();
    expect(within(tp).getByText(/Kiosques/).closest('li')).toHaveTextContent('Kiosques: desativada');
    expect(within(tp).getByText('7-abc')).toBeInTheDocument();
    expect(within(tp).getByText('6-def')).toBeInTheDocument();
    expect(within(tp).getByText('Pendente')).toBeInTheDocument();
    const iso = within(table).getByRole('row', { name: /Isolamento/ });
    expect(within(iso).getByText('Base')).toBeInTheDocument();
    expect(within(iso).getByText('Aplicada')).toBeInTheDocument();
    expect(screen.getByText(/não anuncia telemetry_pack/)).toBeInTheDocument();
    expect(screen.getByText(/av_blocklist\): 12 hashes; 1 omitido porque a política de exclusões deste dispositivo o permite/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Reputação de arquivos' })).toHaveAttribute('href', '/reputation');
    expect(mock.to('GET', '/api/devices/d1/effective-policies')).toHaveLength(1);
  });
});

describe('EffectivePoliciesPanel: prevention before execution', () => {
  const show = async (extra: Partial<EffectivePolicies>) => {
    installFetch([['GET', '/api/devices/d1/effective-policies', () => json(200, { ...EFFECTIVE, ...extra })]]);
    render(
      <MemoryRouter>
        <EffectivePoliciesPanel deviceId="d1" />
      </MemoryRouter>,
    );
    await screen.findByText('Aplicação pendente');
  };

  it('says how many hashes come from the SEGARK feed and how many the company excepted', async () => {
    await show({
      blocklist: {
        entries: 12,
        excluded_by_allowlist: 0,
        capped: 0,
        from_intel_feed: 9,
        intel_feed_excepted: 1,
        intel_prevention: true,
      },
    });
    expect(screen.getByText(/12 hashes; 9 vêm do pacote global de inteligência da SEGARK; 1 hash do pacote global omitido por permissão da empresa/)).toBeInTheDocument();
  });

  it('never promises an ML block: without the acceptance the agent only alerts', async () => {
    await show({ ml_elf: { policy_mode: 'block', sent_mode: 'alert', announced: true, downgraded: true } });
    expect(screen.getByText(/o agente recebe/)).toHaveTextContent(/o agente recebe alerta\. A política pede bloqueio, mas falta o aceite de prevenção/);
  });

  it('with the acceptance says the block holds only in the model’s measured band', async () => {
    await show({ ml_elf: { policy_mode: 'block', sent_mode: 'block', announced: true, downgraded: false } });
    expect(screen.getByText(/o agente recebe/)).toHaveTextContent(/bloqueio \(nega o exec só na faixa de bloqueio que o modelo publicado declarar medida; sem ela, alerta\)/);
  });

  it('the exec gate shows the effective mode, and alert when the acceptance is missing', async () => {
    await show({ exec_gate: { policy_mode: 'block_unknown_new', effective_mode: 'alert', announced: true, sent: true, on_timeout: 'allow' } });
    expect(screen.getByText(/ELF novo antes de executar/)).toHaveTextContent(/avaliação \(só alerta\)\. A política pede bloqueio, mas falta o aceite/);
  });

  it('the strict exec gate says when it is fail-closed, and an old agent says it does not wait', async () => {
    await show({ exec_gate: { policy_mode: 'block_unknown_new', effective_mode: 'block_unknown_new', announced: true, sent: true, on_timeout: 'block' } });
    expect(screen.getByText(/ELF novo antes de executar/)).toHaveTextContent(/estrito .*fail-closed/);
  });

  it('an agent without the exec gate runs a new ELF without waiting', async () => {
    await show({ exec_gate: { policy_mode: 'auto', effective_mode: null, announced: false, sent: false, on_timeout: 'allow' } });
    expect(screen.getByText(/não informa o portão de execução/)).toBeInTheDocument();
  });

  it('an agent that does not announce the ML keeps it off', async () => {
    await show({ ml_elf: { policy_mode: 'block', sent_mode: null, announced: false, downgraded: false } });
    expect(screen.getByText(/não informa o ML pela política e segue com o ML desligado/)).toBeInTheDocument();
  });
});

describe('EffectivePoliciesPanel on Windows (received, not imposed)', () => {
  it('never shows "Em sincronia" or "Aplicada" for kinds the agent does not impose', async () => {
    const windows: EffectivePolicies = {
      ...EFFECTIVE,
      types: EFFECTIVE.types.map((t) => ({
        ...t,
        applied_rev: '7-abc',
        in_sync: false,
        sync_state: 'received_not_enforced' as const,
        not_enforced: t.chunks,
      })),
      applied: { ...EFFECTIVE.applied, rev: '7-abc' },
      in_sync: false,
      sync_state: 'received_not_enforced',
      enforcement: { enforced_kinds: [], stored_kinds: ['feature_flags'], not_enforced: ['antimalware', 'feature_flags'] },
    };
    installFetch([['GET', '/api/devices/d1/effective-policies', () => json(200, windows)]]);
    render(
      <MemoryRouter>
        <EffectivePoliciesPanel deviceId="d1" />
      </MemoryRouter>,
    );
    expect(await screen.findByText('Recebida, não imposta neste sistema')).toBeInTheDocument();
    expect(screen.getByText(/não impõe antimalware, feature_flags neste sistema/)).toBeInTheDocument();
    expect(screen.queryByText('Em sincronia')).toBeNull();
    const table = screen.getByRole('table', { name: 'Política efetiva por tipo' });
    expect(within(table).queryByText('Aplicada')).toBeNull();
    expect(within(table).getAllByText('Não imposta')).toHaveLength(2);
  });
});

describe('content helpers', () => {
  const meta = typesFixture().types[0];
  const block = meta.sections[0].fields[1];

  it('deviation, restore and labels by path (flag keys contain dots)', () => {
    const changed = setAt(RECOMMENDED.threat_protection, ['flags', 'onaccess.block'], false);
    expect(fieldDeviates(block, changed)).toBe(true);
    expect(fieldDeviates(block, restoreField(block, changed))).toBe(false);
    expect(labelForPath(meta, ['flags', 'onaccess.block'])).toBe('Bloquear arquivos maliciosos no acesso');
    expect(labelForPath(meta, ['antimalware', 'scheduled', 'days'])).toBe('Dias da varredura');
    expect(diffContent(RECOMMENDED.threat_protection, changed)).toEqual([
      { path: ['flags', 'onaccess.block'], before: true, after: false },
    ]);
  });

  it('a flag absent from a stored version shows what the agent applies (AMSI on and blocking)', () => {
    const amsiMeta = typesFixture().types[0];
    const flag = (key: string, label: string, extra: object = {}) => ({
      path: ['flags', key], label, help: '', type: 'bool' as const, recommended: true, advisory: false,
      risky: true, requires: [], absent: true, ...extra,
    });
    const enabled = flag('amsi.enabled', 'Windows: analisar scripts pelo AMSI');
    const blockAmsi = flag('amsi.block', 'Windows: bloquear scripts maliciosos detectados pelo AMSI', {
      depends_on: { path: ['flags', 'amsi.enabled'], value: true },
    });
    amsiMeta.sections[0].fields.push(enabled, blockAmsi);
    const legacy = { ...RECOMMENDED.threat_protection, flags: { 'onaccess.block': true } };
    expect(effectiveAt(amsiMeta, legacy, ['flags', 'amsi.enabled'])).toBe(true);
    expect(effectiveAt(amsiMeta, setAt(legacy, ['flags', 'amsi.block'], false), ['flags', 'amsi.block'])).toBe(false);
    expect(effectiveAt(amsiMeta, legacy, ['flags', 'onaccess.process_termination'])).toBeUndefined();
    render(<FieldRow field={blockAmsi} meta={amsiMeta} content={legacy} onChange={() => {}} readOnly={false} requires={{}} />);
    const toggle = screen.getByRole('switch');
    expect(toggle).toBeChecked();
    expect(toggle).toBeEnabled(); // depends on amsi.enabled, absent = on
  });

  it('telemetry tables restore keeps the watched paths', () => {
    const dc = typesFixture().types[1];
    const tables = dc.sections[0].fields[3];
    let content = setAt(RECOMMENDED.data_collection, ['collection', 'tables', 'dns_events', 'enabled'], false);
    content = setAt(content, ['collection', 'tables', 'file_events', 'paths'], ['/srv/']);
    expect(fieldDeviates(tables, content)).toBe(true);
    const restored = restoreField(tables, content);
    expect(fieldDeviates(tables, restored)).toBe(false);
    expect((restored.collection as { tables: { file_events: { paths: string[] } } }).tables.file_events.paths).toEqual(['/srv/']);
    expect(labelForPath(dc, ['collection', 'tables', 'dns_events', 'enabled'])).toBe('Tabelas de telemetria › Consultas DNS › enabled');
  });
});

describe('EffectivePoliciesPanel: RansomGuard block withheld from an old Linux agent', () => {
  it('says the block is off on this host until the agent is updated, and nothing when it is not', async () => {
    installFetch([
      ['GET', '/api/devices/d1/effective-policies', () => json(200, { ...EFFECTIVE, ransomguard: { safe_engine: 0, downgraded: true } })],
    ]);
    const { unmount } = render(
      <MemoryRouter>
        <EffectivePoliciesPanel deviceId="d1" />
      </MemoryRouter>,
    );
    const note = await screen.findByText('Bloqueio desativado neste host até atualizar o agente.');
    expect(note.closest('p')).toHaveTextContent('ele recebe auditar (só alerta), sem rollback');
    unmount();

    installFetch([
      ['GET', '/api/devices/d1/effective-policies', () => json(200, { ...EFFECTIVE, ransomguard: { safe_engine: 2, downgraded: false } })],
    ]);
    render(
      <MemoryRouter>
        <EffectivePoliciesPanel deviceId="d1" />
      </MemoryRouter>,
    );
    expect(await screen.findByText('Aplicação pendente')).toBeInTheDocument();
    expect(screen.queryByText(/Bloqueio desativado neste host/)).toBeNull();
  });
});
