import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { HealthSummary } from '../api/console';
import {
  CHECK_LABEL,
  ClockNotice,
  HealthBreakdown,
  RESPONDER_BINDING_TEXT,
  RESPONDER_UNAVAILABLE_TEXT,
  ResponderBadge,
  ResponderNotice,
  clockIssue,
  clockText,
  reasonText,
  responderIssue,
} from './health';

// Agent contract §13.3 (<responder state mode/>): backend/openedr/device_health.py, check "responder".
const RESPONDER_CODES = [
  'responder_connected',
  'responder_unavailable',
  'responder_binding_mismatch',
  'responder_in_process',
  'responder_unreported',
  'responder_state_unknown',
];

it('shows the Windows runtime diagnostic with its limited scope and host timestamp', () => {
  render(<HealthBreakdown health={{ state: 'warning', reasons: ['windows_runtime_degraded'], checks: [{
    key: 'windows_runtime', state: 'warning', codes: ['windows_runtime_degraded'],
    metrics: { coverage: 'runtime', runtimeCheckedAt: 1792384592 },
  }] }} />);
  expect(screen.getByText('Componentes e coleta do Windows')).toBeInTheDocument();
  expect(screen.getByText(/rode sensor-health\.exe como administrador no host/)).toBeInTheDocument();
  expect(screen.queryByText(/myproj_health/)).not.toBeInTheDocument();
  expect(screen.getByText('Escopo da avaliação').parentElement).toHaveTextContent('runtime');
  expect(screen.getByText('Último diagnóstico no host').parentElement?.querySelector('time')).not.toBeNull();
});

function detail(state: 'ok' | 'bad' | 'warning' | 'off', codes: string[], metrics: Record<string, unknown> = {}): HealthSummary {
  return {
    state: state === 'bad' ? 'bad' : state === 'warning' ? 'warning' : 'good',
    reasons: state === 'bad' || state === 'warning' ? codes : [],
    checks: [{ key: 'responder', state, codes, metrics }],
  };
}

describe('responder (agent contract §13.3)', () => {
  it('every reason code of the responder check has a pt-BR label', () => {
    expect(CHECK_LABEL.responder).toBe('Serviço de resposta (root)');
    for (const code of RESPONDER_CODES) expect(reasonText(code)).not.toBe(code);
    expect(reasonText('responder_unavailable')).toBe('Responder indisponível: as ações de resposta vão falhar neste host');
    expect(reasonText('responder_binding_mismatch')).toBe(
      'Vínculo do responder diverge da identidade do agente: rode sensor-responder rebind como root (ou reinstale)',
    );
    expect(reasonText('responder_in_process')).toBe('Ações de resposta sem privilégio de root (responder não habilitado)');
  });

  it('reads the issue from the list reasons or from the detail check', () => {
    expect(responderIssue(undefined)).toBeNull();
    expect(responderIssue({ state: 'good', reasons: [] })).toBeNull();
    expect(responderIssue({ state: 'bad', reasons: ['policy_error', 'responder_unavailable'] })).toBe('unavailable');
    expect(responderIssue({ state: 'warning', reasons: ['responder_in_process'] })).toBe('in_process');
    expect(responderIssue(detail('bad', ['responder_unavailable']))).toBe('unavailable');
    expect(responderIssue(detail('bad', ['responder_binding_mismatch']))).toBe('binding_mismatch');
    expect(responderIssue(detail('ok', ['responder_state_unknown']))).toBeNull(); // unknown: no notice
    expect(responderIssue(detail('ok', ['responder_connected']))).toBeNull();
    expect(responderIssue(detail('off', ['responder_unreported']))).toBeNull(); // an older agent: no notice
  });

  it('the notice says the actions will fail, and is silent when the service is fine', () => {
    const { rerender, container } = render(<ResponderNotice health={detail('bad', ['responder_unavailable'])} />);
    expect(screen.getByRole('status')).toHaveTextContent(RESPONDER_UNAVAILABLE_TEXT);
    expect(RESPONDER_UNAVAILABLE_TEXT).toBe('As ações de resposta vão falhar neste host: responder indisponível.');
    expect(screen.getByRole('status')).toHaveTextContent(/Isolamento, antivírus e atualização não dependem dele/);
    rerender(<ResponderNotice health={detail('bad', ['responder_binding_mismatch'])} />);
    expect(screen.getByRole('status')).toHaveTextContent(RESPONDER_BINDING_TEXT);
    expect(screen.getByRole('status')).toHaveTextContent(/até um root rodar sensor-responder rebind no host/);
    rerender(<ResponderNotice health={detail('warning', ['responder_in_process'])} />);
    expect(screen.getByRole('status')).toHaveTextContent(/sem privilégio de root neste host \(responder não habilitado/);
    rerender(<ResponderNotice health={detail('ok', ['responder_connected'])} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('the breakdown shows the mode and the state in words', () => {
    render(
      <HealthBreakdown
        health={detail('bad', ['responder_unavailable'], { responderMode: 'responder', responderState: 'unavailable' })}
      />,
    );
    const checks = screen.getByRole('list', { name: 'Verificações de saúde' });
    expect(within(checks).getByText('Serviço de resposta (root)')).toBeInTheDocument();
    expect(within(checks).getByText('Onde as ações de resposta rodam').parentElement).toHaveTextContent('sensor-responder (root)');
    expect(within(checks).getByText('Última conversa com o serviço').parentElement).toHaveTextContent('Indisponível');
  });

  it('the row badge appears only when the actions will fail', () => {
    const { rerender, container } = render(<ResponderBadge health={{ state: 'bad', reasons: ['responder_binding_mismatch'] }} />);
    expect(screen.getByText('vínculo do responder divergente')).toHaveAttribute('title', RESPONDER_BINDING_TEXT);
    rerender(<ResponderBadge health={{ state: 'bad', reasons: ['responder_unavailable'] }} />);
    expect(screen.getByText('responder indisponível')).toHaveAttribute('title', RESPONDER_UNAVAILABLE_TEXT);
    rerender(<ResponderBadge health={{ state: 'warning', reasons: ['responder_in_process'] }} />);
    expect(container).toBeEmptyDOMElement();
  });
});

// Agent contract §14 (<integrity>/<services>): backend/openedr/device_health.py, checks "integrity" and "services".
const SELF_PROTECTION_CODES = [
  'integrity_ok',
  'integrity_deviated',
  'integrity_manifest_error',
  'integrity_error',
  'integrity_stale',
  'integrity_pending',
  'integrity_unreported',
  'integrity_state_unknown',
  'integrity_unknown_too_long',
  'integrity_missing',
  'integrity_unknown_manifest',
  'services_ok',
  'services_unreported',
  'sensor_restart_loop',
];

describe('integrity and services (agent contract §14)', () => {
  it('every reason code has a pt-BR label', () => {
    expect(CHECK_LABEL.integrity).toBe('Integridade do agente');
    expect(CHECK_LABEL.services).toBe('Serviços do agente');
    for (const code of SELF_PROTECTION_CODES) expect(reasonText(code)).not.toBe(code);
    expect(reasonText('integrity_deviated')).toMatch(/SENSOR-TAMPER-INTEGRITY/);
    expect(reasonText('sensor_restart_loop')).toBe('O sensor reiniciou 3 vezes ou mais na última hora (laço de reinício)');
  });

  it('the breakdown shows the integrity result and the last outage in words', () => {
    const health: HealthSummary = {
      state: 'bad',
      reasons: ['integrity_deviated', 'sensor_restart_loop'],
      checks: [
        {
          key: 'integrity',
          state: 'bad',
          codes: ['integrity_deviated'],
          metrics: { integrityState: 'deviated', checkedAt: 1761300000, deviations: 1, manifestVersion: '3.1.0-dev.7', integrityError: null },
        },
        {
          key: 'services',
          state: 'warning',
          codes: ['sensor_restart_loop'],
          metrics: { sensorRestarts: 4, lastSensorDown: 1761300120, lastDownReason: 'start-limit-hit' },
        },
      ],
    };
    render(<HealthBreakdown health={health} />);
    const checks = screen.getByRole('list', { name: 'Verificações de saúde' });
    expect(within(checks).getByText('Integridade do agente')).toBeInTheDocument();
    expect(within(checks).getByText('Resultado').parentElement).toHaveTextContent('Divergente');
    expect(within(checks).getByText('Arquivos divergentes').parentElement).toHaveTextContent('1');
    expect(within(checks).getByText('Versão do manifesto assinado').parentElement).toHaveTextContent('3.1.0-dev.7');
    expect(within(checks).getByText('Reinícios do sensor na última hora').parentElement).toHaveTextContent('4');
    expect(within(checks).getByText('Motivo da última queda').parentElement).toHaveTextContent('O systemd desistiu de reiniciar');
  });
});

// Agent K5 (docs/contratos/autorreparo-autoprotecao.md): backend/openedr/device_health.py, checks "self_heal" and
// "anti_tamper".
const K5_CODES = [
  'self_heal_ok',
  'self_heal_disabled',
  'self_heal_failed',
  'self_heal_recent',
  'self_heal_blocked',
  'self_heal_unreported',
  'self_heal_state_unknown',
  'anti_tamper_active',
  'anti_tamper_detect_only',
  'anti_tamper_unavailable',
  'anti_tamper_error',
  'anti_tamper_off',
  'anti_tamper_unreported',
  'anti_tamper_state_unknown',
];

describe('self-heal and anti-tamper (agent K5)', () => {
  it('every reason code has a pt-BR label', () => {
    expect(CHECK_LABEL.self_heal).toBe('Autorreparo do agente');
    expect(CHECK_LABEL.anti_tamper).toBe('Proteção contra adulteração');
    for (const code of K5_CODES) expect(reasonText(code)).not.toBe(code);
    expect(reasonText('self_heal_failed')).toMatch(/SENSOR-SELF-HEAL-FAILED/);
  });

  it('the breakdown shows the repair decision and the anti-tamper mechanism in words', () => {
    const health: HealthSummary = {
      state: 'bad',
      reasons: ['self_heal_failed', 'anti_tamper_unavailable'],
      checks: [
        {
          key: 'self_heal',
          state: 'bad',
          codes: ['self_heal_failed'],
          metrics: { selfHealEnabled: 'true', selfHealResult: 'payload_invalid', selfHealLast: 1761300000, selfHealCount24h: 1, selfHealMax24h: 1 },
        },
        {
          key: 'anti_tamper',
          state: 'warning',
          codes: ['anti_tamper_unavailable'],
          metrics: { antiTamperMode: 'enforce', antiTamperMechanism: 'none', antiTamperState: 'unavailable', antiTamperDenied24h: 0, antiTamperAudited24h: 0 },
        },
      ],
    };
    render(<HealthBreakdown health={health} />);
    const checks = screen.getByRole('list', { name: 'Verificações de saúde' });
    expect(within(checks).getByText('Autorreparo do agente')).toBeInTheDocument();
    expect(within(checks).getByText('Última decisão do autorreparo').parentElement).toHaveTextContent('Pacote retido inválido');
    expect(within(checks).getByText('Autorreparo ligado').parentElement).toHaveTextContent('Sim');
    expect(within(checks).getByText('Modo').parentElement).toHaveTextContent('Bloqueio');
    expect(within(checks).getByText('Mecanismo').parentElement).toHaveTextContent('Nenhum');
    expect(within(checks).getByText('Estado').parentElement).toHaveTextContent('Indisponível');
  });
});

// The host clock against the platform's (backend/openedr/device_health.py, check "clock").
const CLOCK_CODES = ['clock_ok', 'clock_behind', 'clock_ahead', 'clock_ahead_refused', 'clock_unreported'];

function clockHealth(state: 'ok' | 'bad' | 'warning', code: string, skew: number): HealthSummary {
  return {
    state: state === 'ok' ? 'good' : state,
    reasons: state === 'ok' ? [] : [code],
    checks: [{ key: 'clock', state, codes: [code], metrics: { clockSkewSeconds: skew, clockSkewLimitSeconds: 120 } }],
  };
}

describe('host clock', () => {
  it('every reason code has a pt-BR label', () => {
    expect(CHECK_LABEL.clock).toBe('Relógio do host');
    for (const code of CLOCK_CODES) expect(reasonText(code)).not.toBe(code);
  });

  it('says how far off the clock is and that signed actions will be refused', () => {
    expect(clockText('clock_behind', -300, 120)).toBe('Relógio do host atrasado 300 s: ações assinadas serão recusadas');
    expect(clockText('clock_ahead_refused', 4000, 120)).toMatch(/^Relógio do host adiantado 4.000 s: ações assinadas serão recusadas$/);
    expect(clockText('clock_ahead', 300, 120)).toBe(
      'Relógio do host adiantado 300 s: ações assinadas que chegarem com menos de 180 s de validade serão recusadas',
    );
    expect(clockText('clock_ok', 3, 120)).toBeNull();
    expect(clockText('clock_behind', undefined, 120)).toBeNull();
  });

  it('the breakdown shows the measured difference in the reason', () => {
    render(<HealthBreakdown health={clockHealth('bad', 'clock_behind', -300)} />);
    const checks = screen.getByRole('list', { name: 'Verificações de saúde' });
    expect(within(checks).getByText('Relógio do host')).toBeInTheDocument();
    expect(within(checks).getByText('Relógio do host atrasado 300 s: ações assinadas serão recusadas')).toBeInTheDocument();
  });

  it("shows the agent's own measurement next to the gateway's", () => {
    const health = clockHealth('bad', 'clock_behind', -300);
    health.checks![0].metrics.agentClockSkewSeconds = -298;
    render(<HealthBreakdown health={health} />);
    expect(screen.getByText('Diferença medida pelo próprio agente (s; informativa, não decide)')).toBeInTheDocument();
    expect(screen.getByText('-298')).toBeInTheDocument();
    expect(screen.getByText('Diferença do relógio do host (s; positivo = adiantado, negativo = atrasado)')).toBeInTheDocument();
  });

  it('no eBPF sensor on Windows reads as not applicable', () => {
    expect(reasonText('sensor_not_applicable')).toMatch(/Windows não tem sensor eBPF/);
  });

  it('a policy received but not imposed (Windows) never reads as applied', () => {
    expect(reasonText('policy_not_enforced')).toBe('Política recebida e verificada, mas não imposta neste sistema');
    const health: HealthSummary = {
      state: 'good',
      reasons: [],
      checks: [
        {
          key: 'policy',
          state: 'off',
          codes: ['policy_not_enforced'],
          metrics: { revApplied: '7-abc', enforcedKinds: [], storedKinds: ['data_collection'], notEnforcedKinds: ['data_collection'] },
        },
      ],
    };
    render(<HealthBreakdown health={health} />);
    expect(screen.getByText('Política recebida e verificada, mas não imposta neste sistema')).toBeInTheDocument();
    expect(screen.queryByText('Política aplicada')).toBeNull();
    expect(screen.getByText('Tipos impostos pelo agente').nextSibling).toHaveTextContent('nenhum');
  });

  it('the action notice appears only when the clock is off, from the detail or from the list reasons', () => {
    const { rerender } = render(<ClockNotice health={clockHealth('bad', 'clock_behind', -300)} />);
    expect(screen.getByRole('status')).toHaveTextContent('Relógio do host atrasado 300 s: ações assinadas serão recusadas');
    expect(screen.getByRole('status')).toHaveTextContent('no máximo 120 s');
    rerender(<ClockNotice health={clockHealth('ok', 'clock_ok', 2)} />);
    expect(screen.queryByRole('status')).toBeNull();
    // The list carries the codes only: the static text, still saying the actions will be refused.
    const listOnly: HealthSummary = { state: 'bad', reasons: ['clock_ahead_refused'] };
    expect(clockIssue(listOnly)?.state).toBe('bad');
    rerender(<ClockNotice health={listOnly} />);
    expect(screen.getByRole('status')).toHaveTextContent('Relógio do host adiantado: ações assinadas serão recusadas');
    expect(clockIssue({ state: 'good', reasons: [] })).toBeNull();
  });
});
