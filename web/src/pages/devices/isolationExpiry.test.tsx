import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { buildPayload, ISOLATION_EXPIRY_CHOICES, supportsIsolationExpiry } from './ActionLauncher';
import { IsolationEnforcement, isolationEnforcedByAgent } from './IsolationEnforcement';

const DRAFT = {
  isolationExpiry: '',
  sql: '',
  queryId: '',
  scanName: '',
  scanPaths: '',
  clearAll: false,
  correlationId: '',
  quarantineId: '',
  commands: '',
  reason: '',
};

describe('Isolamento com prazo (expiresAt)', () => {
  it('sends a duration that the platform turns into expiresAt with its own clock', () => {
    expect(buildPayload('isolate', DRAFT)).toEqual({ payload: { enabled: true } });
    expect(buildPayload('isolate', { ...DRAFT, isolationExpiry: '14400' })).toEqual({
      payload: { enabled: true, durationSeconds: 14400 },
    });
    expect(buildPayload('release', { ...DRAFT, isolationExpiry: '3600' })).toEqual({ payload: { enabled: false } });
    // Within the backend bounds (5 minutes to 30 days).
    for (const c of ISOLATION_EXPIRY_CHOICES.filter((c) => c.value)) {
      expect(Number(c.value)).toBeGreaterThanOrEqual(300);
      expect(Number(c.value)).toBeLessThanOrEqual(30 * 86400);
    }
  });

  it('is offered only to a Windows agent that announces isolationExpiry', () => {
    const caps = { schema: '1', isolationExpiry: 'true' };
    expect(supportsIsolationExpiry({ os: 'windows', status: { capabilities: caps } })).toBe(true);
    expect(supportsIsolationExpiry({ os: 'windows', status: { capabilities: { schema: '1' } } })).toBe(false);
    expect(supportsIsolationExpiry({ os: 'windows', status: null })).toBe(false);
    expect(supportsIsolationExpiry({ os: 'linux', status: { capabilities: caps } })).toBe(false);
  });
});

describe('Imposição do isolamento relatada pelo agente', () => {
  it('names the enforcing layers, the degradation and the automatic release', () => {
    render(
      <IsolationEnforcement
        status={{ isolation: { state: 'isolated', requested: 'true', backend: 'com', degraded: 'true', expiresAt: '1800014400' } }}
      />,
    );
    expect(screen.getByText(/Imposto por: Firewall do Windows/)).toBeInTheDocument();
    expect(screen.getByText(/degradado/)).toBeInTheDocument();
    expect(screen.getByText(/Liberação automática em/)).toBeInTheDocument();
  });

  it('never reads as enforced when the agent says no layer confirmed it', () => {
    render(<IsolationEnforcement status={{ isolation: { state: 'not_enforced', requested: 'true', error: 'com_unavailable' } }} />);
    expect(screen.getByRole('alert')).toHaveTextContent('NÃO está impondo');
    expect(screen.queryByText(/Imposto por/)).not.toBeInTheDocument();
  });

  it('shows nothing for an older agent without the element', () => {
    const { container } = render(<IsolationEnforcement status={{ isolation: { state: 'isolated', since: '1' } }} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe('"Confirmado pelo agente" só com imposição', () => {
  it('reads as confirmed only when the agent reports it enforced', () => {
    expect(isolationEnforcedByAgent({ isolation: { state: 'isolated', requested: 'true' } })).toBe(true);
    expect(isolationEnforcedByAgent({ isolation: { state: 'not_enforced', requested: 'true' } })).toBe(false);
    expect(isolationEnforcedByAgent({ isolation: { state: 'not_isolated', requested: 'false' } })).toBe(false);
    expect(isolationEnforcedByAgent({ isolation: { state: 'isolated' } })).toBe(true);
    expect(isolationEnforcedByAgent(null)).toBe(true);
  });
});
