import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { MitrePills } from '../pages/queries/Cells';
import { mitreCanonical, mitreName, mitreShown, mitreTitle, tacticName } from './mitre';

// ATT&CK v20.1 (backend/openedr/attack.py; backend/tests/test_attack.py pins these maps to the official bundle).
describe('ATT&CK v20.1 in the console', () => {
  it('turns an id v19 revoked into its successor and leaves active and unknown ids as they came', () => {
    expect(mitreCanonical('T1562.001')).toBe('T1685');
    expect(mitreCanonical('T1562')).toBe('T1685');
    expect(mitreCanonical('T1562.004')).toBe('T1686');
    expect(mitreCanonical('T1562.012')).toBe('T1685.004');
    expect(mitreCanonical('T1070.001')).toBe('T1685.005');
    expect(mitreCanonical('T1070.002')).toBe('T1685.006');
    expect(mitreCanonical(' t1562.001 ')).toBe('T1685');
    expect(mitreCanonical('T1685')).toBe('T1685');
    expect(mitreCanonical('T1059.004')).toBe('T1059.004');
    expect(mitreCanonical('T9999')).toBe('T9999');
  });

  it('names a revoked id after its successor, and the new techniques', () => {
    expect(mitreName('T1562.001')).toBe('Disable or Modify Tools');
    expect(mitreName('T1685')).toBe('Disable or Modify Tools');
    expect(mitreName('T1562.004')).toBe('Disable or Modify System Firewall');
    expect(mitreName('T1686.003')).toBe('Windows Host Firewall');
    expect(mitreName('T1685.007')).toBe('Impair Autonomous Defenses');
    expect(mitreName('T1698')).toBe('Indirect Prompt Injection');
    expect(mitreName('T1699')).toBe('Direct Prompt Injection');
    expect(mitreName('T1700')).toBe('AI-Enabled Exfiltration');
    expect(mitreName('T1608.007')).toBe('AI Result Poisoning');
    // renamed in v20.1 with the same id (agent contract §29.2)
    expect(mitreName('T1219')).toBe('Remote Access Tools');
    expect(mitreName('T1211')).toBe('Exploitation for Stealth');
    expect(mitreName('T1222.002')).toBe('Linux and Mac Permissions');
    expect(tacticName('TA0005')).toBe('Stealth');
    expect(tacticName('TA0112')).toBe('Defense Impairment');
    expect(tacticName('TA9999')).toBeNull();
  });

  it('shows one canonical id per technique and says which former ids were received', () => {
    expect(mitreShown(['T1562.001', 'T1685', 'T1562', 'T1059'])).toEqual([
      { id: 'T1685', from: ['T1562.001', 'T1562'] },
      { id: 'T1059', from: [] },
    ]);
    expect(mitreTitle('T1685', ['T1562.001'])).toBe('Disable or Modify Tools · recebido como T1562.001 (ATT&CK v18.1)');
    expect(mitreTitle('T1685')).toBe('Disable or Modify Tools');
    expect(mitreTitle('T9999')).toBeUndefined();
  });

  it('a data lake cell of an agent on v18.1 shows the v20.1 technique with its name', () => {
    render(<MitrePills ids={['T1562.001', 'T1685', 'T1059']} names />);
    const pill = screen.getByTitle('Disable or Modify Tools · recebido como T1562.001 (ATT&CK v18.1)');
    expect(pill).toHaveTextContent('T1685 Disable or Modify Tools');
    expect(screen.getAllByText('T1685')).toHaveLength(1);
    expect(screen.queryByText('T1562.001')).toBeNull();
    expect(screen.getByTitle('Command and Scripting Interpreter')).toHaveTextContent('T1059');
  });
});
