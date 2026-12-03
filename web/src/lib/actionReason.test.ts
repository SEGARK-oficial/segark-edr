import { describe, expect, it } from 'vitest';
import { actionReason, MAX_REASON, MIN_REASON, reasonLabel, reasonRequired, routineReason } from './actionReason';

describe('which actions ask for a reason', () => {
  it('high-impact and unknown kinds require the operator\'s reason', () => {
    for (const kind of ['Isolation', 'QuarantineRestore', 'QuarantineDelete', 'RunCommands', 'SomethingNew']) {
      expect(reasonRequired(kind)).toBe(true);
      expect(reasonLabel(kind)).toBe('Motivo (fica na auditoria)');
      expect(actionReason(kind, '  contenção do surto ')).toBe('contenção do surto');
    }
  });

  it('routine kinds send a descriptive reason that the API accepts, plus the optional comment', () => {
    for (const kind of ['ScanNow', 'ThreatClear', 'UpdateNow', 'LiveQuery', 'Cancel', 'LiveDiscover']) {
      expect(reasonRequired(kind)).toBe(false);
      expect(reasonLabel(kind)).toMatch(/^Comentário \(opcional/);
      const reason = actionReason(kind, '');
      expect(reason.length).toBeGreaterThanOrEqual(MIN_REASON);
      expect(reason).toMatch(/\(rotina, pelo console\)$/);
    }
    expect(routineReason('ScanNow', 'IR-12')).toBe('Varredura antivírus sob demanda (rotina, pelo console). Comentário: IR-12');
    expect(routineReason('LiveDiscover', '', 'Mineradores')).toBe('Consulta Live Discover de leitura: Mineradores (rotina, pelo console)');
    expect(routineReason('ScanNow', 'x'.repeat(2000))).toHaveLength(MAX_REASON);
  });

  it('a long comment or query name never breaks the API limit, a character or the routine marker', () => {
    const emoji = '🛡️'.repeat(400);
    for (const [comment, subject] of [
      [emoji, undefined],
      ['x'.repeat(2000), 'q'.repeat(300)],
      ['ação ' + '🔥'.repeat(600), 'Consulta é longa'],
    ] as const) {
      const reason = routineReason('LiveDiscover', comment, subject);
      expect(Array.from(reason).length).toBeLessThanOrEqual(MAX_REASON);
      expect(reason).toContain('(rotina, pelo console). Comentário: ');
      expect(reason.endsWith('…')).toBe(true);
      // No lone surrogate: re-encoding is lossless.
      expect(new TextDecoder().decode(new TextEncoder().encode(reason))).toBe(reason);
    }
    expect(routineReason('LiveDiscover', '', 'q'.repeat(300))).toContain(`${'q'.repeat(79)}… (rotina`);
  });
});
