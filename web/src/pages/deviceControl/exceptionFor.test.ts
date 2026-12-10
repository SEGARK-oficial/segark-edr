import { describe, expect, it } from 'vitest';
import { exceptionId, scopesFor, withException } from './exceptionFor';

const KINGSTON = { vid: '0951', pid: '1666', serial: '001A', instance_id: 'USB\\VID_0951&PID_1666\\001A', name: 'Kingston DataTraveler' };
const content = (exceptions: unknown[] = []) => ({ device_control: { v: 2, mode: 'enforce', defaults: {}, exceptions } });

describe('exception from a peripheral seen on the hosts', () => {
  it('offers the unit (serial) before the model, and the instance id only without a VID', () => {
    expect(scopesFor(KINGSTON)).toEqual(['unit', 'model']);
    expect(scopesFor({ ...KINGSTON, serial: null })).toEqual(['model']);
    expect(scopesFor({ vid: null, pid: null, serial: null, instance_id: 'BTHENUM\\X', name: null })).toEqual(['instance']);
  });

  it('adds an exception for the unit with an id from the label, keeping the other exceptions', () => {
    const other = { id: 'yubikey', vid: '1050', access: 'allow' };
    const r = withException(content([other]), { peripheral: KINGSTON, scope: 'unit', access: 'allow', label: 'Pendrive da Ana (TI)' });
    expect(r.replaced).toBe(false);
    expect(r.problems).toEqual([]);
    expect(r.exception).toEqual({ id: 'pendrive-da-ana-ti', vid: '0951', pid: '1666', serial: '001A', access: 'allow', label: 'Pendrive da Ana (TI)' });
    expect((r.content.device_control as { exceptions: unknown[] }).exceptions).toEqual([other, r.exception]);
  });

  it('updates the exception that already names the same hardware instead of adding a second one', () => {
    const existing = { id: 'kingston-ti', vid: '0951', pid: '1666', access: 'allow', label: 'Pendrives da TI' };
    const r = withException(content([existing]), { peripheral: KINGSTON, scope: 'model', access: 'read_only', label: 'Pendrives da TI', expiresAt: 1800000000 });
    expect(r.replaced).toBe(true);
    expect((r.content.device_control as { exceptions: unknown[] }).exceptions).toEqual([
      { id: 'kingston-ti', vid: '0951', pid: '1666', access: 'read_only', label: 'Pendrives da TI', expires_at: 1800000000 },
    ]);
  });

  it('never changes the content it received', () => {
    const before = content([]);
    withException(before, { peripheral: KINGSTON, scope: 'unit', access: 'block', label: 'x' });
    expect(before.device_control.exceptions).toEqual([]);
  });

  it('ids follow the agent rule and do not collide', () => {
    expect(exceptionId('Câmera  da sala #2', [])).toBe('camera-da-sala-2');
    expect(exceptionId('Câmera', [{ id: 'camera' }, { id: 'camera-2' }])).toBe('camera-3');
    expect(exceptionId('***', [])).toBe('dispositivo');
  });
});
