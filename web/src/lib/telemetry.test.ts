import { describe, expect, it } from 'vitest';
import { cmdlineQuality, idOrUnknown } from './telemetry';

describe('telemetria incompleta', () => {
  it('tells a whole command line from the fragments older agents send', () => {
    // what the production Docker host showed: the image only, or one lone argument
    expect(cmdlineQuality('/usr/bin/wget', '/usr/bin/wget')).toBe('incomplete');
    expect(cmdlineQuality('/usr/bin/runc', '--root')).toBe('incomplete');
    expect(cmdlineQuality('/usr/bin/wget', 'wget')).toBe('incomplete');
    expect(cmdlineQuality('/usr/bin/wget', '')).toBe('missing');
    expect(cmdlineQuality('/usr/bin/wget', '/usr/bin/wget -q -O /tmp/x http://203.0.113.9/a')).toBe('complete');
    expect(cmdlineQuality('/usr/bin/runc', 'runc --root /run/docker/runtime-runc/moby create')).toBe('complete');
    expect(cmdlineQuality('/bin/sh', 'sh -c "echo ok"')).toBe('complete');
    expect(cmdlineQuality('', 'python3 app.py')).toBe('complete');
  });

  it('the 32-bit "not sent" id reads as words', () => {
    expect(idOrUnknown('4294967295')).toBe('não informado');
    expect(idOrUnknown(4294967295)).toBe('não informado');
    expect(idOrUnknown('0')).toBe('0');
    expect(idOrUnknown('1000')).toBe('1000');
  });
});
