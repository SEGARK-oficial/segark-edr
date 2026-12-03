// @vitest-environment node
import { describe, expect, it, vi } from 'vitest';
import { base32Decode, freshTotp, totp, totpStep } from './totp';

// RFC 6238 appendix B (SHA-1): secret "12345678901234567890".
const RFC_SECRET = Buffer.from('12345678901234567890', 'ascii');

describe('TOTP helper of the e2e spec', () => {
  it('matches the RFC 6238 SHA-1 test vectors', () => {
    const vectors: [number, string][] = [
      [59, '94287082'],
      [1111111109, '07081804'],
      [1111111111, '14050471'],
      [1234567890, '89005924'],
      [2000000000, '69279037'],
      [20000000000, '65353130'],
    ];
    for (const [t, expected] of vectors) {
      expect(totp(RFC_SECRET, totpStep(t * 1000), 8)).toBe(expected);
    }
    expect(totp(RFC_SECRET, totpStep(59_000))).toBe('287082'); // the 6-digit form the server uses
  });

  it('decodes base32 with or without padding, spaces and lower case', () => {
    expect(base32Decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ').equals(RFC_SECRET)).toBe(true);
    expect(base32Decode('gezd gnbv gy3t qojq gezd gnbv gy3t qojq').equals(RFC_SECRET)).toBe(true);
    expect(base32Decode('MZXW6===').toString()).toBe('foo');
    expect(() => base32Decode('not base32!')).toThrow(/base32/);
  });

  it('never reuses the last accepted step: waits for the next one', async () => {
    let clock = 1_700_000_020_000; // 10 s into a 30-s step (1_700_000_010 s is a step boundary)
    const sleep = vi.fn(async (ms: number) => {
      clock += ms;
    });
    const now = () => clock;
    const current = totpStep(clock);

    const fresh = await freshTotp(RFC_SECRET, current - 1, sleep, now);
    expect(sleep).not.toHaveBeenCalled();
    expect(fresh).toEqual({ step: current, code: totp(RFC_SECRET, current) });

    const next = await freshTotp(RFC_SECRET, current, sleep, now);
    expect(sleep).toHaveBeenCalledTimes(1);
    expect(sleep.mock.calls[0][0]).toBe(20_250);
    expect(next.step).toBe(current + 1);
    expect(next.code).toBe(totp(RFC_SECRET, current + 1));
  });
});
