import { createHash, createHmac } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** TOTP (RFC 6238): HMAC-SHA1, 30-second steps, 6 digits, the parameters the console enrolls. */
export const PERIOD_S = 30;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(input: string): Buffer {
  const clean = input.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    const index = ALPHABET.indexOf(ch);
    if (index < 0) throw new Error('E2E_MFA_SECRET is not valid base32');
    value = ((value << 5) | index) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function totpStep(nowMs: number = Date.now()): number {
  return Math.floor(nowMs / 1000 / PERIOD_S);
}

export function totp(secret: Buffer, step: number, digits = 6): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', secret).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const value = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 10 ** digits).padStart(digits, '0');
}

/**
 * A code the server will accept: it never accepts the same step twice, so when the last accepted
 * step is the current one, wait for the next step before computing the code.
 */
export async function freshTotp(
  secret: Buffer,
  lastUsedStep: number | null,
  sleep: (ms: number) => Promise<void>,
  now: () => number = Date.now,
): Promise<{ code: string; step: number }> {
  let step = totpStep(now());
  if (lastUsedStep !== null && step <= lastUsedStep) {
    await sleep(Math.max(0, (lastUsedStep + 1) * PERIOD_S * 1000 - now() + 250));
    step = Math.max(totpStep(now()), lastUsedStep + 1);
  }
  return { code: totp(secret, step), step };
}

/** Last accepted step, remembered between runs (another run may have logged in seconds ago). */
function stateFile(key: string): string {
  return join(tmpdir(), `openedr-e2e-totp-${createHash('sha256').update(key).digest('hex').slice(0, 16)}.json`);
}

export function loadLastStep(key: string): number | null {
  try {
    const value = JSON.parse(readFileSync(stateFile(key), 'utf8')) as { step?: unknown };
    return typeof value.step === 'number' ? value.step : null;
  } catch {
    return null;
  }
}

export function saveLastStep(key: string, step: number): void {
  try {
    writeFileSync(stateFile(key), JSON.stringify({ step }), { mode: 0o600 });
  } catch {
    // best effort: the in-run logic still waits for a new step after a refusal
  }
}
