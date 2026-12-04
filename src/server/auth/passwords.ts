import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';

const KEY_LEN = 64;
const MIN_PASSWORD_LENGTH = 12;
const V2_COST = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function deriveScrypt(password: string, salt: string, keyLen: number, options?: { N: number; r: number; p: number; maxmem: number }): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const cb = (err: Error | null, derived: Buffer) => {
      if (err) reject(err);
      else resolve(derived);
    };
    if (options) {
      scrypt(password, salt, keyLen, options, cb);
    } else {
      scrypt(password, salt, keyLen, cb);
    }
  });
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16).toString('hex');
  const derived = await deriveScrypt(password, salt, KEY_LEN, V2_COST);
  return `scrypt$2$N=${V2_COST.N},r=${V2_COST.r},p=${V2_COST.p}$${salt}$${derived.toString('hex')}`;
}

export function needsRehash(stored: string): boolean {
  return !stored.startsWith(`scrypt$2$N=${V2_COST.N},r=${V2_COST.r},p=${V2_COST.p}$`);
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const v2 = /^scrypt\$2\$N=(\d+),r=(\d+),p=(\d+)\$([0-9a-f]+)\$([0-9a-f]+)$/.exec(stored);
  if (v2) {
    const [, nStr, rStr, pStr, salt, hashHex] = v2;
    const N = Number(nStr);
    const r = Number(rStr);
    const p = Number(pStr);
    if (!Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p) || N < 1024 || N > 1048576 || r < 1 || p < 1) {
      return false;
    }
    const expected = Buffer.from(hashHex, 'hex');
    const derived = await deriveScrypt(password, salt, expected.length, { N, r, p, maxmem: 128 * 1024 * 1024 });
    return expected.length === derived.length && timingSafeEqual(derived, expected);
  }

  const v1 = /^scrypt\$1\$([0-9a-f]+)\$([0-9a-f]+)$/.exec(stored);
  if (!v1) return false;
  const [, salt, hashHex] = v1;
  const expected = Buffer.from(hashHex, 'hex');
  const derived = await deriveScrypt(password, salt, expected.length);
  return expected.length === derived.length && timingSafeEqual(derived, expected);
}

export function validatePasswordStrength(password: string): string | null {
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`;
  }
  return null;
}
