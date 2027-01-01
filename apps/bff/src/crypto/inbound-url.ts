import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';

export function hash(value: string | string[]) {
  const input = typeof value === 'string' ? value : JSON.stringify(value);
  return createHash('sha256').update(input).digest('hex');
}

export async function readKey(signal: AbortSignal) {
  try {
    const key = await readFile(process.env.BFF_W25_KEY_V1_FILE ?? '', { signal });
    if (key.length === 32) return key;
  } catch {
    // Do not expose the mount or filesystem error.
  }
  throw 'key';
}

function decode(value: string) {
  const bytes = Buffer.from(value, 'base64url');
  if (!bytes.length || bytes.toString('base64url') !== value) throw 'key';
  return bytes;
}

export function seal(url: string, key: Buffer, binding: string[]) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(JSON.stringify(['w25', 'v1', 'k1', ...binding])));
  const data = Buffer.concat([cipher.update(url, 'utf8'), cipher.final()]);
  return `v1.k1.${[iv, cipher.getAuthTag(), data].map(b => b.toString('base64url')).join('.')}`;
}

export function open(box: string, key: Buffer, binding: string[]) {
  try {
    if (box.length > 2800 || !box.startsWith('v1.k1.')) throw 'key';
    const parts = box.slice(6).split('.').map(decode);
    const [iv, tag, data] = parts;
    if (parts.length !== 3 || iv.length !== 12 || tag.length !== 16) throw 'key';
    const cipher = createDecipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(JSON.stringify(['w25', 'v1', 'k1', ...binding])));
    cipher.setAuthTag(tag);
    return Buffer.concat([cipher.update(data), cipher.final()]).toString('utf8');
  } catch {
    throw 'key';
  }
}
