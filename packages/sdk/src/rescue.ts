// The rescue file: an ML-DSA seed encrypted with a password, using WebCrypto
// (PBKDF2-SHA256 and AES-256-GCM).
import { PqKey } from './pq.ts';

const ITERATIONS = 600_000;

export interface RescueFile {
  format: 'guardian-vault-rescue';
  version: 1;
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
}

const toBase64 = (data: Uint8Array) => btoa(String.fromCharCode(...data));
const fromBase64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

async function deriveKey(password: string, salt: Uint8Array<ArrayBuffer>, iterations: number) {
  const material = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function exportRescueFile(key: PqKey, password: string): Promise<RescueFile> {
  if (password.length < 12) throw new Error('use a password of at least 12 characters');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aes = await deriveKey(password, salt, ITERATIONS);
  const seed = new Uint8Array(key.seed);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, seed));
  return {
    format: 'guardian-vault-rescue',
    version: 1,
    iterations: ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext),
  };
}

export async function importRescueFile(file: RescueFile, password: string): Promise<PqKey> {
  if (file.format !== 'guardian-vault-rescue' || file.version !== 1) {
    throw new Error('not a Guardian Vault rescue file');
  }
  const aes = await deriveKey(password, fromBase64(file.salt), file.iterations);
  const seed = await crypto.subtle
    .decrypt({ name: 'AES-GCM', iv: fromBase64(file.iv) }, aes, fromBase64(file.ciphertext))
    .catch(() => {
      throw new Error('wrong password or damaged rescue file');
    });
  return PqKey.fromSeed(new Uint8Array(seed));
}
