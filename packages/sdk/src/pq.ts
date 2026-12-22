// ML-DSA-65 keys (FIPS 204), using @noble/post-quantum. That library has not
// been independently audited.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { DOMAIN, sha256 } from './encoding.ts';

export class PqKey {
  /** 32 bytes from which the key pair is derived. Secret. */
  readonly seed: Uint8Array;
  readonly publicKey: Uint8Array;
  #secretKey: Uint8Array;

  private constructor(seed: Uint8Array) {
    const pair = ml_dsa65.keygen(seed);
    this.seed = seed;
    this.publicKey = pair.publicKey;
    this.#secretKey = pair.secretKey;
  }

  static generate(): PqKey {
    return new PqKey(crypto.getRandomValues(new Uint8Array(32)));
  }

  static fromSeed(seed: Uint8Array): PqKey {
    if (seed.length !== 32) throw new Error('an ML-DSA seed is 32 bytes');
    return new PqKey(seed.slice());
  }

  /** What the contract stores for this key. */
  get hash(): Uint8Array {
    return sha256(this.publicKey);
  }

  sign(message: Uint8Array): Uint8Array {
    return ml_dsa65.sign(message, this.#secretKey, { context: DOMAIN });
  }
}
