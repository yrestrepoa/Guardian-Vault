// A passkey held in memory, for automated tests. Never use it for real funds:
// it asks nobody for approval.
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from './encoding.ts';
import type { Passkey } from './passkey.ts';

export function softwarePasskey(rpId = 'localhost'): Passkey {
  const secretKey = p256.utils.randomSecretKey();
  return {
    publicKey: p256.getPublicKey(secretKey, false),
    rpId,
    async sign(challenge) {
      const rpIdHash = sha256(new TextEncoder().encode(rpId));
      // Flags: user present and user verified. Counter: 0.
      const authenticatorData = new Uint8Array([...rpIdHash, 0x05, 0, 0, 0, 0]);
      const base64url = btoa(String.fromCharCode(...challenge))
        .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
      const clientDataJSON = new TextEncoder().encode(
        JSON.stringify({ type: 'webauthn.get', challenge: base64url, origin: `http://${rpId}` }),
      );
      const signed = new Uint8Array([...authenticatorData, ...sha256(clientDataJSON)]);
      return { signature: p256.sign(signed, secretKey), authenticatorData, clientDataJSON };
    },
  };
}
