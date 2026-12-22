// The passkey side: WebAuthn in the browser, behind a small interface so that
// other authenticators can be plugged in.
import { p256 } from '@noble/curves/nist.js';
import {
  base64URLStringToBuffer,
  bufferToBase64URLString,
  startAuthentication,
  startRegistration,
} from '@simplewebauthn/browser';

export interface PasskeyAssertion {
  /** 64 bytes, r || s, low-S. */
  signature: Uint8Array;
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
}

export interface Passkey {
  /** Uncompressed secp256r1 point, 65 bytes. */
  publicKey: Uint8Array;
  rpId: string;
  /** Asks the user to approve `challenge` (32 bytes). */
  sign(challenge: Uint8Array): Promise<PasskeyAssertion>;
}

/** WebAuthn returns DER; the host wants compact low-S. */
export function derToCompact(der: Uint8Array): Uint8Array {
  const signature = p256.Signature.fromBytes(der, 'der');
  const s = signature.hasHighS() ? p256.Point.Fn.ORDER - signature.s : signature.s;
  return new p256.Signature(signature.r, s).toBytes('compact');
}

const fromBase64Url = (text: string) => new Uint8Array(base64URLStringToBuffer(text));
const toBase64Url = (data: Uint8Array) => bufferToBase64URLString(new Uint8Array(data).buffer);

/** A passkey that already exists on this device. */
export function browserPasskey(info: {
  credentialId: string;
  publicKey: Uint8Array;
  rpId: string;
}): Passkey & { credentialId: string } {
  return {
    ...info,
    async sign(challenge) {
      const result = await startAuthentication({
        optionsJSON: {
          challenge: toBase64Url(challenge),
          rpId: info.rpId,
          allowCredentials: [{ id: info.credentialId, type: 'public-key' }],
          userVerification: 'required',
        },
      });
      return {
        signature: derToCompact(fromBase64Url(result.response.signature)),
        authenticatorData: fromBase64Url(result.response.authenticatorData),
        clientDataJSON: fromBase64Url(result.response.clientDataJSON),
      };
    },
  };
}

/** Registers a new passkey (fingerprint, face or PIN). */
export async function createPasskey(options: { name: string; rpName?: string; rpId?: string }) {
  const rpId = options.rpId ?? location.hostname;
  const result = await startRegistration({
    optionsJSON: {
      rp: { id: rpId, name: options.rpName ?? 'Guardian Vault' },
      user: {
        id: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
        name: options.name,
        displayName: options.name,
      },
      // Registration challenge is unused: no attestation is checked.
      challenge: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
    },
  });
  if (!result.response.publicKey) throw new Error('the browser did not return the public key');
  // SPKI DER ends with the 65-byte uncompressed point.
  const publicKey = fromBase64Url(result.response.publicKey).slice(-65);
  return browserPasskey({ credentialId: result.id, publicKey, rpId });
}
