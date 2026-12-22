// XDR values exactly as the contracts expect them.
import { Address, hash, nativeToScVal, xdr } from '@stellar/stellar-sdk';

/** Message domain and FIPS 204 context string. Must match the contract. */
export const DOMAIN = new TextEncoder().encode('guardian-vault:v1');

export const bytes = (data: Uint8Array) => xdr.ScVal.scvBytes(data as never);
export const symbol = (name: string) => xdr.ScVal.scvSymbol(name);
export const vec = (items: xdr.ScVal[]) => xdr.ScVal.scvVec(items);
export const u64 = (value: bigint) => nativeToScVal(value, { type: 'u64' });
export const i128 = (value: bigint) => nativeToScVal(value, { type: 'i128' });
export const address = (id: string) => new Address(id).toScVal();
export const sha256 = (data: Uint8Array) => new Uint8Array(hash(data as never));

/** A contract struct: a map with symbol keys in alphabetical order. */
export const struct = (fields: Record<string, xdr.ScVal>) =>
  xdr.ScVal.scvMap(
    Object.keys(fields)
      .sort()
      .map((name) => new xdr.ScMapEntry({ key: symbol(name), val: fields[name]! })),
  );

/** XDR of `(domain, network id, account, operation, args, nonce, expires_at)`. */
export function actionMessage(action: {
  networkPassphrase: string;
  account: string;
  operation: string;
  args: xdr.ScVal[];
  nonce: bigint;
  expiresAt: bigint;
}): Uint8Array {
  const value = vec([
    bytes(DOMAIN),
    bytes(sha256(new TextEncoder().encode(action.networkPassphrase))),
    address(action.account),
    symbol(action.operation),
    vec(action.args),
    u64(action.nonce),
    u64(action.expiresAt),
  ]);
  return new Uint8Array(value.toXDR());
}
