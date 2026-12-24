import { Keypair, xdr } from '@stellar/stellar-sdk';
import {
  actionMessage, address, bytes, i128, sha256, struct, u64, vec,
} from './encoding.ts';
import { Network, type Submitted } from './network.ts';
import type { Passkey } from './passkey.ts';
import type { PqKey } from './pq.ts';
import { TESTNET } from './testnet.ts';

/** The token's smallest unit: 7 decimals. */
export const UNIT = 10_000_000n;

export interface AccountOptions {
  passkey: Passkey;
  /** ML-DSA-65 public keys (1952 bytes). Only their hashes go on chain. */
  owner: Uint8Array;
  guardians: [Uint8Array, Uint8Array, Uint8Array];
  dailyLimit: bigint;
  daySeconds?: bigint;
  paymentDelay?: bigint;
  recoveryDelay?: bigint;
}

export class GuardianVault {
  readonly network: Network;
  readonly factory: string;
  readonly token: string;

  constructor(options: {
    feePayer?: Keypair;
    rpcUrl?: string;
    networkPassphrase?: string;
    factory?: string;
    token?: string;
  } = {}) {
    this.network = new Network({
      rpcUrl: options.rpcUrl ?? TESTNET.rpcUrl,
      networkPassphrase: options.networkPassphrase ?? TESTNET.networkPassphrase,
      feePayer: options.feePayer ?? Keypair.random(),
    });
    this.factory = options.factory ?? TESTNET.factory;
    this.token = options.token ?? TESTNET.token;
  }

  /** Funds the fee payer with testnet XLM. Call once for a new fee payer. */
  async fundFeePayer(): Promise<void> {
    await this.network.server.requestAirdrop(this.network.feePayer.publicKey());
  }

  async createAccount(options: AccountOptions): Promise<GuardianAccount & { created: Submitted }> {
    const config = struct({
      daily_limit: i128(options.dailyLimit),
      day_seconds: u64(options.daySeconds ?? 86_400n),
      guardians: vec(options.guardians.map((key) => bytes(sha256(key)))),
      owner_key_hash: bytes(sha256(options.owner)),
      passkey: bytes(options.passkey.publicKey),
      payment_delay: u64(options.paymentDelay ?? 86_400n),
      recovery_delay: u64(options.recoveryDelay ?? 172_800n),
      rp_id_hash: bytes(sha256(new TextEncoder().encode(options.passkey.rpId))),
      token: address(this.token),
    });
    const salt = bytes(crypto.getRandomValues(new Uint8Array(32)));
    const created = await this.network.submit(this.factory, 'create_account', [config, salt]);
    const account = new GuardianAccount(this, String(created.value), options.passkey);
    return Object.assign(account, { created });
  }

  account(id: string, passkey: Passkey): GuardianAccount {
    return new GuardianAccount(this, id, passkey);
  }

  /** Testnet faucet of the test token. */
  mint(to: string, amount: bigint) {
    return this.network.submit(this.token, 'mint', [address(to), i128(amount)]);
  }

  balance(of: string): Promise<bigint> {
    return this.network.view(this.token, 'balance', [address(of)]);
  }
}

export interface AccountState {
  balance: bigint;
  dailyLimit: bigint;
  spentToday: bigint;
  frozen: boolean;
  recovery: { readyAt: bigint } | null;
}

export class GuardianAccount {
  readonly vault: GuardianVault;
  readonly id: string;
  /** The passkey used to sign. Replace it after a recovery. */
  passkey: Passkey;

  constructor(vault: GuardianVault, id: string, passkey: Passkey) {
    this.vault = vault;
    this.id = id;
    this.passkey = passkey;
  }

  get #network() {
    return this.vault.network;
  }

  #withPasskey(contract: string, method: string, args: xdr.ScVal[]) {
    return this.#network.submit(contract, method, args, { account: this.id, key: this.passkey });
  }

  // ---- Passkey ----------------------------------------------------------

  /** Pays within the daily limit. */
  pay(to: string, amount: bigint) {
    return this.#withPasskey(this.vault.token, 'transfer', [address(this.id), address(to), i128(amount)]);
  }

  /** Queues a payment above the limit. Returns its id. */
  async proposePayment(to: string, amount: bigint): Promise<bigint> {
    const result = await this.#withPasskey(this.id, 'propose_payment', [address(to), i128(amount)]);
    return BigInt(result.value);
  }

  executePayment(id: bigint) {
    return this.#network.submit(this.id, 'execute_payment', [u64(id)]);
  }

  // ---- ML-DSA -----------------------------------------------------------

  /** Signs one action; the result is valid for 10 minutes and one use. */
  async #authorize(key: PqKey, operation: string, args: xdr.ScVal[]): Promise<xdr.ScVal> {
    const nonce = BigInt(await this.#network.view(this.id, 'nonce', [bytes(key.hash)]));
    const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
    const message = actionMessage({
      networkPassphrase: this.#network.passphrase,
      account: this.id,
      operation,
      args,
      nonce,
      expiresAt,
    });
    return struct({
      expires_at: u64(expiresAt),
      nonce: u64(nonce),
      public_key: bytes(key.publicKey),
      signature: bytes(key.sign(message)),
    });
  }

  async approvePayment(id: bigint, guardian: PqKey) {
    const payment = await this.#network.view(this.id, 'payment', [u64(id)]);
    if (!payment) throw new Error(`no pending payment ${id}`);
    const args = [u64(id), address(payment.to), i128(payment.amount)];
    const auth = await this.#authorize(guardian, 'approve_payment', args);
    return this.#network.submit(this.id, 'approve_payment', [u64(id), auth]);
  }

  async cancelPayment(id: bigint, key: PqKey) {
    const auth = await this.#authorize(key, 'cancel_payment', [u64(id)]);
    return this.#network.submit(this.id, 'cancel_payment', [u64(id), auth]);
  }

  async freeze(guardian: PqKey) {
    return this.#network.submit(this.id, 'freeze', [await this.#authorize(guardian, 'freeze', [])]);
  }

  /** The owner unfreezes alone; guardians need two calls. */
  async unfreeze(key: PqKey) {
    return this.#network.submit(this.id, 'unfreeze', [await this.#authorize(key, 'unfreeze', [])]);
  }

  async approveRecovery(guardian: PqKey, keys: { passkey: Passkey; owner: Uint8Array }) {
    const passkey = bytes(keys.passkey.publicKey);
    const owner = bytes(sha256(keys.owner));
    const auth = await this.#authorize(guardian, 'approve_recovery', [passkey, owner]);
    return this.#network.submit(this.id, 'approve_recovery', [
      struct({ owner_key_hash: owner, passkey }),
      auth,
    ]);
  }

  executeRecovery() {
    return this.#network.submit(this.id, 'execute_recovery', []);
  }

  async cancelRecovery(owner: PqKey) {
    const auth = await this.#authorize(owner, 'cancel_recovery', []);
    return this.#network.submit(this.id, 'cancel_recovery', [auth]);
  }

  async setKeys(owner: PqKey, keys: { passkey: Passkey; owner: Uint8Array }) {
    const passkey = bytes(keys.passkey.publicKey);
    const ownerHash = bytes(sha256(keys.owner));
    const auth = await this.#authorize(owner, 'set_keys', [passkey, ownerHash]);
    return this.#network.submit(this.id, 'set_keys', [
      struct({ owner_key_hash: ownerHash, passkey }),
      auth,
    ]);
  }

  async setDailyLimit(owner: PqKey, limit: bigint) {
    const auth = await this.#authorize(owner, 'set_daily_limit', [i128(limit)]);
    return this.#network.submit(this.id, 'set_daily_limit', [i128(limit), auth]);
  }

  async setGuardians(owner: PqKey, guardians: [Uint8Array, Uint8Array, Uint8Array]) {
    const list = vec(guardians.map((key) => bytes(sha256(key))));
    const auth = await this.#authorize(owner, 'set_guardians', [list]);
    return this.#network.submit(this.id, 'set_guardians', [list, auth]);
  }

  /** Sends out a token other than the vault's own. */
  async withdrawOther(owner: PqKey, token: string, to: string, amount: bigint) {
    const args = [address(token), address(to), i128(amount)];
    const auth = await this.#authorize(owner, 'withdraw_other', args);
    return this.#network.submit(this.id, 'withdraw_other', [...args, auth]);
  }

  // ---- State ------------------------------------------------------------

  async state(): Promise<AccountState> {
    const view = (method: string) => this.#network.view(this.id, method);
    const [balance, config, spent, frozen, recovery] = await Promise.all([
      this.vault.balance(this.id),
      view('config'),
      view('spent'),
      view('is_frozen'),
      view('recovery'),
    ]);
    return {
      balance,
      dailyLimit: config.daily_limit,
      spentToday: spent.amount,
      frozen,
      recovery: recovery ? { readyAt: recovery.ready_at } : null,
    };
  }
}
