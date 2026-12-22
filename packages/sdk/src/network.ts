// Building, authorizing and submitting transactions. Testnet only.
import {
  BASE_FEE, Contract, Keypair, Networks, TransactionBuilder, authorizeEntry, rpc,
  scValToNative, xdr,
} from '@stellar/stellar-sdk';
import { bytes, struct } from './encoding.ts';
import { GuardianError } from './errors.ts';
import type { Passkey } from './passkey.ts';

export interface Submitted<T = unknown> {
  hash: string;
  value: T;
}

export class Network {
  readonly server: rpc.Server;
  readonly passphrase: string;
  /** Pays fees. It has no power over any vault. */
  readonly feePayer: Keypair;

  constructor(options: { rpcUrl: string; networkPassphrase: string; feePayer: Keypair }) {
    if (options.networkPassphrase !== Networks.TESTNET) {
      throw new Error('Guardian Vault is unaudited: testnet only');
    }
    this.server = new rpc.Server(options.rpcUrl);
    this.passphrase = options.networkPassphrase;
    this.feePayer = options.feePayer;
  }

  async #build(contract: string, method: string, args: xdr.ScVal[], auth?: xdr.SorobanAuthorizationEntry[]) {
    const account = await this.server.getAccount(this.feePayer.publicKey());
    const builder = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: this.passphrase });
    let operation = new Contract(contract).call(method, ...args);
    if (auth) {
      const call = operation.body;
      if (call.type !== 'invokeHostFunction') throw new Error('unexpected operation');
      operation = new xdr.Operation({
        sourceAccount: operation.sourceAccount,
        body: xdr.OperationBody.invokeHostFunction(
          new xdr.InvokeHostFunctionOp({ hostFunction: call.invokeHostFunctionOp.hostFunction, auth }),
        ),
      });
    }
    return builder.addOperation(operation).setTimeout(120).build();
  }

  async #simulate(tx: Awaited<ReturnType<TransactionBuilder['build']>>, account?: string) {
    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) throw GuardianError.from(sim.error, sim.events, account);
    return sim;
  }

  /** Runs a read-only call. */
  async view(contract: string, method: string, args: xdr.ScVal[] = []): Promise<any> {
    const sim = await this.#simulate(await this.#build(contract, method, args));
    return scValToNative(sim.result!.retval);
  }

  /**
   * Submits a call. With `passkey`, the authorization the call needs from
   * `passkey.account` is signed by that passkey.
   */
  async submit(
    contract: string,
    method: string,
    args: xdr.ScVal[],
    passkey?: { account: string; key: Passkey },
  ): Promise<Submitted<any>> {
    let tx = await this.#build(contract, method, args);
    let sim = await this.#simulate(tx);

    if (passkey) {
      const validUntil = sim.latestLedger + 60;
      const auth = await Promise.all(
        (sim.result?.auth ?? []).map((entry) =>
          authorizeEntry(
            entry,
            async (_preimage, payload) => ({
              signatureScVal: await passkeySignature(passkey.key, payload),
              address: passkey.account,
            }),
            validUntil,
            this.passphrase,
          ),
        ),
      );
      // Simulate again so that the cost of __check_auth is included, and so
      // that the contract's rules are applied before paying any fee.
      tx = await this.#build(contract, method, args, auth);
      sim = await this.#simulate(tx, passkey.account);
    }

    const ready = rpc.assembleTransaction(tx, sim).build();
    ready.sign(this.feePayer);
    const sent = await this.server.sendTransaction(ready);
    if (sent.status === 'ERROR') throw new GuardianError('Unknown', 'the network rejected the transaction');
    const done = await this.server.pollTransaction(sent.hash, { attempts: 30 });
    if (done.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
      throw new GuardianError('Unknown', `transaction ${done.status}: ${sent.hash}`);
    }
    return { hash: sent.hash, value: done.returnValue && scValToNative(done.returnValue) };
  }
}

async function passkeySignature(passkey: Passkey, payload: Uint8Array): Promise<xdr.ScVal> {
  const assertion = await passkey.sign(payload);
  return struct({
    authenticator_data: bytes(assertion.authenticatorData),
    client_data: bytes(assertion.clientDataJSON),
    signature: bytes(assertion.signature),
  });
}
