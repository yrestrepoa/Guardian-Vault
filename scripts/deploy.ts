// Deploys the factory and the test token to testnet, then creates one sample
// account and freezes/unfreezes it with ML-DSA signatures made in TypeScript.
// The fee payer and sample keys are throwaway and never written to disk: none
// of the deployed contracts has an admin.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  Address, BASE_FEE, Contract, Keypair, Networks, Operation, TransactionBuilder,
  hash, nativeToScVal, rpc, scValToNative, xdr,
} from '@stellar/stellar-sdk';

const PASSPHRASE = Networks.TESTNET;
const DOMAIN = new TextEncoder().encode('guardian-vault:v1');
const UNIT = 10_000_000n;

const server = new rpc.Server('https://soroban-testnet.stellar.org');
const payer = Keypair.random();

const bytes = (data: Uint8Array) => xdr.ScVal.scvBytes(Buffer.from(data));
const sha256 = (data: Uint8Array) => hash(Buffer.from(data));
const u64 = (value: bigint) => nativeToScVal(value, { type: 'u64' });
const i128 = (value: bigint) => nativeToScVal(value, { type: 'i128' });
const address = (id: string) => new Address(id).toScVal();
/** A contract struct: a map with symbol keys in alphabetical order. */
const struct = (fields: Record<string, xdr.ScVal>) =>
  xdr.ScVal.scvMap(Object.keys(fields).sort().map((name) =>
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(name), val: fields[name] })));

const transactions: Record<string, string> = {};

async function send(label: string, op: xdr.Operation) {
  const account = await server.getAccount(payer.publicKey());
  const tx = new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(op).setTimeout(120).build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`${label}: ${sim.error}`);
  const ready = rpc.assembleTransaction(tx, sim).build();
  ready.sign(payer);
  const sent = await server.sendTransaction(ready);
  if (sent.status === 'ERROR') throw new Error(`${label}: rejected on submit`);
  const done = await server.pollTransaction(sent.hash, { attempts: 30 });
  if (done.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`${label}: ${done.status} (${sent.hash})`);
  }
  transactions[label] = sent.hash;
  console.log(`${label}: ${sent.hash}`);
  return done.returnValue;
}

async function upload(name: string) {
  const wasm = readFileSync(new URL(`../target/wasm32v1-none/release/${name}.wasm`, import.meta.url));
  await send(`upload ${name}`, Operation.uploadContractWasm({ wasm }));
  return Buffer.from(hash(wasm));
}

async function deploy(label: string, wasmHash: Buffer, constructorArgs: xdr.ScVal[] = []) {
  const value = await send(label, Operation.createCustomContract({
    address: new Address(payer.publicKey()), wasmHash, salt: randomBytes(32), constructorArgs,
  }));
  return String(scValToNative(value!));
}

await server.requestAirdrop(payer.publicKey());

const accountWasm = await upload('guardian_account');
const factory = await deploy('deploy factory', await upload('guardian_factory'), [bytes(accountWasm)]);
const token = await deploy('deploy token', await upload('test_token'));

// Sample account. Its passkey is random bytes: it is never used to pay.
const owner = ml_dsa65.keygen(randomBytes(32));
const guardians = [0, 1, 2].map(() => ml_dsa65.keygen(randomBytes(32)));
const config = struct({
  daily_limit: i128(100n * UNIT),
  day_seconds: u64(86_400n),
  guardians: xdr.ScVal.scvVec(guardians.map((g) => bytes(sha256(g.publicKey)))),
  owner_key_hash: bytes(sha256(owner.publicKey)),
  passkey: bytes(Buffer.concat([Buffer.from([4]), randomBytes(64)])),
  payment_delay: u64(60n),
  recovery_delay: u64(120n),
  rp_id_hash: bytes(sha256(Buffer.from('localhost'))),
  token: address(token),
});
const account = String(scValToNative((await send('create account',
  new Contract(factory).call('create_account', config, bytes(randomBytes(32)))))!));

/** Signs `(domain, network, account, operation, args, nonce, expiry)`. */
function authorize(keys: { publicKey: Uint8Array; secretKey: Uint8Array }, operation: string) {
  const nonce = 0n;
  const expiresAt = BigInt(Math.floor(Date.now() / 1000) + 600);
  const message = xdr.ScVal.scvVec([
    bytes(DOMAIN), bytes(sha256(Buffer.from(PASSPHRASE))), address(account),
    xdr.ScVal.scvSymbol(operation), xdr.ScVal.scvVec([]), u64(nonce), u64(expiresAt),
  ]).toXDR();
  return struct({
    expires_at: u64(expiresAt),
    nonce: u64(nonce),
    public_key: bytes(keys.publicKey),
    signature: bytes(ml_dsa65.sign(message, keys.secretKey, { context: DOMAIN })),
  });
}

await send('mint', new Contract(token).call('mint', address(account), i128(1_000n * UNIT)));
await send('freeze (guardian ML-DSA)', new Contract(account).call('freeze', authorize(guardians[0], 'freeze')));
await send('unfreeze (owner ML-DSA)', new Contract(account).call('unfreeze', authorize(owner, 'unfreeze')));

mkdirSync(new URL('../deployments/', import.meta.url), { recursive: true });
writeFileSync(new URL('../deployments/testnet.json', import.meta.url), JSON.stringify({
  date: new Date().toISOString(),
  networkPassphrase: PASSPHRASE,
  factory,
  token,
  accountWasmHash: accountWasm.toString('hex'),
  sampleAccount: account,
  transactions,
}, null, 2) + '\n');
console.log({ factory, token, account });
