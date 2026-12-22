// Phase 1: sign with ML-DSA-65 in TypeScript, verify on testnet, measure.
// All keys are throwaway, live only in memory and are never written to disk.
import { readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  Address, BASE_FEE, Contract, Keypair, Networks, Operation, TransactionBuilder,
  hash, nativeToScVal, rpc, scValToNative, xdr,
} from '@stellar/stellar-sdk';

const RPC_URL = 'https://soroban-testnet.stellar.org';
const PASSPHRASE = Networks.TESTNET;
const CONTEXT = new TextEncoder().encode('guardian-vault:v1');

const server = new rpc.Server(RPC_URL);
const payer = Keypair.random();
const bytes = (data: Uint8Array) => xdr.ScVal.scvBytes(Buffer.from(data));

async function build(op: xdr.Operation) {
  const account = await server.getAccount(payer.publicKey());
  return new TransactionBuilder(account, { fee: BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(op)
    .setTimeout(120)
    .build();
}

async function simulate(op: xdr.Operation) {
  const tx = await build(op);
  const sim = await server.simulateTransaction(tx);
  return { tx, sim };
}

async function send(label: string, op: xdr.Operation) {
  const { tx, sim } = await simulate(op);
  if (rpc.Api.isSimulationError(sim)) throw new Error(`${label}: ${sim.error}`);
  const ready = rpc.assembleTransaction(tx, sim).build();
  ready.sign(payer);
  const sent = await server.sendTransaction(ready);
  if (sent.status === 'ERROR') throw new Error(`${label}: rejected on submit`);
  const done = await server.pollTransaction(sent.hash, { attempts: 30 });
  if (done.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`${label}: ${done.status} (${sent.hash})`);
  }
  const resources = sim.transactionData.build().resources;
  const result: any = done.resultXdr;
  const feeCharged = typeof result.feeCharged === 'function' ? result.feeCharged() : result.feeCharged;
  return {
    hash: sent.hash,
    returnValue: done.returnValue,
    measure: {
      cpuInstructions: Number(resources.instructions),
      diskReadBytes: Number(resources.diskReadBytes),
      writeBytes: Number(resources.writeBytes),
      txSizeBytes: ready.toEnvelope().toXDR().length,
      feeChargedStroops: String(feeCharged),
    },
  };
}

const rpcProtocol = (await server.getNetwork()).protocolVersion;
console.log(`testnet protocol ${rpcProtocol}`);
await server.requestAirdrop(payer.publicKey());

const keys = ml_dsa65.keygen(randomBytes(32));
console.log(`public key ${keys.publicKey.length} B`);

const wasm = readFileSync(new URL('../../target/wasm32v1-none/release/mldsa_probe.wasm', import.meta.url));
await send('upload', Operation.uploadContractWasm({ wasm }));
const created = await send('deploy', Operation.createCustomContract({
  address: new Address(payer.publicKey()),
  wasmHash: hash(wasm),
  salt: randomBytes(32),
  constructorArgs: [bytes(hash(Buffer.from(keys.publicKey)))],
}));
const contractId = String(scValToNative(created.returnValue!));
const probe = new Contract(contractId);
console.log(`contract ${contractId}`);

const message = new TextEncoder().encode(`phase1|${PASSPHRASE}|${contractId}|${Date.now()}`);
const signature = ml_dsa65.sign(message, keys.secretKey, { context: CONTEXT });
console.log(`signature ${signature.length} B`);
if (!ml_dsa65.verify(signature, message, keys.publicKey, { context: CONTEXT })) {
  throw new Error('local verification failed');
}

const call = (fn: string, pk: Uint8Array, msg: Uint8Array, sig: Uint8Array) =>
  probe.call(fn, bytes(pk), bytes(msg), bytes(sig));

// Negative cases must fail on chain (checked through simulation).
const flip = (data: Uint8Array) => { const copy = data.slice(); copy[100] ^= 1; return copy; };
const otherContext = ml_dsa65.sign(message, keys.secretKey);
const otherKeys = ml_dsa65.keygen(randomBytes(32));
const negatives: [string, xdr.Operation][] = [
  ['tampered signature', call('verify', keys.publicKey, message, flip(signature))],
  ['tampered message', call('verify', keys.publicKey, flip(message), signature)],
  ['wrong context', call('verify', keys.publicKey, message, otherContext)],
  ['unknown key', call('verify', otherKeys.publicKey, message,
    ml_dsa65.sign(message, otherKeys.secretKey, { context: CONTEXT }))],
];
const rejected: Record<string, string> = {};
for (const [name, op] of negatives) {
  const { sim } = await simulate(op);
  if (!rpc.Api.isSimulationError(sim)) throw new Error(`${name}: ACCEPTED (BUG)`);
  // Bad signatures trap inside the host crypto function; an unknown key
  // trips the contract's own hash assertion.
  const expected = name === 'unknown key' ? /Error\(WasmVm, InvalidAction\)/ : /Error\(Crypto, InvalidInput\)/;
  if (!expected.test(sim.error)) throw new Error(`${name}: unexpected error: ${sim.error}`);
  rejected[name] = sim.error.split('\n')[0];
  console.log(`${name}: rejected (${rejected[name]})`);
}

// The first write creates the counter and pays extra rent; keep it out of the comparison.
await send('warm-up', call('baseline', keys.publicKey, message, signature));
const baseline = await send('baseline', call('baseline', keys.publicKey, message, signature));
const verify = await send('verify', call('verify', keys.publicKey, message, signature));

const report = {
  date: new Date().toISOString(),
  protocol: rpcProtocol,
  contractId,
  wasmBytes: wasm.length,
  messageBytes: message.length,
  verifyTx: verify.hash,
  baselineTx: baseline.hash,
  verify: verify.measure,
  baseline: baseline.measure,
  mlDsaCpuInstructions: verify.measure.cpuInstructions - baseline.measure.cpuInstructions,
  rejected,
};
writeFileSync(new URL('../../docs/phase1-measurements.json', import.meta.url), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
console.log(`https://stellar.expert/explorer/testnet/tx/${verify.hash}`);
