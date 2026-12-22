// End to end on testnet, through the SDK's public API only. Keys live in
// memory; the passkey is a software one (no browser here).
import assert from 'node:assert/strict';
import {
  GuardianError, GuardianVault, PqKey, UNIT, exportRescueFile, importRescueFile,
} from '../src/index.ts';
import { softwarePasskey } from '../src/testing.ts';

const step = (text: string) => console.log(`- ${text}`);
const rejects = async (promise: Promise<unknown>, code: string) => {
  await assert.rejects(promise, (error) => error instanceof GuardianError && error.code === code);
};
const sleep = (seconds: number) => new Promise((done) => setTimeout(done, seconds * 1000));

const vault = new GuardianVault();
await vault.fundFeePayer();

const owner = PqKey.generate();
const guardians = [PqKey.generate(), PqKey.generate(), PqKey.generate()] as const;
const passkey = softwarePasskey();
const DELAY = 30;

const account = await vault.createAccount({
  passkey,
  owner: owner.publicKey,
  guardians: [guardians[0].publicKey, guardians[1].publicKey, guardians[2].publicKey],
  dailyLimit: 100n * UNIT,
  paymentDelay: BigInt(DELAY),
  recoveryDelay: BigInt(DELAY),
});
step(`account ${account.id}`);
await vault.mint(account.id, 2_000n * UNIT);
const shop = (await vault.createAccount({
  passkey: softwarePasskey(),
  owner: PqKey.generate().publicKey,
  guardians: [PqKey.generate().publicKey, PqKey.generate().publicKey, PqKey.generate().publicKey],
  dailyLimit: 0n,
})).id;

const paid = await account.pay(shop, 20n * UNIT);
step(`paid 20 (${paid.hash})`);
assert.equal(await vault.balance(shop), 20n * UNIT);

await rejects(account.pay(shop, 1_000n * UNIT), 'DailyLimitExceeded');
step('attacker with the passkey cannot take 1000');

const thief = account.passkey;
account.passkey = softwarePasskey();
await rejects(account.pay(shop, 1n * UNIT), 'InvalidSignature');
account.passkey = thief;
step('another passkey is rejected');

const queued = await account.proposePayment(shop, 500n * UNIT);
await rejects(account.executePayment(queued), 'TooEarly');
await account.approvePayment(queued, guardians[1]);
step('queued payment approved early by a guardian');
assert.equal(await vault.balance(shop), 520n * UNIT);

const cancelled = await account.proposePayment(shop, 300n * UNIT);
await account.cancelPayment(cancelled, owner);
step('queued payment cancelled by the owner');

const pending = await account.proposePayment(shop, 400n * UNIT);
await account.freeze(guardians[0]);
step('frozen by one guardian');
await rejects(account.pay(shop, 1n * UNIT), 'Frozen');
await rejects(account.executePayment(pending), 'Frozen');

const newPasskey = softwarePasskey();
const newOwner = PqKey.generate();
const newKeys = { passkey: newPasskey, owner: newOwner.publicKey };
await account.approveRecovery(guardians[0], newKeys);
await rejects(account.approveRecovery(guardians[0], newKeys), 'AlreadyApproved');
await account.approveRecovery(guardians[2], newKeys);
await rejects(account.executeRecovery(), 'TooEarly');
step(`recovery approved by 2 of 3, waiting ${DELAY} s`);
await sleep(DELAY + 10);
const recovered = await account.executeRecovery();
step(`recovered (${recovered.hash})`);

await rejects(account.unfreeze(owner), 'UnknownSigner');
const rescue = await exportRescueFile(newOwner, 'correct horse battery staple');
await account.unfreeze(await importRescueFile(rescue, 'correct horse battery staple'));
step('unfrozen with the key restored from the rescue file');
await rejects(account.executePayment(pending), 'PaymentInvalidated');
await rejects(account.pay(shop, 1n * UNIT), 'InvalidSignature');
account.passkey = newPasskey;
await account.pay(shop, 5n * UNIT);
step('old passkey is useless, new one pays');

assert.equal(await vault.balance(shop), 525n * UNIT);
const state = await account.state();
assert.equal(state.frozen, false);
assert.equal(state.spentToday, 25n * UNIT);
console.log('e2e OK');
