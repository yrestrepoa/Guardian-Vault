import {
  GuardianError, GuardianVault, PqKey, UNIT, createPasskey, exportRescueFile,
  type GuardianAccount, type Passkey,
} from '@guardian-vault/sdk';

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const vault = new GuardianVault();
const guardians = [PqKey.generate(), PqKey.generate(), PqKey.generate()] as const;
let owner = PqKey.generate();
let account: GuardianAccount;
let shop = '';
let oldPasskey: Passkey;
let newKeys: { passkey: Passkey; owner: PqKey };

function log(text: string, kind: 'ok' | 'blocked' | 'error' | 'info' = 'ok', hash?: string) {
  const item = document.createElement('li');
  item.className = kind;
  item.textContent = text;
  if (hash) {
    const link = document.createElement('a');
    link.href = `https://stellar.expert/explorer/testnet/tx/${hash}`;
    link.target = '_blank';
    link.rel = 'noreferrer';
    link.textContent = ' view transaction';
    item.append(link);
  }
  $('log').prepend(item);
}

const amount = (value: bigint) => (Number(value) / Number(UNIT)).toLocaleString('en-US');

async function refresh() {
  if (!account) return;
  const state = await account.state();
  $('balance').textContent = `${amount(state.balance)} GVT`;
  $('spent').textContent = `${amount(state.spentToday)} / ${amount(state.dailyLimit)}`;
  $('status').textContent = state.frozen ? 'Frozen' : state.recovery ? 'Recovering' : 'Active';
  $('account').textContent = `Account ${account.id}`;
}

const enable = (...ids: string[]) => ids.forEach((id) => (($<HTMLButtonElement>(id)).disabled = false));

/** Runs one step: one at a time, and every failure is shown. */
function on(id: string, run: () => Promise<void>) {
  const button = $<HTMLButtonElement>(id);
  button.addEventListener('click', async () => {
    const label = button.textContent;
    button.disabled = true;
    button.textContent = 'Working…';
    try {
      await run();
    } catch (error) {
      log(error instanceof Error ? error.message : String(error), 'error');
    } finally {
      button.textContent = label;
      button.disabled = false;
      await refresh().catch(() => {});
    }
  });
}

/** For attacks: success means the contract said no. */
async function expectBlocked(attempt: Promise<unknown>, text: string) {
  try {
    await attempt;
  } catch (error) {
    if (!(error instanceof GuardianError) || error.code === 'Unknown') throw error;
    log(`${text}: blocked by the contract (${error.code})`, 'blocked');
    return;
  }
  log(`${text}: went through. This is a bug.`, 'error');
}

on('create', async () => {
  const passkey = await createPasskey({ name: 'Guardian Vault demo' });
  log('Passkey registered. Creating the account on testnet…', 'info');
  await vault.fundFeePayer();
  const keys = [guardians[0].publicKey, guardians[1].publicKey, guardians[2].publicKey] as [Uint8Array, Uint8Array, Uint8Array];
  const created = await vault.createAccount({
    passkey,
    owner: owner.publicKey,
    guardians: keys,
    dailyLimit: 100n * UNIT,
    paymentDelay: 60n,
    recoveryDelay: 60n,
  });
  account = created;
  log('Account created', 'ok', created.created.hash);
  await vault.mint(account.id, 2_000n * UNIT);
  // A second account plays the shop that receives payments.
  shop = (await vault.createAccount({ passkey, owner: PqKey.generate().publicKey, guardians: keys, dailyLimit: 0n })).id;
  log('Added 2,000 test tokens');
  $<HTMLButtonElement>('create').style.display = 'none';
  enable('pay', 'attack', 'freeze', 'rescue');
});

on('pay', async () => {
  const paid = await account.pay(shop, 20n * UNIT);
  log('Paid 20', 'ok', paid.hash);
});

on('attack', () => expectBlocked(account.pay(shop, 1_000n * UNIT), 'Attacker tries to take 1,000'));

on('freeze', async () => {
  const frozen = await account.freeze(guardians[0]);
  log('Guardian 1 froze the account', 'ok', frozen.hash);
  await expectBlocked(account.pay(shop, 1n * UNIT), 'Payment of 1 while frozen');
  enable('approve');
});

on('approve', async () => {
  const passkey = await createPasskey({ name: 'Guardian Vault recovered' });
  newKeys = { passkey, owner: PqKey.generate() };
  const keys = { passkey, owner: newKeys.owner.publicKey };
  const first = await account.approveRecovery(guardians[0], keys);
  log('Guardian 1 approved the new keys', 'ok', first.hash);
  const second = await account.approveRecovery(guardians[1], keys);
  log('Guardian 2 approved: the 60 second wait starts', 'ok', second.hash);
  enable('finish');
});

on('finish', async () => {
  const done = await account.executeRecovery().catch((error) => {
    if (error instanceof GuardianError && error.code === 'TooEarly') {
      throw new Error('The waiting period has not passed yet. Try again in a few seconds.');
    }
    throw error;
  });
  oldPasskey = account.passkey;
  account.passkey = newKeys.passkey;
  owner = newKeys.owner;
  log('Recovery complete: old keys are useless', 'ok', done.hash);
  enable('unfreeze');
});

on('unfreeze', async () => {
  const done = await account.unfreeze(owner);
  log('New owner key unfroze the account', 'ok', done.hash);
  enable('paynew', 'payold');
});

on('paynew', async () => {
  const paid = await account.pay(shop, 5n * UNIT);
  log('Paid 5 with the new passkey', 'ok', paid.hash);
});

on('payold', async () => {
  const current = account.passkey;
  account.passkey = oldPasskey;
  try {
    await expectBlocked(account.pay(shop, 1n * UNIT), 'Old passkey tries to pay');
  } finally {
    account.passkey = current;
  }
});

on('rescue', async () => {
  const file = await exportRescueFile(owner, $<HTMLInputElement>('password').value);
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([JSON.stringify(file, null, 2)], { type: 'application/json' }));
  link.download = 'guardian-vault.rescue.json';
  link.click();
  URL.revokeObjectURL(link.href);
  log('Rescue file downloaded');
});
