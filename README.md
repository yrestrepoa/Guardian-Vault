# Guardian Vault

Open-source post-quantum security and recovery for smart accounts on Stellar: a Soroban contract and a TypeScript SDK that a wallet or app can integrate. It is not an end-user wallet.

> **Testnet only. Unaudited.** Do not use it with real funds.

Built for Stellar Hacks: Full Orbit.

## The problem

One key controls an account. If it is stolen today, or a quantum computer breaks elliptic-curve signatures tomorrow, everything is lost. Guardian Vault limits the damage:

| Who | Signs with | Can do |
|---|---|---|
| Passkey | WebAuthn (secp256r1) | Transfer the configured token up to a daily limit. Queue a larger payment. Nothing else. |
| Owner | ML-DSA-65 | Unfreeze, cancel payments and recoveries, change keys, limit and guardians. |
| Guardian (3 of them) | ML-DSA-65 | One can freeze, cancel a payment, or approve a queued one early. Two can unfreeze or recover. |
| Anyone | nothing | Submit signed actions; execute a payment or recovery whose delay has passed. |

## Architecture

```
 app ──> @guardian-vault/sdk ──> GuardianFactory ──deploys──> GuardianAccount
                                                                  │
 passkey ── __check_auth (limit, reject by default) ──────────────┤
 ML-DSA  ── functions calling env.crypto().ml_dsa_65_verify ──────┘
```

| Path | Contents |
|---|---|
| `contracts/guardian-account` | The smart account. No upgrade entry point. |
| `contracts/factory` | Deploys configured accounts. No admin. The address commits to the whole configuration. |
| `contracts/types` | Types shared by both. |
| `contracts/test-token` | Open-mint faucet token. **Testing only.** |
| `contracts/mldsa-probe` | The first experiment: verify a TypeScript ML-DSA signature on chain. |
| `packages/sdk` | TypeScript SDK. |
| `examples/demo` | Minimal web app that uses only the SDK. |
| `deployments/testnet.json` | Addresses and deployment transactions. |

### Rules the contract enforces

- **Passkey.** `__check_auth` verifies the WebAuthn challenge, type, relying party id and user verification. It accepts only `transfer` of the configured token (all transfers in one authorization are summed) and `propose_payment` on the account itself. Any other context, including `approve`, rejects the whole authorization.
- **Daily limit.** A fixed window of `day_seconds`.
- **Larger payments.** Queued by the passkey; executable after `payment_delay`, or immediately with a guardian's ML-DSA approval. The owner or a guardian can cancel.
- **Freeze.** One guardian. While frozen nothing leaves, including queued payments. The owner, or two guardians, unfreeze.
- **Recovery.** Two guardians approve the same new passkey and owner key; after `recovery_delay` anyone completes it. Works while frozen (the account stays frozen). Only the owner's ML-DSA key can cancel. Completing it, or changing keys, invalidates queued payments.
- Delays, window and limit are set at creation. Every action emits an event.

### ML-DSA authorizations

The signed message is the XDR of `(domain, network id, account, operation, args, nonce, expires_at)`, with `guardian-vault:v1` as both domain and FIPS 204 context. Anyone can submit it; nobody can alter or replay it. The contract stores `sha256(public key)` and receives the full key (1952 bytes) with each signature (3309 bytes). Each guardian acts in a separate transaction.

### Measured on testnet (protocol 30)

One ML-DSA-65 verification: about 2.6M CPU instructions (limit per transaction: 400M), a 5.7 KB transaction, 15,560 stroops in fees. Details in [`docs/phase1-measurements.json`](docs/phase1-measurements.json).

## Threat model

| Scenario | What happens |
|---|---|
| Passkey stolen or broken by a quantum computer | The thief can spend up to the daily limit per window (up to twice around a window boundary). They **can queue a payment for the whole balance**, which executes after `payment_delay` unless the owner or a guardian cancels or freezes. **Someone must watch the account's events.** |
| Passkey stolen and one guardian malicious | That guardian can approve the queued payment immediately. |
| One guardian malicious | Can freeze repeatedly and cancel payments. Cannot move funds or recover alone. |
| Two guardians malicious | Can unfreeze and replace the keys after `recovery_delay`, unless the owner cancels in time. |
| Owner ML-DSA key stolen | **Full control**: change keys, limit and guardians at once, and cancel recoveries. |
| Passkey or owner key lost | Two guardians recover the account. |
| Fee payer stolen | No power over any account. |

Honest limits:

- Not audited.
- Stellar transactions and validators still use Ed25519. The post-quantum protection covers this account's critical actions, not the network.
- [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) has had no independent audit and does not claim constant-time execution.
- WebAuthn checks come from [OpenZeppelin stellar-contracts](https://github.com/OpenZeppelin/stellar-contracts), pinned to commit `7a040f1` of `main`, which is newer than its latest published release.
- Recovery votes do not expire. They are cleared by an owner cancellation, a change of keys or guardians, or a completed recovery.
- The relying party id is fixed at creation, so a recovered passkey must belong to the same domain.
- The SDK relies on its RPC server to report account state.

## Integration guide

The SDK is not published to npm yet; use it from this repository.

```ts
import { GuardianVault, PqKey, UNIT, createPasskey, exportRescueFile } from '@guardian-vault/sdk';

const vault = new GuardianVault();          // testnet defaults
await vault.fundFeePayer();                 // friendbot

const passkey = await createPasskey({ name: 'alice' });
const owner = PqKey.generate();
const account = await vault.createAccount({
  passkey,
  owner: owner.publicKey,
  guardians: [g1PublicKey, g2PublicKey, g3PublicKey],
  dailyLimit: 100n * UNIT,
});

await account.pay(shop, 20n * UNIT);                      // passkey
const id = await account.proposePayment(shop, 500n * UNIT); // waits 24 h

await account.freeze(guardianKey);                        // ML-DSA
await account.approveRecovery(guardianKey, { passkey: newPasskey, owner: newOwner.publicKey });
await account.executeRecovery();

const rescueFile = await exportRescueFile(owner, password); // encrypted ML-DSA key
```

Failed calls throw `GuardianError` with a `code` such as `DailyLimitExceeded`, `Frozen` or `TooEarly`.

A wallet should also: keep each guardian key with a different person or device, make users download the rescue file, and alert them on `PaymentProposed` and `RecoveryScheduled` events.

## Testnet deployment

| Contract | Address |
|---|---|
| Factory | [`CBWKX3HWPUFGAXC2AYDNRZJRFZOLI4FRNSP6YTB2J4D2MT5CHJC52GHY`](https://stellar.expert/explorer/testnet/contract/CBWKX3HWPUFGAXC2AYDNRZJRFZOLI4FRNSP6YTB2J4D2MT5CHJC52GHY) |
| Test token (GVT) | [`CDLFJPVR4KHEFEWRITQGXADDUBCD4GX63CAO4JCZWTLP6NLPWDO4WLNP`](https://stellar.expert/explorer/testnet/contract/CDLFJPVR4KHEFEWRITQGXADDUBCD4GX63CAO4JCZWTLP6NLPWDO4WLNP) |
| Sample account | [`CDNDVPOHDXS4GWLETQHMX2NUMAOULFIOB5ZNRH7BEVIITVVOQCPT64TH`](https://stellar.expert/explorer/testnet/contract/CDNDVPOHDXS4GWLETQHMX2NUMAOULFIOB5ZNRH7BEVIITVVOQCPT64TH) |

On the sample account: [freeze by a guardian](https://stellar.expert/explorer/testnet/tx/4397eaf61c67b915cec71827b432e77b69c16f87cc6a6eb6d8a828e1137b1bd2) and [unfreeze by the owner](https://stellar.expert/explorer/testnet/tx/de8cd45ff750834e337e2e064dd1c8bcb229426cdcc683b0318cf00d02e29444), both signed with ML-DSA in TypeScript.

## Verify it yourself

Requirements: Node 22.12+, Rust 1.91+ with the `wasm32v1-none` target, and `stellar-cli` 30.

```sh
rustup target add wasm32v1-none
npm install

stellar contract build     # first: factory tests deploy the built Wasm
cargo test                 # contract tests with real ML-DSA and passkey signatures
npm run typecheck

npm run test:e2e           # full flow on testnet through the SDK
npm run demo               # http://localhost:5173
```

Use `localhost` for the demo, not `127.0.0.1`: WebAuthn requires a domain.

## License

MIT
