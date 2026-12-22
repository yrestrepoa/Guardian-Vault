//! Test harness: real ML-DSA-65 and secp256r1 signatures, real authorization
//! entries, no mocked auth after setup.

mod config;
mod passkey;
mod payments;
mod recovery;

use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Signer},
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    xdr::{
        self, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits,
        ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, SorobanCredentials, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};
use stellar_accounts::verifiers::webauthn::WebAuthnSigData;

use crate::{pq, Config, Error, GuardianAccount, GuardianAccountClient, NewKeys, PqAuth};

pub const RP_ID: &str = "localhost";
pub const DAY: u64 = 86_400;
pub const PAYMENT_DELAY: u64 = 86_400;
pub const RECOVERY_DELAY: u64 = 172_800;
pub const START: u64 = 10 * DAY + 100;
/// User present and user verified.
pub const FLAGS: u8 = 0x05;

pub struct PqKey {
    secret: ml_dsa_65::PrivateKey,
    pub public: [u8; 1952],
}

impl PqKey {
    pub fn new(seed: u8) -> Self {
        let (public, secret) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        PqKey {
            secret,
            public: public.into_bytes(),
        }
    }

    pub fn hash(&self, env: &Env) -> BytesN<32> {
        env.crypto()
            .sha256(&Bytes::from_slice(env, &self.public))
            .into()
    }
}

pub struct Passkey(SigningKey);

impl Passkey {
    pub fn new(seed: u8) -> Self {
        Passkey(SigningKey::from_slice(&[seed; 32]).unwrap())
    }

    pub fn public(&self, env: &Env) -> BytesN<65> {
        let point = self.0.verifying_key().to_encoded_point(false);
        BytesN::from_array(env, point.as_bytes().try_into().unwrap())
    }

    /// A WebAuthn assertion whose challenge is `payload`.
    pub fn assert(&self, env: &Env, payload: &[u8; 32]) -> WebAuthnSigData {
        self.assert_with(env, payload, RP_ID, FLAGS)
    }

    pub fn assert_with(
        &self,
        env: &Env,
        payload: &[u8; 32],
        rp_id: &str,
        flags: u8,
    ) -> WebAuthnSigData {
        let rp_hash = sha256(env, rp_id.as_bytes());
        let mut authenticator_data = rp_hash.to_vec();
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&[0; 4]);
        let client_data = std::format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"http://localhost"}}"#,
            base64url(payload)
        );
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(&sha256(env, client_data.as_bytes()));
        let signature: Signature = self.0.sign(&signed);
        let signature = signature.normalize_s().unwrap_or(signature);
        WebAuthnSigData {
            signature: BytesN::from_array(env, &signature.to_bytes().into()),
            authenticator_data: Bytes::from_slice(env, &authenticator_data),
            client_data: Bytes::from_slice(env, client_data.as_bytes()),
        }
    }
}

extern crate std;

fn sha256(env: &Env, data: &[u8]) -> [u8; 32] {
    env.crypto()
        .sha256(&Bytes::from_slice(env, data))
        .to_array()
}

fn base64url(data: &[u8]) -> std::string::String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = std::string::String::new();
    for chunk in data.chunks(3) {
        let mut n = 0u32;
        for i in 0..3 {
            n = (n << 8) | *chunk.get(i).unwrap_or(&0) as u32;
        }
        for i in 0..chunk.len() + 1 {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

pub struct Setup {
    pub env: Env,
    pub account: Address,
    pub token: Address,
    pub passkey: Passkey,
    pub owner: PqKey,
    pub guardians: [PqKey; 3],
    auth_nonce: core::cell::Cell<i64>,
}

impl Setup {
    /// Daily limit 100, account funded with 10 000.
    pub fn new() -> Self {
        let env = Env::default();
        env.ledger().with_mut(|ledger| {
            ledger.timestamp = START;
            ledger.sequence_number = 100;
            ledger.min_persistent_entry_ttl = 10_000_000;
            ledger.min_temp_entry_ttl = 10_000_000;
            ledger.max_entry_ttl = 20_000_000;
        });
        let token = env
            .register_stellar_asset_contract_v2(Address::generate(&env))
            .address();
        let passkey = Passkey::new(1);
        let owner = PqKey::new(2);
        let guardians = [PqKey::new(3), PqKey::new(4), PqKey::new(5)];
        let account = register(&env, &token, &passkey, &owner, &guardians);
        env.mock_all_auths();
        StellarAssetClient::new(&env, &token).mint(&account, &10_000);
        env.set_auths(&[]); // back to enforcing real signatures
        Setup {
            env,
            account,
            token,
            passkey,
            owner,
            guardians,
            auth_nonce: core::cell::Cell::new(1),
        }
    }

    pub fn client(&self) -> GuardianAccountClient<'_> {
        GuardianAccountClient::new(&self.env, &self.account)
    }

    pub fn balance(&self, of: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(of)
    }

    pub fn wait(&self, seconds: u64) {
        self.env
            .ledger()
            .with_mut(|ledger| ledger.timestamp += seconds);
    }

    /// Signs one action for this account, valid for an hour.
    pub fn sign<A: IntoVal<Env, Vec<Val>>>(&self, key: &PqKey, operation: &str, args: A) -> PqAuth {
        let nonce = self.client().nonce(&key.hash(&self.env));
        let expires_at = self.env.ledger().timestamp() + 3600;
        self.sign_full(
            &self.account,
            key,
            operation,
            args.into_val(&self.env),
            nonce,
            expires_at,
        )
    }

    pub fn sign_full(
        &self,
        account: &Address,
        key: &PqKey,
        operation: &str,
        args: Vec<Val>,
        nonce: u64,
        expires_at: u64,
    ) -> PqAuth {
        let message = self.env.as_contract(account, || {
            pq::message(&self.env, operation, args, nonce, expires_at)
        });
        let mut bytes = std::vec![0u8; message.len() as usize];
        message.copy_into_slice(&mut bytes);
        let signature = key
            .secret
            .try_sign_with_seed(&[7; 32], &bytes, pq::DOMAIN)
            .unwrap();
        PqAuth {
            public_key: BytesN::from_array(&self.env, &key.public),
            signature: BytesN::from_array(&self.env, &signature),
            nonce,
            expires_at,
        }
    }

    pub fn no_args(&self) -> Vec<Val> {
        Vec::new(&self.env)
    }

    // ---- passkey side ---------------------------------------------------

    pub fn transfer_context(&self, to: &Address, amount: i128) -> Context {
        self.context(
            &self.token,
            "transfer",
            (self.account.clone(), to.clone(), amount).into_val(&self.env),
        )
    }

    pub fn context(&self, contract: &Address, function: &str, args: Vec<Val>) -> Context {
        Context::Contract(ContractContext {
            contract: contract.clone(),
            fn_name: Symbol::new(&self.env, function),
            args,
        })
    }

    /// Runs `__check_auth` with a valid passkey signature over a random payload.
    pub fn check(&self, contexts: &[Context]) -> Result<(), Error> {
        let payload = [9; 32];
        let signature = self.passkey.assert(&self.env, &payload);
        self.check_with(&payload, signature, contexts)
    }

    pub fn check_with(
        &self,
        payload: &[u8; 32],
        signature: WebAuthnSigData,
        contexts: &[Context],
    ) -> Result<(), Error> {
        let mut list = Vec::new(&self.env);
        for context in contexts {
            list.push_back(context.clone());
        }
        self.env
            .try_invoke_contract_check_auth::<Error>(
                &self.account,
                &BytesN::from_array(&self.env, payload),
                signature.into_val(&self.env),
                &list,
            )
            // Errors from the WebAuthn verifier and host traps are not ours;
            // they surface as `NotAllowed` so tests can assert rejection.
            .map_err(|error| error.unwrap_or(Error::NotAllowed))
    }

    /// A signed Soroban authorization entry, as a wallet would submit it.
    pub fn entry(
        &self,
        passkey: &Passkey,
        contract: &Address,
        function: &str,
        args: Vec<Val>,
    ) -> SorobanAuthorizationEntry {
        let nonce = self.auth_nonce.get();
        self.auth_nonce.set(nonce + 1);
        let expiration = self.env.ledger().sequence() + 100;
        let args: std::vec::Vec<ScVal> = args
            .iter()
            .map(|arg| ScVal::try_from_val(&self.env, &arg).unwrap())
            .collect();
        let invocation = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: contract.clone().into(),
                function_name: function.try_into().unwrap(),
                args: args.try_into().unwrap(),
            }),
            sub_invocations: Default::default(),
        };
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: xdr::Hash(self.env.ledger().network_id().to_array()),
            nonce,
            signature_expiration_ledger: expiration,
            invocation: invocation.clone(),
        });
        let payload = sha256(&self.env, &preimage.to_xdr(Limits::none()).unwrap());
        let signature: Val = passkey.assert(&self.env, &payload).into_val(&self.env);
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: self.account.clone().into(),
                nonce,
                signature_expiration_ledger: expiration,
                signature: ScVal::try_from_val(&self.env, &signature).unwrap(),
            }),
            root_invocation: invocation,
        }
    }

    pub fn transfer_entry(&self, to: &Address, amount: i128) -> SorobanAuthorizationEntry {
        let args = (self.account.clone(), to.clone(), amount).into_val(&self.env);
        self.entry(&self.passkey, &self.token, "transfer", args)
    }

    /// A real token transfer authorized by the passkey.
    pub fn pay(&self, to: &Address, amount: i128) -> bool {
        self.env.set_auths(&[self.transfer_entry(to, amount)]);
        TokenClient::new(&self.env, &self.token)
            .try_transfer(&self.account, to, &amount)
            .is_ok()
    }

    /// Queues a payment through a real passkey authorization.
    pub fn propose(&self, to: &Address, amount: i128) -> u64 {
        let args = (to.clone(), amount).into_val(&self.env);
        let entry = self.entry(&self.passkey, &self.account, "propose_payment", args);
        self.env.set_auths(&[entry]);
        self.client().propose_payment(to, &amount)
    }

    pub fn freeze(&self) {
        let auth = self.sign(&self.guardians[0], "freeze", self.no_args());
        self.client().freeze(&auth);
    }

    pub fn vote(&self, guardian: usize, keys: &NewKeys) -> Result<(), Error> {
        let auth = self.sign(
            &self.guardians[guardian],
            "approve_recovery",
            (keys.passkey.clone(), keys.owner_key_hash.clone()),
        );
        match self.client().try_approve_recovery(keys, &auth) {
            Ok(_) => Ok(()),
            Err(error) => Err(error.unwrap()),
        }
    }

    pub fn new_keys(&self, passkey: &Passkey, owner: &PqKey) -> NewKeys {
        NewKeys {
            passkey: passkey.public(&self.env),
            owner_key_hash: owner.hash(&self.env),
        }
    }
}

pub fn register(
    env: &Env,
    token: &Address,
    passkey: &Passkey,
    owner: &PqKey,
    guardians: &[PqKey; 3],
) -> Address {
    let config = Config {
        passkey: passkey.public(env),
        rp_id_hash: BytesN::from_array(env, &sha256(env, RP_ID.as_bytes())),
        owner_key_hash: owner.hash(env),
        guardians: Vec::from_array(
            env,
            [
                guardians[0].hash(env),
                guardians[1].hash(env),
                guardians[2].hash(env),
            ],
        ),
        token: token.clone(),
        daily_limit: 100,
        day_seconds: DAY,
        payment_delay: PAYMENT_DELAY,
        recovery_delay: RECOVERY_DELAY,
    };
    env.register(GuardianAccount, (config,))
}
