use soroban_sdk::{contracterror, contracttype, Address, BytesN};

/// Fixed at creation. `daily_limit`, keys and guardians can later be changed
/// with the owner's ML-DSA key; token and timings cannot.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Uncompressed secp256r1 passkey.
    pub passkey: BytesN<65>,
    /// sha256 of the WebAuthn relying party id.
    pub rp_id_hash: BytesN<32>,
    /// sha256 of the owner's ML-DSA-65 public key.
    pub owner_key_hash: BytesN<32>,
    /// sha256 of each guardian's ML-DSA-65 public key.
    pub guardians: soroban_sdk::Vec<BytesN<32>>,
    pub token: Address,
    pub daily_limit: i128,
    /// Length of the spending window ("day") in seconds.
    pub day_seconds: u64,
    pub payment_delay: u64,
    pub recovery_delay: u64,
}

/// An ML-DSA-65 authorization for one action.
#[contracttype]
#[derive(Clone)]
pub struct PqAuth {
    pub public_key: BytesN<1952>,
    pub signature: BytesN<3309>,
    /// Must equal the signer's next nonce.
    pub nonce: u64,
    /// Ledger timestamp after which the signature is useless.
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Payment {
    pub to: Address,
    pub amount: i128,
    pub ready_at: u64,
    pub epoch: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Spent {
    pub window: u64,
    pub amount: i128,
}

/// The keys a recovery would install.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct NewKeys {
    pub passkey: BytesN<65>,
    pub owner_key_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryVote {
    pub guardian: BytesN<32>,
    pub keys: NewKeys,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct PendingRecovery {
    pub keys: NewKeys,
    pub ready_at: u64,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Config,
    Frozen,
    Spent,
    /// Bumped to invalidate every queued payment at once.
    Epoch,
    NextPayment,
    Payment(u64),
    /// Next nonce, per ML-DSA key hash.
    Nonce(BytesN<32>),
    UnfreezeVotes,
    RecoveryVotes,
    Recovery,
}

#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    InvalidConfig = 1,
    Frozen = 2,
    NotFrozen = 3,
    /// The passkey may not authorize this call.
    NotAllowed = 4,
    DailyLimitExceeded = 5,
    InvalidAmount = 6,
    WrongRpId = 7,
    UnknownSigner = 8,
    BadNonce = 9,
    Expired = 10,
    UnknownPayment = 11,
    PaymentInvalidated = 12,
    TooEarly = 13,
    AlreadyApproved = 14,
    NoRecovery = 15,
}
