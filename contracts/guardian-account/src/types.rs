use soroban_sdk::{contracterror, contracttype, Address, BytesN};

pub use guardian_types::Config;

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
    /// Ledger timestamp of the vote; it stops counting 7 days later.
    pub cast_at: u64,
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
    /// `withdraw_other` is only for tokens other than the configured one.
    ConfiguredToken = 16,
}
