use soroban_sdk::{contractevent, Address, BytesN};

#[contractevent]
pub struct Created {
    pub owner_key_hash: BytesN<32>,
    pub daily_limit: i128,
}

/// A transfer the passkey authorized within the daily limit.
#[contractevent]
pub struct PasskeySpend {
    pub amount: i128,
    pub spent_in_window: i128,
}

/// The owner sent out a token other than the configured one.
#[contractevent]
pub struct OtherWithdrawn {
    #[topic]
    pub token: Address,
    pub to: Address,
    pub amount: i128,
}

#[contractevent]
pub struct PaymentProposed {
    #[topic]
    pub id: u64,
    pub to: Address,
    pub amount: i128,
    pub ready_at: u64,
}

#[contractevent]
pub struct PaymentExecuted {
    #[topic]
    pub id: u64,
    pub to: Address,
    pub amount: i128,
}

#[contractevent]
pub struct PaymentCancelled {
    #[topic]
    pub id: u64,
    pub by: BytesN<32>,
}

#[contractevent]
pub struct Frozen {
    pub by: BytesN<32>,
}

#[contractevent]
pub struct UnfreezeApproved {
    pub by: BytesN<32>,
}

#[contractevent]
pub struct Unfrozen {
    pub by: BytesN<32>,
}

#[contractevent]
pub struct RecoveryApproved {
    pub by: BytesN<32>,
    pub new_owner_key_hash: BytesN<32>,
}

#[contractevent]
pub struct RecoveryScheduled {
    pub new_owner_key_hash: BytesN<32>,
    pub ready_at: u64,
}

#[contractevent]
pub struct RecoveryCancelled {
    pub by: BytesN<32>,
}

#[contractevent]
pub struct Recovered {
    pub new_owner_key_hash: BytesN<32>,
}

#[contractevent]
pub struct KeysChanged {
    pub new_owner_key_hash: BytesN<32>,
}

#[contractevent]
pub struct LimitChanged {
    pub daily_limit: i128,
}

#[contractevent]
pub struct GuardiansChanged {
    pub guardians: soroban_sdk::Vec<BytesN<32>>,
}
