// Public testnet deployment (see deployments/testnet.json).
export const TESTNET = {
  rpcUrl: 'https://soroban-testnet.stellar.org',
  networkPassphrase: 'Test SDF Network ; September 2015',
  factory: 'CBWKX3HWPUFGAXC2AYDNRZJRFZOLI4FRNSP6YTB2J4D2MT5CHJC52GHY',
  /** Faucet token for testing: 7 decimals, open mint. */
  token: 'CDLFJPVR4KHEFEWRITQGXADDUBCD4GX63CAO4JCZWTLP6NLPWDO4WLNP',
} as const;
