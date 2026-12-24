// Public testnet deployment (see deployments/testnet.json).
export const TESTNET = {
  rpcUrl: 'https://soroban-testnet.stellar.org',
  networkPassphrase: 'Test SDF Network ; September 2015',
  factory: 'CDGO53KZOVRC3N25KVHXZLWQOUDR33M7NIAUP7UZ3G46THM5GCCZAICR',
  /** Faucet token for testing: 7 decimals, open mint. */
  token: 'CBGMEVXNZCYMN5D5VCMFCNQ64OM2NBZPDCE3EZNA6ZGWQ7LSNWJ6KUOY',
} as const;
