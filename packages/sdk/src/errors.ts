import { humanizeEvents, type xdr } from '@stellar/stellar-sdk';

/** Contract error codes, in the order of `Error` in the account contract. */
const CODES = [
  'InvalidConfig', 'Frozen', 'NotFrozen', 'NotAllowed', 'DailyLimitExceeded',
  'InvalidAmount', 'WrongRpId', 'UnknownSigner', 'BadNonce', 'Expired',
  'UnknownPayment', 'PaymentInvalidated', 'TooEarly', 'AlreadyApproved', 'NoRecovery',
  'ConfiguredToken',
] as const;

export type GuardianErrorCode = (typeof CODES)[number] | 'InvalidSignature'
  /** The account refused the authorization and the host gave no reason. */
  | 'NotAuthorized' | 'Unknown';

export class GuardianError extends Error {
  code: GuardianErrorCode;
  detail: string;

  constructor(code: GuardianErrorCode, detail: string) {
    super(code === 'Unknown' ? detail.split('\n')[0]! : code);
    this.name = 'GuardianError';
    this.code = code;
    this.detail = detail;
  }

  /**
   * Reads a failed simulation. When the account refuses an authorization, the
   * reason is only in the diagnostic events the account itself emitted; codes
   * from other contracts (such as the token) mean something else.
   */
  static from(detail: string, events: xdr.DiagnosticEvent[] = [], account?: string): GuardianError {
    const own = humanizeEvents(events).filter(
      (event) => account && event.contractId === account && event.topics[0] === 'error',
    );
    for (const { topics } of own) {
      const error = topics[1] as { type?: string; code?: number; errorType?: string };
      const code = error.type === 'contract' ? fromNumber(error.code!) : undefined;
      if (code) return new GuardianError(code, detail);
      if (error.errorType === 'sceCrypto') return new GuardianError('InvalidSignature', detail);
    }
    for (const match of detail.matchAll(/Error\(Contract, #(\d+)\)/g)) {
      const code = fromNumber(Number(match[1]));
      if (code) return new GuardianError(code, detail);
    }
    if (detail.includes('Error(Crypto,')) return new GuardianError('InvalidSignature', detail);
    if (detail.includes('Error(Auth, InvalidAction)')) return new GuardianError('NotAuthorized', detail);
    return new GuardianError('Unknown', detail);
  }
}

function fromNumber(number: number): GuardianErrorCode | undefined {
  // 31xx: OpenZeppelin's WebAuthn verifier.
  if (number >= 3110 && number <= 3119) return 'InvalidSignature';
  return CODES[number - 1];
}
