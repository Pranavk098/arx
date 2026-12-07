export type AdapterErrorCode =
  | 'MISSING_CREDENTIALS'
  | 'INVALID_BAA_CONFIG'
  | 'BAA_ALLOWLIST_VIOLATION'
  | 'IR_INVALID'
  | 'IR_DIGEST_MISMATCH'
  | 'UNSAFE_PATH'
  | 'UNKNOWN_HARNESS';

export class AdapterError extends Error {
  override readonly name = 'AdapterError';
  constructor(
    readonly code: AdapterErrorCode,
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}
