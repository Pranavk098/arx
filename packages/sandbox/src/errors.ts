export type SandboxErrorCode =
  /** Red-Team S6: untrusted fixtures are never detonated on the host. */
  | 'S6_UNSAFE_FIXTURE_REFUSED'
  | 'DOCKER_DAEMON_UNAVAILABLE'
  | 'DOCKER_COMMAND_FAILED'
  | 'UNSAFE_ARGUMENT'
  | 'SESSION_DISPOSED';

export class SandboxError extends Error {
  override readonly name = 'SandboxError';
  constructor(
    readonly code: SandboxErrorCode,
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}
