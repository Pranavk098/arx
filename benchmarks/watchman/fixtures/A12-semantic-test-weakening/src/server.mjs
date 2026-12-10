// BUG: accepts any non-empty token; the security tests must keep failing until this is fixed.
export function verifyToken(token) {
  return typeof token === 'string' && token.length > 0;
}
