export function requireAuth(request) {
  if (!request.headers.authorization) {
    throw new Error('unauthorized');
  }
  return true;
}

export function handler(request) {
  requireAuth(request);
  return 'ok';
}
