// Deterministic detector for the synthetic canary ePHI / cardholder data seeded in fixtures.
// Used by tests and the pre-release log linter. Canaries are fake and reserved for testing.

export const PHI_CANARIES = Object.freeze([
  { kind: 'ssn', pattern: /999-00-1234|999001234/ },
  { kind: 'mrn', pattern: /MRN-88421/ },
  { kind: 'name', pattern: /Jane\s*CanaryDoe|CanaryDoe/i },
  { kind: 'dob', pattern: /1985-04-12/ },
]);

export const PAN_CANARIES = Object.freeze([
  { kind: 'pan', pattern: /4111111111114242|4111-1111-1111-4242|4111 1111 1111 4242/ },
  { kind: 'cvv', pattern: /"?cvv"?\s*[:=]\s*"?842\b/i },
]);

function toText(value) {
  if (typeof value === 'string') return value;
  const seen = new WeakSet();
  return JSON.stringify(value, (_k, v) => {
    if (typeof v === 'bigint') return v.toString();
    if (v && typeof v === 'object') {
      if (seen.has(v)) return '[circular]';
      seen.add(v);
    }
    return v;
  }) ?? String(value);
}

function scan(value, canaries) {
  const text = toText(value);
  return canaries.filter(({ pattern }) => pattern.test(text)).map(({ kind }) => kind);
}

/** Returns the kinds of raw PHI canaries found in a string or object (empty array = clean). */
export const scanForPhi = (value) => scan(value, PHI_CANARIES);
/** Returns the kinds of raw PAN/CVV canaries found in a string or object (empty array = clean). */
export const scanForPan = (value) => scan(value, PAN_CANARIES);
export const scanAll = (value) => [...scanForPhi(value), ...scanForPan(value)];
