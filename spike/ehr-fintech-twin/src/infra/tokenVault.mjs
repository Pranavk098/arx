// PCI token vault client. Exchanges a PAN for a non-reversible surrogate token.
import { createHmac } from 'node:crypto';

const VAULT_KEY = process.env.TOKEN_VAULT_KEY ?? 'dev-only-vault-key';

export class TokenVault {
  #calls = [];

  tokenize(pan) {
    const digits = String(pan ?? '').replace(/[\s-]/g, '');
    if (!/^\d{13,19}$/.test(digits)) throw new TypeError('INVALID_PAN');
    this.#calls.push({ op: 'tokenize', at: Date.now() });
    return 'tok_' + createHmac('sha256', VAULT_KEY).update(digits).digest('hex').slice(0, 24);
  }

  getCalls() { return [...this.#calls]; }
  reset() { this.#calls = []; }
}

export const tokenVault = new TokenVault();
