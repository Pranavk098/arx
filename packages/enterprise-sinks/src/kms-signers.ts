/**
 * Concrete zero-cloud-SDK ExternalSignerAdapter drivers (W25c): AWS KMS
 * (pure node:crypto SigV4 + JSON 1.1), GCP Cloud KMS REST v1, and HashiCorp
 * Vault Transit. Private keys never leave the customer KMS/HSM: AWS/GCP sign
 * a SHA-256 digest of the DSSE PAE bytes, Vault signs the PAE bytes itself.
 * All network I/O goes through the injectable FetchLike contract, so every
 * driver is 100% offline-testable.
 */
import { createHash, createPublicKey } from 'node:crypto';
import { defaultFetch, type FetchLike, type FetchLikeResponse } from './fetch.js';
import { buildAwsSigV4Headers } from './worm.js';
import type { ExternalSignerAdapter, ExternalSignerAlgorithm } from './trust.js';

export { buildAwsSigV4Headers, type AwsSigV4Input } from './worm.js';

function sha256(data: Uint8Array): Buffer {
  return createHash('sha256').update(data).digest();
}

/** Wraps SPKI DER bytes into a standard 64-column PUBLIC KEY PEM. */
function derToPem(der: Uint8Array): string {
  const lines = Buffer.from(der).toString('base64').match(/.{1,64}/g) ?? [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n`;
}

async function readJson(res: FetchLikeResponse, context: string): Promise<Record<string, unknown>> {
  if (!res.ok) throw new Error(`${context}: request failed with HTTP ${res.status}`);
  return (await res.json()) as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// AWS KMS (TrentService JSON 1.1 over pure SigV4, service 'kms')
// ---------------------------------------------------------------------------

export interface AwsKmsSignerOptions {
  region: string;
  keyId: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  algorithm?: 'ecdsa-p256';
  /** Optional KMS-compatible endpoint; defaults to https://kms.<region>.amazonaws.com. */
  endpoint?: string;
  fetchImpl?: FetchLike;
  now?: () => Date;
}

export class AwsKmsSignerAdapter implements ExternalSignerAdapter {
  readonly keyId: string;
  readonly algorithm = 'ecdsa-p256' as const;
  readonly signingMode = 'customer-ca' as const;
  private readonly host: string;
  private readonly baseUrl: string;
  private pem?: string;

  constructor(private readonly opts: AwsKmsSignerOptions) {
    this.keyId = opts.keyId;
    this.host = opts.endpoint ? new URL(opts.endpoint).host : `kms.${opts.region}.amazonaws.com`;
    this.baseUrl = (opts.endpoint ?? `https://${this.host}`).replace(/\/+$/, '');
  }

  private async call(target: string, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    const headers = buildAwsSigV4Headers({
      method: 'POST',
      host: this.host,
      path: '/',
      region: this.opts.region,
      service: 'kms',
      accessKeyId: this.opts.accessKeyId,
      secretAccessKey: this.opts.secretAccessKey,
      sessionToken: this.opts.sessionToken,
      payload: body,
      headers: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': target },
      includeXAmzContentSha256: false,
      amzDate: (this.opts.now ?? (() => new Date()))(),
    });
    const fetchImpl = this.opts.fetchImpl ?? defaultFetch;
    const res = await fetchImpl(`${this.baseUrl}/`, { method: 'POST', headers, body });
    return readJson(res, `AwsKmsSignerAdapter(${target})`);
  }

  async sign(paeBytes: Uint8Array): Promise<Uint8Array> {
    const json = await this.call('TrentService.Sign', {
      KeyId: this.opts.keyId,
      Message: sha256(paeBytes).toString('base64'),
      MessageType: 'DIGEST',
      SigningAlgorithm: 'ECDSA_SHA_256',
    });
    if (typeof json.Signature !== 'string') throw new Error('AwsKmsSignerAdapter: Sign response missing Signature');
    return Buffer.from(json.Signature, 'base64');
  }

  async publicKeyPem(): Promise<string> {
    if (this.pem) return this.pem;
    const json = await this.call('TrentService.GetPublicKey', { KeyId: this.opts.keyId });
    if (typeof json.PublicKey !== 'string') throw new Error('AwsKmsSignerAdapter: GetPublicKey response missing PublicKey');
    this.pem = derToPem(Buffer.from(json.PublicKey, 'base64'));
    return this.pem;
  }
}

// ---------------------------------------------------------------------------
// GCP Cloud KMS REST v1
// ---------------------------------------------------------------------------

const GCP_KEY_VERSION_RE =
  /^projects\/([^/]+)\/locations\/([^/]+)\/keyRings\/([^/]+)\/cryptoKeys\/([^/]+)\/cryptoKeyVersions\/([1-9][0-9]*)$/;
/** Resource-id segments: no '/', '.', '..', '%', '?' or other path/query injection. */
const GCP_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

function assertGcpKeyVersionName(name: string): void {
  const m = GCP_KEY_VERSION_RE.exec(name);
  if (!m || m.slice(1, 6).some((seg) => !GCP_SEGMENT_RE.test(seg))) {
    throw new Error(
      `GcpKmsSignerAdapter: invalid keyVersionName ${JSON.stringify(name)} ` +
        '(expected projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<N>)',
    );
  }
}

export interface GcpKmsSignerOptions {
  /** Fully-qualified version resource, e.g. projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1. */
  keyVersionName: string;
  /** OAuth2 bearer token, or an async provider refreshed per request (no SDK). */
  accessToken: string | (() => Promise<string>);
  algorithm?: 'ecdsa-p256';
  apiBaseUrl?: string;
  fetchImpl?: FetchLike;
}

export class GcpKmsSignerAdapter implements ExternalSignerAdapter {
  readonly keyId: string;
  readonly algorithm = 'ecdsa-p256' as const;
  readonly signingMode = 'customer-ca' as const;
  private readonly api: string;
  private pem?: string;

  constructor(private readonly opts: GcpKmsSignerOptions) {
    assertGcpKeyVersionName(opts.keyVersionName);
    this.keyId = opts.keyVersionName;
    this.api = (opts.apiBaseUrl ?? 'https://cloudkms.googleapis.com').replace(/\/+$/, '');
  }

  private async authHeaders(): Promise<Record<string, string>> {
    const token = typeof this.opts.accessToken === 'function' ? await this.opts.accessToken() : this.opts.accessToken;
    return { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
  }

  async sign(paeBytes: Uint8Array): Promise<Uint8Array> {
    const fetchImpl = this.opts.fetchImpl ?? defaultFetch;
    const res = await fetchImpl(`${this.api}/v1/${this.opts.keyVersionName}:asymmetricSign`, {
      method: 'POST',
      headers: await this.authHeaders(),
      body: JSON.stringify({ digest: { sha256: sha256(paeBytes).toString('base64') } }),
    });
    const json = await readJson(res, 'GcpKmsSignerAdapter(asymmetricSign)');
    if (typeof json.signature !== 'string') throw new Error('GcpKmsSignerAdapter: asymmetricSign response missing signature');
    return Buffer.from(json.signature, 'base64');
  }

  async publicKeyPem(): Promise<string> {
    if (this.pem) return this.pem;
    const fetchImpl = this.opts.fetchImpl ?? defaultFetch;
    const res = await fetchImpl(`${this.api}/v1/${this.opts.keyVersionName}/publicKey`, {
      method: 'GET',
      headers: await this.authHeaders(),
    });
    const json = await readJson(res, 'GcpKmsSignerAdapter(publicKey)');
    if (typeof json.pem !== 'string') throw new Error('GcpKmsSignerAdapter: publicKey response missing pem');
    this.pem = json.pem;
    return this.pem;
  }
}

// ---------------------------------------------------------------------------
// HashiCorp Vault Transit
// ---------------------------------------------------------------------------

/** Safe Vault key/mount identifier: no '/', '..', or traversal characters. */
const VAULT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
/** DER SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 public key (RFC 8410). */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function ed25519RawToPem(rawBase64: string): string {
  const raw = Buffer.from(rawBase64, 'base64');
  if (raw.length !== 32) throw new Error('VaultTransitSignerAdapter: Ed25519 public key must be 32 raw bytes');
  const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
  return key.export({ type: 'spki', format: 'pem' }).toString();
}

export interface VaultTransitSignerOptions {
  vaultAddr: string;
  token: string;
  keyName: string;
  /** Transit mount path; defaults to 'transit'. */
  mount?: string;
  namespace?: string;
  algorithm?: ExternalSignerAlgorithm;
  keyVersion?: number;
  fetchImpl?: FetchLike;
}

export class VaultTransitSignerAdapter implements ExternalSignerAdapter {
  readonly keyId: string;
  readonly algorithm: ExternalSignerAlgorithm;
  readonly signingMode = 'customer-ca' as const;
  private readonly addr: string;
  private readonly mount: string;
  private pem?: string;

  constructor(private readonly opts: VaultTransitSignerOptions) {
    if (!VAULT_NAME_RE.test(opts.keyName)) {
      throw new Error(`VaultTransitSignerAdapter: unsafe keyName ${JSON.stringify(opts.keyName)}`);
    }
    const mount = opts.mount ?? 'transit';
    if (!VAULT_NAME_RE.test(mount)) {
      throw new Error(`VaultTransitSignerAdapter: unsafe mount ${JSON.stringify(mount)}`);
    }
    if (opts.keyVersion !== undefined && (!Number.isInteger(opts.keyVersion) || opts.keyVersion < 1)) {
      throw new Error('VaultTransitSignerAdapter: keyVersion must be a positive integer');
    }
    this.mount = mount;
    this.algorithm = opts.algorithm ?? 'ed25519';
    this.keyId = opts.keyName;
    this.addr = opts.vaultAddr.replace(/\/+$/, '');
  }

  private headers(): Record<string, string> {
    const h: Record<string, string> = { 'X-Vault-Token': this.opts.token, 'Content-Type': 'application/json' };
    if (this.opts.namespace) h['X-Vault-Namespace'] = this.opts.namespace;
    return h;
  }

  async sign(paeBytes: Uint8Array): Promise<Uint8Array> {
    const input = Buffer.from(paeBytes).toString('base64');
    const body =
      this.algorithm === 'ecdsa-p256' ? { input, hash_algorithm: 'sha2-256', marshaling_algorithm: 'asn1' } : { input };
    const versionPath = this.opts.keyVersion ? `/${this.opts.keyVersion}` : '';
    const fetchImpl = this.opts.fetchImpl ?? defaultFetch;
    const res = await fetchImpl(`${this.addr}/v1/${this.mount}/sign/${this.opts.keyName}${versionPath}`, {
      method: 'POST',
      headers: this.headers(),
      body: JSON.stringify(body),
    });
    const json = await readJson(res, 'VaultTransitSignerAdapter(sign)');
    const signature = (json.data as { signature?: string } | undefined)?.signature;
    if (typeof signature !== 'string') throw new Error('VaultTransitSignerAdapter: sign response missing data.signature');
    return Buffer.from(signature.replace(/^vault:v\d+:/, ''), 'base64');
  }

  async publicKeyPem(): Promise<string> {
    if (this.pem) return this.pem;
    const fetchImpl = this.opts.fetchImpl ?? defaultFetch;
    const res = await fetchImpl(`${this.addr}/v1/${this.mount}/keys/${this.opts.keyName}`, {
      method: 'GET',
      headers: this.headers(),
    });
    const json = await readJson(res, 'VaultTransitSignerAdapter(keys)');
    const keys = (json.data as { keys?: Record<string, { public_key?: string }> } | undefined)?.keys;
    if (!keys) throw new Error('VaultTransitSignerAdapter: keys response missing data.keys');
    const version = this.opts.keyVersion ?? Math.max(...Object.keys(keys).map(Number));
    const publicKey = keys[String(version)]?.public_key;
    if (typeof publicKey !== 'string') {
      throw new Error(`VaultTransitSignerAdapter: no public key for ${this.opts.keyName} version ${version}`);
    }
    // Vault returns ECDSA keys as PEM but Ed25519 keys as raw base64.
    this.pem = publicKey.includes('BEGIN') ? publicKey : ed25519RawToPem(publicKey);
    return this.pem;
  }
}
