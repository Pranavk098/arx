/**
 * Zero-SDK Azure Key Vault ExternalSignerAdapter (E2.3b).
 *
 * Uses Azure Key Vault REST API 7.4 over the injectable FetchLike contract and
 * pure Node 24 node:crypto — zero @azure/* SDK imports. Private keys stay
 * inside the customer vault: ARX sends only the SHA-256/SHA-384 digest and
 * converts Azure Key Vault's raw IEEE P1363 (r || s) ECDSA signatures into
 * canonical ASN.1 DER so verifyDsseEnvelope() verifies them directly offline.
 */
import { createHash, createPublicKey, type JsonWebKey } from 'node:crypto';
import { defaultFetch, type FetchLike, type FetchLikeResponse } from './fetch.js';
import type { ExternalSignerAdapter } from './trust.js';

export type AzureKeyVaultAlgorithm = 'ecdsa-p256' | 'ecdsa-p384' | 'rs256';

export interface AzureKeyVaultUrlOptions {
  /** Allow custom non-vault.azure.net endpoints (e.g., private link or local mock). Defaults to false. */
  allowCustomEndpoint?: boolean;
  /** Allow plain http:// endpoints for explicit local dev testing. Defaults to false. */
  allowInsecureDevEndpoint?: boolean;
  /** Explicit sovereign-cloud DNS suffixes to accept in addition to vault.azure.net (e.g., vault.usgovcloudapi.net). */
  allowedSovereignSuffixes?: readonly string[];
}

export interface AzureKeyVaultSignerOptions extends AzureKeyVaultUrlOptions {
  /** Vault origin, e.g. https://my-vault.vault.azure.net. */
  vaultUrl: string;
  /** Key name within the vault (1-127 alphanumeric/hyphen characters). */
  keyName: string;
  /** Key version identifier (1-128 alphanumeric characters). */
  keyVersion: string;
  /** OAuth2 bearer token for https://vault.azure.net, or an async token provider refreshed per request. */
  accessToken: string | (() => Promise<string>);
  /** Signing algorithm. Defaults to 'ecdsa-p256'. */
  algorithm?: AzureKeyVaultAlgorithm;
  /** Azure Key Vault REST API version. Defaults to '7.4'. */
  apiVersion?: string;
  /** Optional DSSE keyid override; defaults to `{vaultUrl}/keys/{keyName}/{keyVersion}`. */
  keyId?: string;
  fetchImpl?: FetchLike;
}

const DEFAULT_API_VERSION = '7.4';
const VAULT_LABEL_SRC = '[a-z](?:[a-z0-9]|-(?=[a-z0-9])){1,22}[a-z0-9]';
const AZURE_VAULT_HOST_RE = new RegExp(`^${VAULT_LABEL_SRC}\\.vault\\.azure\\.net$`, 'i');
const VAULT_LABEL_RE = new RegExp(`^${VAULT_LABEL_SRC}$`, 'i');
const KEY_NAME_RE = /^[A-Za-z0-9-]{1,127}$/;
const KEY_VERSION_RE = /^[A-Za-z0-9]{1,128}$/;
const API_VERSION_RE = /^(?:\d+\.\d+|\d{4}-\d{2}-\d{2})(?:-preview)?$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const IPV4_LITERAL_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const KNOWN_SOVEREIGN_SUFFIXES = new Set([
  'vault.usgovcloudapi.net',
  'vault.azure.cn',
  'vault.microsoftazure.de',
  'vault.cloudapi.eaglex.ic.gov',
  'vault.cloudapi.microsoft.scloud',
]);

interface AlgorithmSpec {
  readonly akvAlg: 'ES256' | 'ES384' | 'RS256';
  readonly hashAlg: 'sha256' | 'sha384';
  readonly coordLen?: number;
  readonly jwkKty: 'EC' | 'RSA';
  readonly jwkCrv?: 'P-256' | 'P-384';
}

const ALGORITHM_SPECS: Record<AzureKeyVaultAlgorithm, AlgorithmSpec> = {
  'ecdsa-p256': { akvAlg: 'ES256', hashAlg: 'sha256', coordLen: 32, jwkKty: 'EC', jwkCrv: 'P-256' },
  'ecdsa-p384': { akvAlg: 'ES384', hashAlg: 'sha384', coordLen: 48, jwkKty: 'EC', jwkCrv: 'P-384' },
  rs256: { akvAlg: 'RS256', hashAlg: 'sha256', jwkKty: 'RSA' },
};

function matchesSovereignHost(hostname: string, allowedSuffixes: readonly string[] | undefined): boolean {
  if (!allowedSuffixes || allowedSuffixes.length === 0) return false;
  const lower = hostname.toLowerCase();
  for (const rawSuffix of allowedSuffixes) {
    const suffix = rawSuffix.toLowerCase();
    if (!KNOWN_SOVEREIGN_SUFFIXES.has(suffix)) {
      throw new Error(`validateAzureKeyVaultUrl: unsupported sovereign suffix ${JSON.stringify(rawSuffix)}`);
    }
    const dotSuffix = `.${suffix}`;
    if (lower.endsWith(dotSuffix)) {
      const label = lower.slice(0, lower.length - dotSuffix.length);
      if (VAULT_LABEL_RE.test(label)) return true;
    }
  }
  return false;
}

/**
 * Validates and normalizes an Azure Key Vault endpoint URL.
 *
 * Enforces strict HTTPS and `https://<vault>.vault.azure.net` host matching by
 * default, rejecting embedded credentials, query strings, fragments, non-root
 * paths, IP literals, and lookalike hostnames unless explicit dev overrides are
 * provided.
 */
export function validateAzureKeyVaultUrl(rawUrl: string, opts: AzureKeyVaultUrlOptions = {}): string {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    throw new Error('validateAzureKeyVaultUrl: vaultUrl must be a non-empty string');
  }
  if (rawUrl.trim() !== rawUrl || /[\u0000-\u001f\u007f]/.test(rawUrl)) {
    throw new Error('validateAzureKeyVaultUrl: vaultUrl must not contain leading/trailing whitespace or control characters');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`validateAzureKeyVaultUrl: invalid URL ${JSON.stringify(rawUrl)}`);
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('validateAzureKeyVaultUrl: credentials in vaultUrl are forbidden');
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    throw new Error('validateAzureKeyVaultUrl: query strings and fragments in vaultUrl are forbidden');
  }
  if (parsed.pathname !== '' && parsed.pathname !== '/') {
    throw new Error(`validateAzureKeyVaultUrl: non-root pathname ${JSON.stringify(parsed.pathname)} is forbidden`);
  }

  const allowHttp = opts.allowInsecureDevEndpoint === true;
  if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
    throw new Error(`validateAzureKeyVaultUrl: vaultUrl must use https: (got ${parsed.protocol})`);
  }

  const hostname = parsed.hostname;
  if (!hostname) {
    throw new Error('validateAzureKeyVaultUrl: vaultUrl must include a hostname');
  }

  if (opts.allowCustomEndpoint !== true) {
    if (parsed.port !== '') {
      throw new Error(`validateAzureKeyVaultUrl: non-default port ${JSON.stringify(parsed.port)} is forbidden`);
    }
    if (hostname.startsWith('[') || hostname.includes(':') || IPV4_LITERAL_RE.test(hostname)) {
      throw new Error(`validateAzureKeyVaultUrl: IP literal host ${JSON.stringify(hostname)} is forbidden`);
    }
    const isStandardVault = AZURE_VAULT_HOST_RE.test(hostname);
    const isSovereignVault = !isStandardVault && matchesSovereignHost(hostname, opts.allowedSovereignSuffixes);
    if (!isStandardVault && !isSovereignVault) {
      throw new Error(
        `validateAzureKeyVaultUrl: hostname ${JSON.stringify(hostname)} does not match <vault>.vault.azure.net`,
      );
    }
  }

  return parsed.origin;
}

function encodeDerLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeDerPositiveInteger(coord: Uint8Array): Buffer {
  let offset = 0;
  while (offset < coord.length - 1 && coord[offset] === 0x00) {
    offset += 1;
  }
  const trimmed = coord.subarray(offset);
  const needsZeroPrefix = (trimmed[0]! & 0x80) !== 0;
  const body = needsZeroPrefix ? Buffer.concat([Buffer.from([0x00]), Buffer.from(trimmed)]) : Buffer.from(trimmed);
  return Buffer.concat([Buffer.from([0x02]), encodeDerLength(body.length), body]);
}

/**
 * Converts a fixed-width IEEE P1363 ECDSA signature (`r || s`, `2 * coordLen`
 * bytes, as returned by Azure Key Vault ES256/ES384) into a canonical ASN.1 DER
 * `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
 */
export function ieeeP1363ToDer(raw: Uint8Array, coordLen: number): Buffer {
  if (!Number.isInteger(coordLen) || coordLen <= 0) {
    throw new Error(`ieeeP1363ToDer: coordLen must be a positive integer, got ${coordLen}`);
  }
  if (raw.length !== coordLen * 2) {
    throw new Error(`ieeeP1363ToDer: expected ${coordLen * 2} raw signature bytes, got ${raw.length}`);
  }
  const rDer = encodeDerPositiveInteger(raw.subarray(0, coordLen));
  const sDer = encodeDerPositiveInteger(raw.subarray(coordLen, coordLen * 2));
  const bodyLen = rDer.length + sDer.length;
  return Buffer.concat([Buffer.from([0x30]), encodeDerLength(bodyLen), rDer, sDer]);
}

async function readJson(res: FetchLikeResponse, context: string): Promise<Record<string, unknown>> {
  if (!res.ok) throw new Error(`${context}: request failed with HTTP ${res.status}`);
  const parsed = await res.json();
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${context}: expected JSON object response`);
  }
  return parsed as Record<string, unknown>;
}

export class AzureKeyVaultSignerAdapter implements ExternalSignerAdapter {
  readonly keyId: string;
  readonly algorithm: AzureKeyVaultAlgorithm;
  readonly signingMode = 'customer-ca' as const;

  private readonly vaultUrl: string;
  private readonly keyName: string;
  private readonly keyVersion: string;
  private readonly apiVersion: string;
  private readonly spec: AlgorithmSpec;
  private readonly fetchImpl: FetchLike;
  private readonly accessToken: string | (() => Promise<string>);
  private pem?: string;

  constructor(opts: AzureKeyVaultSignerOptions) {
    this.vaultUrl = validateAzureKeyVaultUrl(opts.vaultUrl, {
      allowCustomEndpoint: opts.allowCustomEndpoint,
      allowInsecureDevEndpoint: opts.allowInsecureDevEndpoint,
      allowedSovereignSuffixes: opts.allowedSovereignSuffixes,
    });
    if (typeof opts.keyName !== 'string' || !KEY_NAME_RE.test(opts.keyName)) {
      throw new Error(`AzureKeyVaultSignerAdapter: invalid keyName ${JSON.stringify(opts.keyName)}`);
    }
    if (typeof opts.keyVersion !== 'string' || !KEY_VERSION_RE.test(opts.keyVersion)) {
      throw new Error(`AzureKeyVaultSignerAdapter: invalid keyVersion ${JSON.stringify(opts.keyVersion)}`);
    }
    const apiVersion = opts.apiVersion ?? DEFAULT_API_VERSION;
    if (typeof apiVersion !== 'string' || !API_VERSION_RE.test(apiVersion)) {
      throw new Error(`AzureKeyVaultSignerAdapter: invalid apiVersion ${JSON.stringify(apiVersion)}`);
    }
    const algorithm = opts.algorithm ?? 'ecdsa-p256';
    const spec = ALGORITHM_SPECS[algorithm];
    if (!spec) {
      throw new Error(`AzureKeyVaultSignerAdapter: unsupported algorithm ${JSON.stringify(algorithm)}`);
    }

    this.keyName = opts.keyName;
    this.keyVersion = opts.keyVersion;
    this.apiVersion = apiVersion;
    this.algorithm = algorithm;
    this.spec = spec;
    this.accessToken = opts.accessToken;
    this.fetchImpl = opts.fetchImpl ?? defaultFetch;
    this.keyId = opts.keyId ?? `${this.vaultUrl}/keys/${this.keyName}/${this.keyVersion}`;
  }

  private async resolveToken(): Promise<string> {
    const token = typeof this.accessToken === 'function' ? await this.accessToken() : this.accessToken;
    if (typeof token !== 'string' || token.length === 0) {
      throw new Error('AzureKeyVaultSignerAdapter: accessToken resolved to an empty string');
    }
    return token;
  }

  async sign(paeBytes: Uint8Array): Promise<Uint8Array> {
    const digest = createHash(this.spec.hashAlg).update(paeBytes).digest();
    const token = await this.resolveToken();
    const url = `${this.vaultUrl}/keys/${this.keyName}/${this.keyVersion}/sign?api-version=${this.apiVersion}`;
    const res = await this.fetchImpl(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        alg: this.spec.akvAlg,
        value: digest.toString('base64url'),
      }),
    });
    const json = await readJson(res, 'AzureKeyVaultSignerAdapter(sign)');
    if (typeof json.value !== 'string' || json.value.length === 0 || !BASE64URL_RE.test(json.value)) {
      throw new Error('AzureKeyVaultSignerAdapter: sign response missing valid base64url value');
    }
    const raw = Buffer.from(json.value, 'base64url');
    if (this.spec.coordLen !== undefined) {
      return ieeeP1363ToDer(raw, this.spec.coordLen);
    }
    if (raw.length === 0) {
      throw new Error('AzureKeyVaultSignerAdapter: sign response decoded to empty signature');
    }
    return raw;
  }

  async publicKeyPem(): Promise<string> {
    if (this.pem) return this.pem;
    const token = await this.resolveToken();
    const url = `${this.vaultUrl}/keys/${this.keyName}/${this.keyVersion}?api-version=${this.apiVersion}`;
    const res = await this.fetchImpl(url, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
      },
    });
    const json = await readJson(res, 'AzureKeyVaultSignerAdapter(getKey)');
    const rawKey = json.key;
    if (rawKey === null || typeof rawKey !== 'object' || Array.isArray(rawKey)) {
      throw new Error('AzureKeyVaultSignerAdapter: getKey response missing key JWK object');
    }
    const jwk = rawKey as Record<string, unknown>;
    if (jwk.kty !== this.spec.jwkKty) {
      throw new Error(
        `AzureKeyVaultSignerAdapter: key JWK kty ${JSON.stringify(jwk.kty)} does not match expected ${this.spec.jwkKty}`,
      );
    }

    let publicJwk: JsonWebKey;
    if (this.spec.jwkKty === 'EC') {
      const expectedCrv = this.spec.jwkCrv;
      if (typeof jwk.crv !== 'string' || jwk.crv !== expectedCrv) {
        throw new Error(
          `AzureKeyVaultSignerAdapter: key JWK crv ${JSON.stringify(jwk.crv)} does not match expected ${expectedCrv}`,
        );
      }
      if (typeof jwk.x !== 'string' || jwk.x.length === 0 || typeof jwk.y !== 'string' || jwk.y.length === 0) {
        throw new Error('AzureKeyVaultSignerAdapter: EC JWK missing x/y coordinates');
      }
      publicJwk = { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y };
    } else {
      if (typeof jwk.n !== 'string' || jwk.n.length === 0 || typeof jwk.e !== 'string' || jwk.e.length === 0) {
        throw new Error('AzureKeyVaultSignerAdapter: RSA JWK missing n/e parameters');
      }
      publicJwk = { kty: 'RSA', n: jwk.n, e: jwk.e };
    }

    const keyObj = createPublicKey({ key: publicJwk, format: 'jwk' });
    this.pem = keyObj.export({ type: 'spki', format: 'pem' }).toString();
    return this.pem;
  }
}
