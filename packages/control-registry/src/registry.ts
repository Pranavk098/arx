import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { KeyLike } from 'node:crypto';
import { ControlCatalogSchema, SignedControlCatalogSchema, type ControlCatalog, type ControlRecord, type SignedControlCatalog } from './schema.js';
import { signControlCatalog, verifyControlCatalog, verifySignedCatalogBytes } from './signing.js';

export type ControlRegistryErrorCode = 'UNKNOWN_CONTROL' | 'UNREVIEWED_CONTROL' | 'STALE_CONTROL' | 'INVALID_SIGNATURE';

export class ControlRegistryError extends Error {
  constructor(readonly code: ControlRegistryErrorCode, message: string) {
    super(message);
    this.name = 'ControlRegistryError';
  }
}

export interface ControlCitation {
  controlId: string;
  framework: string;
  version: string;
  agency: string;
  clauseRef: string;
  sourceUrl: string;
}

export interface ControlLookup {
  getControl(controlId: string): ControlRecord | null;
  assertControlExists(controlId: string, opts?: { maxAgeDays?: number; now?: Date }): ControlRecord;
  controlsForRule(ruleId: string): ControlRecord[];
  listByFramework(framework: string): ControlRecord[];
  toCitation(controlId: string): ControlCitation;
}

export class ControlRegistry implements ControlLookup {
  readonly signedCatalog: SignedControlCatalog;
  private readonly controlsById: Map<string, ControlRecord>;

  constructor(signedCatalog: unknown, publicKey: KeyLike | string) {
    const parsed = SignedControlCatalogSchema.safeParse(signedCatalog);
    if (!parsed.success || !verifySignedCatalogBytes(signedCatalog, publicKey)) {
      throw new ControlRegistryError('INVALID_SIGNATURE', 'control catalog signature or schema is invalid');
    }
    this.signedCatalog = parsed.data;
    this.controlsById = new Map(parsed.data.catalog.controls.map((control) => [control.controlId, control]));
  }

  getControl(controlId: string): ControlRecord | null {
    return this.controlsById.get(controlId) ?? null;
  }

  assertControlExists(controlId: string, opts: { maxAgeDays?: number; now?: Date } = {}): ControlRecord {
    const control = this.getControl(controlId);
    if (control === null) throw new ControlRegistryError('UNKNOWN_CONTROL', `unknown control: ${controlId}`);
    if (control.reviewStatus !== 'reviewed') {
      throw new ControlRegistryError('UNREVIEWED_CONTROL', `control is ${control.reviewStatus}: ${controlId}`);
    }
    if (opts.maxAgeDays !== undefined) {
      const age = (opts.now ?? new Date()).getTime() - Date.parse(`${control.lastReviewedDate}T00:00:00.000Z`);
      if (age > opts.maxAgeDays * 86_400_000) {
        throw new ControlRegistryError('STALE_CONTROL', `control review is stale: ${controlId}`);
      }
    }
    return control;
  }

  controlsForRule(ruleId: string): ControlRecord[] {
    return this.signedCatalog.catalog.controls.filter(
      (control) => control.reviewStatus === 'reviewed' && control.verifiableChecks.includes(ruleId),
    );
  }

  listByFramework(framework: string): ControlRecord[] {
    return this.signedCatalog.catalog.controls.filter((control) => control.framework === framework);
  }

  toCitation(controlId: string): ControlCitation {
    const { controlId: id, framework, version, agency, clauseRef, sourceUrl } = this.assertControlExists(controlId);
    return { controlId: id, framework, version, agency, clauseRef, sourceUrl };
  }
}

export function loadDefaultControlRegistry(): ControlRegistry {
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const catalogPaths = [
    path.join(moduleDir, 'catalogs', 'arx-enterprise-controls.v1.signed.json'),
    path.join(moduleDir, '..', 'catalogs', 'arx-enterprise-controls.v1.signed.json'),
  ];
  const catalogPath = catalogPaths.find(existsSync);
  const keyPath = catalogPaths.map((file) => path.join(path.dirname(file), 'catalog.pub.pem')).find(existsSync);
  if (catalogPath === undefined || keyPath === undefined) {
    throw new ControlRegistryError('INVALID_SIGNATURE', 'default signed control catalog or public key is missing');
  }

  let signedCatalog: unknown;
  try {
    signedCatalog = JSON.parse(readFileSync(catalogPath, 'utf8'));
    const publicKey = readFileSync(keyPath, 'utf8');
    if (!verifyControlCatalog(signedCatalog, publicKey)) {
      const parsed = SignedControlCatalogSchema.safeParse(signedCatalog);
      if (parsed.success && parsed.data.catalog.controls.some((control) => control.reviewStatus !== 'reviewed')) {
        throw new ControlRegistryError('UNREVIEWED_CONTROL', 'default catalog contains unreviewed controls');
      }
      throw new ControlRegistryError('INVALID_SIGNATURE', 'default catalog signature verification failed');
    }
    return new ControlRegistry(signedCatalog, publicKey);
  } catch (error) {
    if (error instanceof ControlRegistryError) throw error;
    throw new ControlRegistryError('INVALID_SIGNATURE', `cannot load default control catalog: ${String(error)}`);
  }
}

/** Loads the bundled unsigned OSS reference draft catalog (requires customer GRC review + signing before audit use). */
export function loadDraftReferenceCatalog(): ControlCatalog {
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.join(moduleDir, 'catalogs', 'arx-enterprise-controls.v1.json'),
    path.join(moduleDir, '..', 'catalogs', 'arx-enterprise-controls.v1.json'),
  ];
  const filePath = candidates.find(existsSync);
  if (!filePath) {
    throw new ControlRegistryError('INVALID_SIGNATURE', 'bundled OSS draft control catalog is missing');
  }
  return ControlCatalogSchema.parse(JSON.parse(readFileSync(filePath, 'utf8')));
}

export interface PromoteAndSignOptions {
  reviewer: { id: string; role: string };
  privateKey: KeyLike | string;
  keyId: string;
  now?: Date;
}

/**
 * Promotes a reviewed draft catalog to `reviewStatus: 'reviewed'` under an explicit
 * customer/organization reviewer identity and signs it with Ed25519.
 */
export function promoteAndSignCatalog(draftCatalog: ControlCatalog, opts: PromoteAndSignOptions): SignedControlCatalog {
  const now = opts.now ?? new Date();
  const reviewDate = now.toISOString().slice(0, 10);
  const promoted: ControlCatalog = {
    ...draftCatalog,
    publishedAt: now.toISOString(),
    controls: draftCatalog.controls.map((c) => ({
      ...c,
      reviewer: { id: opts.reviewer.id, role: opts.reviewer.role },
      lastReviewedDate: reviewDate,
      reviewStatus: 'reviewed' as const,
    })),
  };
  return signControlCatalog(promoted, opts.privateKey, { keyId: opts.keyId, signedAt: now.toISOString() });
}
