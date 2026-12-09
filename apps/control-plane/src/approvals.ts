/**
 * SOC 2 CC8.1 change-approval engine.
 *
 * A change request binds (tenant, subject IR id, patch digest, capability, environment,
 * policy pack). A decision binds the reviewer identity and role, the decision, the rationale
 * and the timestamp, is signed with the tenant's Ed25519 key over its canonical JSON, and is
 * appended to the tenant's hash-chained audit log. Verification needs only the record and the
 * tenant public key, so it works fully offline.
 *
 * This is technical change-control evidence; it is not an attestation by an auditor.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import { AuthError, REVIEWER_ROLES, requirePermission, type Actor } from './auth.js';
import type { ApprovalRecord, ControlPlaneStore, Tenant } from './store.js';

export const APPROVAL_PAYLOAD_SCHEMA = 'arx.soc2-cc8.1.approval/v1' as const;
const SHA256_RE = /^[0-9a-f]{64}$/;

export class ApprovalError extends Error {
  constructor(
    readonly status: 400 | 404 | 409,
    message: string,
  ) {
    super(message);
    this.name = 'ApprovalError';
  }
}

/** Holds tenant Ed25519 private keys in process memory (load from a secret store; never the SQLite DB). */
export class TenantKeyring {
  readonly #keys = new Map<string, string>();

  set(tenantId: string, privateKeyPem: string): void {
    createPrivateKey(privateKeyPem); // validate eagerly
    this.#keys.set(tenantId, privateKeyPem);
  }

  has(tenantId: string): boolean {
    return this.#keys.has(tenantId);
  }

  privateKeyPem(tenantId: string): string {
    const pem = this.#keys.get(tenantId);
    if (!pem) throw new Error(`no signing key loaded for tenant ${tenantId}`);
    return pem;
  }
}

export function generateTenantSigningKeyPair(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

/** Creates a tenant with a fresh Ed25519 approval-signing key; the private key goes only to the keyring. */
export function provisionTenant(
  store: ControlPlaneStore,
  keyring: TenantKeyring,
  t: { id?: string; name: string; policyPackId?: string; now?: Date },
): Tenant {
  const keys = generateTenantSigningKeyPair();
  const tenant = store.createTenant({
    ...(t.id !== undefined ? { id: t.id } : {}),
    name: t.name,
    signingPublicKeyPem: keys.publicKeyPem,
    policyPackId: t.policyPackId ?? 'owasp-agentic-soc2',
    ...(t.now !== undefined ? { now: t.now } : {}),
  });
  keyring.set(tenant.id, keys.privateKeyPem);
  store.appendAudit(tenant.id, { actorId: 'system', action: 'tenant.provision', resource: `tenant/${tenant.id}`, detail: { name: tenant.name, policyPackId: tenant.policyPackId }, ...(t.now ? { now: t.now } : {}) });
  return tenant;
}

/** The exact canonical payload that is signed for a decided approval. */
export function approvalSigningPayload(r: ApprovalRecord): Record<string, unknown> {
  return {
    schema: APPROVAL_PAYLOAD_SCHEMA,
    approvalId: r.id,
    tenantId: r.tenantId,
    subjectIrId: r.subjectIrId,
    patchDigestSha256: r.patchDigestSha256,
    capabilitySlug: r.capabilitySlug,
    environment: r.environment,
    decision: r.status,
    requestedBy: r.requestedBy,
    reviewerId: r.reviewerId,
    reviewerRole: r.reviewerRole,
    policyPackId: r.policyPackId,
    rationale: r.rationale,
    decidedAt: r.decidedAt,
  };
}

export interface RequestApprovalInput {
  actor: Actor;
  tenantId: string;
  subjectIrId: string;
  patchDigestSha256: string;
  capabilitySlug: string;
  environment: string;
  policyPackId?: string;
  rationale?: string;
  now?: Date;
}

/** Opens a PENDING CC8.1 change request for a capability registered in the same tenant. */
export function requestApproval(store: ControlPlaneStore, input: RequestApprovalInput): ApprovalRecord {
  requirePermission(input.actor, 'request-approval', input.tenantId);
  if (!SHA256_RE.test(input.subjectIrId)) throw new ApprovalError(400, 'subjectIrId must be a lowercase sha256 hex digest');
  if (!SHA256_RE.test(input.patchDigestSha256)) throw new ApprovalError(400, 'patchDigestSha256 must be a lowercase sha256 hex digest');
  if (store.findCapabilities(input.tenantId, input.capabilitySlug, input.environment).length === 0) {
    throw new ApprovalError(404, 'capability not found');
  }
  const tenant = store.getTenant(input.tenantId);
  if (!tenant) throw new ApprovalError(404, 'tenant not found');
  const record: ApprovalRecord = {
    id: randomUUID(),
    tenantId: input.tenantId,
    subjectIrId: input.subjectIrId,
    patchDigestSha256: input.patchDigestSha256,
    capabilitySlug: input.capabilitySlug,
    environment: input.environment,
    status: 'PENDING',
    requestedBy: input.actor.userId,
    reviewerId: null,
    reviewerRole: null,
    policyPackId: input.policyPackId ?? tenant.policyPackId,
    rationale: input.rationale ?? null,
    decidedAt: null,
    signatureBase64: null,
    canonicalSha256: null,
  };
  store.transaction(() => {
    store.insertApproval(record);
    store.appendAudit(input.tenantId, {
      actorId: input.actor.userId,
      action: 'approval.request',
      resource: `approval/${record.id}`,
      detail: { subjectIrId: record.subjectIrId, patchDigestSha256: record.patchDigestSha256, capabilitySlug: record.capabilitySlug, environment: record.environment, policyPackId: record.policyPackId },
      ...(input.now ? { now: input.now } : {}),
    });
  });
  return record;
}

export interface DecideApprovalInput {
  actor: Actor;
  tenantId: string;
  approvalId: string;
  decision: 'APPROVED' | 'REJECTED';
  rationale: string;
  now?: Date;
}

/**
 * Records a signed APPROVED/REJECTED decision. Enforces reviewer role and separation of
 * duties (the requester can never decide their own change), and refuses double decisions.
 */
export function decideApproval(store: ControlPlaneStore, keyring: TenantKeyring, input: DecideApprovalInput): ApprovalRecord {
  requirePermission(input.actor, 'decide-approval', input.tenantId);
  if (!REVIEWER_ROLES.includes(input.actor.role)) throw new AuthError(403, `role ${input.actor.role} may not decide approvals`);
  if (input.decision !== 'APPROVED' && input.decision !== 'REJECTED') throw new ApprovalError(400, 'decision must be APPROVED or REJECTED');
  if (typeof input.rationale !== 'string' || input.rationale.trim().length === 0) throw new ApprovalError(400, 'rationale is required');

  const current = store.getApproval(input.tenantId, input.approvalId);
  if (!current) throw new ApprovalError(404, 'approval not found');
  if (current.requestedBy === input.actor.userId) throw new AuthError(403, 'separation of duties: requester cannot decide their own change');
  if (current.status !== 'PENDING') throw new ApprovalError(409, `approval already ${current.status}`);

  const decided: ApprovalRecord = {
    ...current,
    status: input.decision,
    reviewerId: input.actor.userId,
    reviewerRole: input.actor.role,
    rationale: input.rationale,
    decidedAt: (input.now ?? new Date()).toISOString(),
  };
  const canonical = canonicalJson(approvalSigningPayload(decided));
  decided.canonicalSha256 = sha256Hex(canonical);
  decided.signatureBase64 = sign(null, Buffer.from(canonical, 'utf8'), createPrivateKey(keyring.privateKeyPem(input.tenantId))).toString('base64');

  store.transaction(() => {
    if (!store.recordDecision(input.tenantId, input.approvalId, decided)) throw new ApprovalError(409, 'approval already decided');
    store.appendAudit(input.tenantId, {
      actorId: input.actor.userId,
      action: `approval.${input.decision === 'APPROVED' ? 'approve' : 'reject'}`,
      resource: `approval/${decided.id}`,
      detail: { canonicalSha256: decided.canonicalSha256, signatureBase64: decided.signatureBase64, reviewerRole: decided.reviewerRole },
      ...(input.now ? { now: input.now } : {}),
    });
  });
  return decided;
}

/**
 * Offline verification of a decided CC8.1 approval record against the tenant public key.
 * Returns false for pending records, digest mismatches, or any signature failure.
 */
export function verifyApprovalSignature(record: ApprovalRecord, publicKeyPem: string): boolean {
  if (record.status === 'PENDING' || !record.signatureBase64 || !record.canonicalSha256) return false;
  try {
    const canonical = canonicalJson(approvalSigningPayload(record));
    if (sha256Hex(canonical) !== record.canonicalSha256) return false;
    const key = createPublicKey(publicKeyPem);
    if (key.asymmetricKeyType !== 'ed25519') return false;
    return verify(null, Buffer.from(canonical, 'utf8'), key, Buffer.from(record.signatureBase64, 'base64'));
  } catch {
    return false;
  }
}
