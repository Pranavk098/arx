/**
 * SCIM 2.0 (RFC 7643 / RFC 7644) `/Users` provisioning router, strictly tenant-scoped.
 *
 * The tenant is always the authenticated actor's tenant; a user id belonging to another
 * tenant is indistinguishable from a missing one (404). Setting `active: false` takes effect
 * immediately because the server re-reads the user row on every authenticated request.
 */
import { requirePermission, type Actor } from './auth.js';
import { isRole, type ControlPlaneStore, type Role, type User } from './store.js';

export const SCIM_USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
export const SCIM_LIST_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
export const SCIM_PATCH_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
export const SCIM_ERROR_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:Error';
/** ARX enterprise extension carrying the control-plane RBAC role. */
export const ARX_SCIM_EXTENSION = 'urn:arx-sec:params:scim:schemas:extension:2.0:User';

export interface ScimResponse {
  status: number;
  body?: unknown;
}

export interface ScimRequest {
  actor: Actor;
  method: string;
  /** Path segments after `/scim/v2/Users`, e.g. `[]` or `['<id>']`. */
  segments: string[];
  query: URLSearchParams;
  body: unknown;
  baseUrl: string;
  now?: Date;
}

const scimError = (status: number, detail: string, scimType?: string): ScimResponse => ({
  status,
  body: { schemas: [SCIM_ERROR_SCHEMA], status: String(status), detail, ...(scimType ? { scimType } : {}) },
});

export function toScimUser(u: User, baseUrl: string): Record<string, unknown> {
  return {
    schemas: [SCIM_USER_SCHEMA, ARX_SCIM_EXTENSION],
    id: u.id,
    ...(u.externalId !== null ? { externalId: u.externalId } : {}),
    userName: u.email,
    displayName: u.displayName,
    active: u.active,
    emails: [{ value: u.email, primary: true, type: 'work' }],
    groups: u.groups.map((g) => ({ value: g, display: g })),
    [ARX_SCIM_EXTENSION]: { role: u.role },
    meta: { resourceType: 'User', created: u.createdAt, lastModified: u.updatedAt, location: `${baseUrl}/scim/v2/Users/${u.id}` },
  };
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

function parseBool(v: unknown): boolean | undefined {
  if (typeof v === 'boolean') return v;
  if (typeof v === 'string' && /^(true|false)$/i.test(v)) return v.toLowerCase() === 'true';
  return undefined;
}

function primaryEmail(body: Obj): string | undefined {
  if (typeof body.userName === 'string') return body.userName;
  const emails = Array.isArray(body.emails) ? (body.emails as Obj[]) : [];
  const e = emails.find((x) => x?.primary === true) ?? emails[0];
  return typeof e?.value === 'string' ? e.value : undefined;
}

function roleOf(body: Obj): Role | undefined | 'invalid' {
  const ext = body[ARX_SCIM_EXTENSION];
  if (!isObj(ext) || ext.role === undefined) return undefined;
  return isRole(ext.role) ? ext.role : 'invalid';
}

function groupsOf(body: Obj): string[] | undefined {
  if (!Array.isArray(body.groups)) return undefined;
  return (body.groups as Obj[]).map((g) => (typeof g?.display === 'string' ? g.display : typeof g?.value === 'string' ? g.value : '')).filter((g) => g.length > 0);
}

type UserPatch = Partial<Pick<User, 'externalId' | 'email' | 'displayName' | 'role' | 'active' | 'groups'>>;

/** Applies one attribute assignment (path → value) to a patch; returns an error string on bad input. */
function assign(patch: UserPatch, path: string, value: unknown): string | undefined {
  const p = path.toLowerCase();
  if (p === 'active') {
    const b = parseBool(value);
    if (b === undefined) return 'active must be a boolean';
    patch.active = b;
  } else if (p === 'displayname') {
    if (typeof value !== 'string') return 'displayName must be a string';
    patch.displayName = value;
  } else if (p === 'username') {
    if (typeof value !== 'string' || !value.includes('@')) return 'userName must be an email address';
    patch.email = value;
  } else if (p === 'externalid') {
    if (typeof value !== 'string') return 'externalId must be a string';
    patch.externalId = value;
  } else if (p === `${ARX_SCIM_EXTENSION}:role`.toLowerCase()) {
    if (!isRole(value)) return 'unknown role';
    patch.role = value;
  } else if (p === ARX_SCIM_EXTENSION.toLowerCase()) {
    if (!isObj(value) || !isRole(value.role)) return 'unknown role';
    patch.role = value.role;
  } else if (p === 'groups') {
    const groups = groupsOf({ groups: value });
    if (!groups) return 'groups must be an array';
    patch.groups = groups;
  } else {
    return `unsupported attribute '${path}'`;
  }
  return undefined;
}

function audit(store: ControlPlaneStore, req: ScimRequest, action: string, userId: string, detail: unknown): void {
  store.appendAudit(req.actor.tenantId, { actorId: req.actor.userId, action, resource: `user/${userId}`, detail, ...(req.now ? { now: req.now } : {}) });
}

export function handleScimUsers(store: ControlPlaneStore, req: ScimRequest): ScimResponse {
  requirePermission(req.actor, 'scim-manage', req.actor.tenantId);
  const tenantId = req.actor.tenantId;
  const [id, ...rest] = req.segments;
  if (rest.length > 0) return scimError(404, 'not found');

  if (id === undefined) {
    if (req.method === 'GET') {
      let users = store.listUsers(tenantId);
      const filter = req.query.get('filter');
      if (filter) {
        const m = /^\s*(userName|externalId)\s+eq\s+"([^"]*)"\s*$/i.exec(filter);
        if (!m) return scimError(400, 'only `userName eq "…"` and `externalId eq "…"` filters are supported', 'invalidFilter');
        const [, attr, value] = m as unknown as [string, string, string];
        users = users.filter((u) => (attr.toLowerCase() === 'username' ? u.email.toLowerCase() === value.toLowerCase() : u.externalId === value));
      }
      const startIndex = Math.max(1, Number(req.query.get('startIndex') ?? 1) || 1);
      const count = Math.max(0, Number(req.query.get('count') ?? 100) || 100);
      const page = users.slice(startIndex - 1, startIndex - 1 + count);
      return {
        status: 200,
        body: { schemas: [SCIM_LIST_SCHEMA], totalResults: users.length, startIndex, itemsPerPage: page.length, Resources: page.map((u) => toScimUser(u, req.baseUrl)) },
      };
    }
    if (req.method === 'POST') {
      if (!isObj(req.body)) return scimError(400, 'request body must be a SCIM User', 'invalidSyntax');
      const email = primaryEmail(req.body);
      if (!email || !email.includes('@')) return scimError(400, 'userName (email) is required', 'invalidValue');
      const role = roleOf(req.body);
      if (role === 'invalid') return scimError(400, 'unknown role', 'invalidValue');
      if (store.findUserByEmail(tenantId, email)) return scimError(409, 'userName already exists', 'uniqueness');
      const externalId = typeof req.body.externalId === 'string' ? req.body.externalId : null;
      if (externalId && store.findUserByExternalId(tenantId, externalId)) return scimError(409, 'externalId already exists', 'uniqueness');
      const active = req.body.active === undefined ? true : parseBool(req.body.active);
      if (active === undefined) return scimError(400, 'active must be a boolean', 'invalidValue');
      const user = store.createUser(tenantId, {
        externalId,
        email,
        displayName: typeof req.body.displayName === 'string' ? req.body.displayName : email,
        role: role ?? 'viewer',
        active,
        groups: groupsOf(req.body) ?? [],
        ...(req.now ? { now: req.now } : {}),
      });
      audit(store, req, 'scim.user.create', user.id, { email: user.email, role: user.role, active: user.active });
      return { status: 201, body: toScimUser(user, req.baseUrl) };
    }
    return scimError(405, 'method not allowed');
  }

  const user = store.getUser(tenantId, id);
  if (!user) return scimError(404, 'User not found');

  if (req.method === 'GET') return { status: 200, body: toScimUser(user, req.baseUrl) };

  if (req.method === 'PATCH') {
    if (!isObj(req.body) || !Array.isArray(req.body.Operations)) return scimError(400, `body must be a ${SCIM_PATCH_SCHEMA} message`, 'invalidSyntax');
    const patch: UserPatch = {};
    for (const op of req.body.Operations as unknown[]) {
      if (!isObj(op) || typeof op.op !== 'string') return scimError(400, 'malformed operation', 'invalidSyntax');
      const kind = op.op.toLowerCase();
      if (kind !== 'replace' && kind !== 'add') return scimError(400, `unsupported op '${op.op}'`, 'invalidSyntax');
      if (typeof op.path === 'string') {
        const err = assign(patch, op.path, op.value);
        if (err) return scimError(400, err, 'invalidValue');
      } else if (isObj(op.value)) {
        for (const [k, v] of Object.entries(op.value)) {
          const err = assign(patch, k, v);
          if (err) return scimError(400, err, 'invalidValue');
        }
      } else {
        return scimError(400, 'operation needs a path or an object value', 'noTarget');
      }
    }
    if (patch.email !== undefined && patch.email !== user.email && store.findUserByEmail(tenantId, patch.email)) {
      return scimError(409, 'userName already exists', 'uniqueness');
    }
    const updated = store.updateUser(tenantId, id, patch, req.now)!;
    const action = patch.active === false && user.active ? 'scim.user.deactivate' : 'scim.user.update';
    audit(store, req, action, id, { changed: Object.keys(patch).sort(), active: updated.active, role: updated.role });
    return { status: 200, body: toScimUser(updated, req.baseUrl) };
  }

  if (req.method === 'DELETE') {
    store.deleteUser(tenantId, id);
    audit(store, req, 'scim.user.delete', id, { email: user.email });
    return { status: 204 };
  }

  return scimError(405, 'method not allowed');
}
