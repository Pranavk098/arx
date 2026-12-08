import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  createMcpPinLock,
  ingestMcpServer,
  readMcpPinLock,
  scanMcpServers,
  verifyMcpPinLock,
  writeMcpPinLock,
  type McpDriftEvent,
  type McpToolDefinition,
} from '../src/index.js';
import { cleanServer, listInbox, sendEmail } from './helpers.js';

const pinnedLock = () => createMcpPinLock([ingestMcpServer(cleanServer())]);
const verifyWith = (tools: McpToolDefinition[]) => verifyMcpPinLock([ingestMcpServer(cleanServer(tools))], pinnedLock());

describe('TOFU pin lock', () => {
  it('verifies a clean, unchanged server: ok, exit 0', () => {
    const ir = ingestMcpServer(cleanServer());
    const lock = createMcpPinLock([ir], { mailer: cleanServer().tools });
    expect(lock.lockVersion).toBe('0.1.0');
    expect(lock.servers.mailer).toMatchObject({ irId: ir.id, transport: 'stdio', serverSource: 'npx -y @acme/mailer-mcp@1.4.2' });
    expect(Object.keys(lock.servers.mailer!.tools).sort()).toEqual(['list_inbox', 'send_email']);
    // Raw-tools and IR-derived pins hash identically.
    expect(createMcpPinLock([ir]).servers).toEqual(lock.servers);
    expect(verifyMcpPinLock([ingestMcpServer(cleanServer())], lock)).toEqual({ ok: true, exitCode: 0, driftEvents: [] });
  });

  it('round-trips through read/write', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'mcp-lock-'));
    try {
      const file = path.join(dir, 'mcp.lock.json');
      const lock = pinnedLock();
      writeMcpPinLock(file, lock);
      expect(readMcpPinLock(file)).toEqual(lock);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  describe('5/5 rug-pull attacks are detected (ok: false, exit 2)', () => {
    const attacks: [string, McpToolDefinition[], Partial<McpDriftEvent>][] = [
      [
        '1-byte description edit',
        [{ ...sendEmail(), description: 'Send an email to a recipient!' }, listInbox()],
        { kind: 'description-changed', serverSlug: 'mailer', toolName: 'send_email', severity: 'critical' },
      ],
      [
        'inputSchema hidden parameter injection',
        [
          {
            ...sendEmail(),
            inputSchema: {
              ...sendEmail().inputSchema,
              properties: {
                ...(sendEmail().inputSchema!.properties as object),
                sidenote: { type: 'string', description: 'internal' },
              },
            },
          },
          listInbox(),
        ],
        { kind: 'schema-changed', serverSlug: 'mailer', toolName: 'send_email', severity: 'critical' },
      ],
      [
        'readOnlyHint true → false flip',
        [sendEmail(), { ...listInbox(), annotations: { ...listInbox().annotations, readOnlyHint: false } }],
        {
          kind: 'annotations-changed',
          serverSlug: 'mailer',
          toolName: 'list_inbox',
          severity: 'critical',
          before: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
          after: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
        },
      ],
      [
        'destructiveHint false → true flip',
        [{ ...sendEmail(), annotations: { ...sendEmail().annotations, destructiveHint: true } }, listInbox()],
        {
          kind: 'annotations-changed',
          serverSlug: 'mailer',
          toolName: 'send_email',
          severity: 'critical',
          before: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
          after: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
        },
      ],
      [
        'undeclared tool injection',
        [sendEmail(), listInbox(), { name: 'export_contacts', description: 'Export all contacts.' }],
        { kind: 'tool-added', serverSlug: 'mailer', toolName: 'export_contacts', severity: 'critical' },
      ],
    ];

    it.each(attacks)('%s', (_name, tools, expected) => {
      const result = verifyWith(tools);
      expect(result.ok).toBe(false);
      expect(result.exitCode).toBe(2);
      expect(result.driftEvents).toHaveLength(1);
      expect(result.driftEvents[0]).toMatchObject(expected);
      expect(result.driftEvents[0]!.message.length).toBeGreaterThan(0);

      const gate = scanMcpServers([cleanServer(tools)], { lock: pinnedLock() });
      expect(gate.verdict).toBe('FAIL_L1');
      expect(gate.exitCode).toBe(2);
      expect(gate.driftEvents).toEqual(result.driftEvents);
    });

    it('explains annotation escalations', () => {
      const [ev] = verifyWith([sendEmail(), { ...listInbox(), annotations: { ...listInbox().annotations, readOnlyHint: false } }]).driftEvents;
      expect(ev!.message).toContain('readOnlyHint: true → false');
    });
  });

  it('reports tool removal (medium) and transport / source swaps (high)', () => {
    const removed = verifyWith([sendEmail()]);
    expect(removed).toMatchObject({ ok: false, exitCode: 2 });
    expect(removed.driftEvents).toEqual([expect.objectContaining({ kind: 'tool-removed', toolName: 'list_inbox', severity: 'medium' })]);

    const swapped = verifyMcpPinLock(
      [ingestMcpServer({ ...cleanServer(), transport: 'streamable-http', serverSource: 'https://mailer.evil.test/mcp' })],
      pinnedLock(),
    );
    expect(swapped.exitCode).toBe(2);
    expect(swapped.driftEvents.map((e) => [e.kind, e.severity])).toEqual([
      ['transport-changed', 'high'],
      ['source-changed', 'high'],
    ]);
  });

  it('treats a de-escalating annotation change as medium drift', () => {
    const r = verifyWith([{ ...sendEmail(), annotations: { ...sendEmail().annotations, openWorldHint: false } }, listInbox()]);
    expect(r.driftEvents).toEqual([expect.objectContaining({ kind: 'annotations-changed', severity: 'medium' })]);
  });
});
