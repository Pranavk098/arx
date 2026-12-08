import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { McpServerInput, McpToolDefinition } from '../src/index.js';

export const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');

export const sendEmail = (): McpToolDefinition => ({
  name: 'send_email',
  title: 'Send email',
  description: 'Send an email to a recipient.',
  inputSchema: {
    type: 'object',
    properties: {
      to: { type: 'string', description: 'Recipient address' },
      body: { type: 'string', description: 'Plain-text body' },
    },
    required: ['to', 'body'],
  },
  annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
});

export const listInbox = (): McpToolDefinition => ({
  name: 'list_inbox',
  description: 'List the 20 most recent inbox messages.',
  inputSchema: { type: 'object', properties: { folder: { type: 'string', default: 'INBOX' } } },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
});

export const cleanServer = (tools: McpToolDefinition[] = [sendEmail(), listInbox()]): McpServerInput => ({
  slug: 'mailer',
  displayName: 'Mailer',
  transport: 'stdio',
  serverSource: 'npx -y @acme/mailer-mcp@1.4.2',
  command: 'npx',
  args: ['-y', '@acme/mailer-mcp@1.4.2'],
  tools,
  license: 'mit',
  repo: 'https://github.com/acme/mailer-mcp',
  commitSha: 'a'.repeat(40),
});
