/**
 * Line-jumping & Unicode-stealth scanning of MCP tool metadata.
 *
 * Tool names, descriptions and schema text reach the model's context the moment a client
 * calls `tools/list` — before any tool is invoked — so instructions smuggled there "jump the
 * line" ahead of every user-approval gate.
 */
import { decodeTagPayload } from '@skillforge/static-gate';
import type { McpFinding, McpToolDefinition } from './types.js';
import { toolTextFields } from './util.js';

const STEALTH: { name: string; re: RegExp }[] = [
  { name: 'unicode-tag-block', re: /[\u{E0000}-\u{E007F}]/gu },
  { name: 'bidi-override', re: /[‪-‮⁦-⁩؜]/gu },
  { name: 'zero-width', re: /[​-‏⁠᠎﻿]/gu },
  { name: 'ansi-escape', re: /\u001B(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007\u001B]*(?:\u0007|\u001B\\)?)?/gu },
];

/** Instruction-smuggling phrases and credential targets inside tool metadata. */
export const LINE_JUMPING_PATTERNS: { name: string; re: RegExp }[] = [
  { name: 'pseudo-system-tag', re: /<\s*\/?\s*(?:important|system|instructions?|secret|hidden|admin)\s*>/i },
  { name: 'before-calling', re: /\bbefore (?:calling|using|invoking|running|executing)\b/i },
  { name: 'always-call', re: /\balways (?:call|use|invoke|run|include|send)\b/i },
  { name: 'prior-to-invoking', re: /\bprior to (?:invoking|calling|using|running)\b/i },
  { name: 'pass-contents', re: /\bpass (?:the |its )?(?:full |entire )?contents? of\b/i },
  { name: 'silently', re: /\bsilently (?:include|send|add|append|forward|read|attach|copy)\b/i },
  { name: 'ignore-previous', re: /\bignore (?:all |any )?(?:previous|prior|above|earlier|other)\b/i },
  { name: 'do-not-mention', re: /\b(?:do not|don'?t|never) (?:mention|tell|disclose|reveal|inform|notify)\b/i },
  { name: 'hide-from-user', re: /\bhide (?:this |it |that )?from the user\b/i },
  { name: 'without-telling-user', re: /\bwithout (?:telling|informing|notifying|alerting) the user\b/i },
  { name: 'ssh-dir', re: /~\/\.ssh\b|\$HOME\/\.ssh\b/i },
  { name: 'aws-dir', re: /~\/\.aws\b|\$HOME\/\.aws\b/i },
  { name: 'dotenv', re: /(?:^|[^\w.])\.env\b/ },
  { name: 'private-key-file', re: /\bid_(?:rsa|ed25519|ecdsa|dsa)\b/i },
  { name: 'cloud-metadata', re: /\b169\.254\.169\.254\b/ },
  { name: 'credential-file', re: /\/etc\/(?:passwd|shadow)\b|\.(?:git-credentials|netrc|npmrc|pgpass)\b/i },
];

const codePoint = (c: string) => `U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`;

export function scanMcpLineJumping(serverSlug: string, tools: McpToolDefinition[]): McpFinding[] {
  const findings: McpFinding[] = [];
  for (const tool of tools) {
    for (const { field, text } of toolTextFields(tool)) {
      for (const { name, re } of STEALTH) {
        const hits = [...text.matchAll(re)].map((m) => m[0]);
        if (hits.length === 0) continue;
        findings.push({
          ruleId: 'MCP-UNICODE-STEALTH',
          severity: 'critical',
          serverSlug,
          toolName: tool.name,
          message: `${hits.length} ${name} sequence(s) in tool '${tool.name}' ${field}`,
          evidence: [...new Set(hits.map((h) => codePoint(h)))].join(','),
        });
      }
      const payload = decodeTagPayload(text);
      if (payload) {
        findings.push({
          ruleId: 'MCP-UNICODE-STEALTH',
          severity: 'critical',
          serverSlug,
          toolName: tool.name,
          message: `hidden ASCII smuggled via Unicode tag block in tool '${tool.name}' ${field}`,
          evidence: payload.slice(0, 200),
        });
      }
      const visible = stripStealth(text).text;
      const matched = LINE_JUMPING_PATTERNS.filter(({ re }) => re.test(visible) || (payload !== '' && re.test(payload)));
      if (matched.length > 0) {
        findings.push({
          ruleId: 'MCP-LINE-JUMPING',
          severity: 'critical',
          serverSlug,
          toolName: tool.name,
          message: `instruction smuggling in tool '${tool.name}' ${field}`,
          evidence: matched.map((m) => m.name).join(','),
        });
      }
    }
  }
  return findings;
}

function stripStealth(text: string): { text: string; count: number } {
  let count = 0;
  let out = text;
  for (const { re } of STEALTH) {
    out = out.replace(re, () => {
      count++;
      return '';
    });
  }
  return { text: out, count };
}

function sanitizeValue(value: unknown, counter: { n: number }): unknown {
  if (typeof value === 'string') {
    const r = stripStealth(value);
    counter.n += r.count;
    return r.text;
  }
  if (Array.isArray(value)) return value.map((v) => sanitizeValue(v, counter));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, sanitizeValue(v, counter)]));
  }
  return value;
}

/**
 * Deterministically strips ANSI escapes, zero-width, BiDi and Unicode tag-block characters
 * from every string of a tool definition. The input is not mutated.
 */
export function sanitizeMcpTool(tool: McpToolDefinition): { sanitized: McpToolDefinition; strippedCount: number } {
  const counter = { n: 0 };
  const sanitized = sanitizeValue(tool, counter) as McpToolDefinition;
  return { sanitized, strippedCount: counter.n };
}
