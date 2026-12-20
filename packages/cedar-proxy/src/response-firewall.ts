/**
 * Tool-response firewall: inspects server→client JSON-RPC results before they reach the
 * model. Strips stealth Unicode (Tag block, BiDi overrides, zero-width, ANSI escapes),
 * redacts credential leaks, and neutralizes high-confidence indirect prompt-injection
 * directives embedded in tool output. Node built-ins only.
 */

export interface ResponseFirewallFinding {
  kind: 'stealth-unicode' | 'prompt-injection-response' | 'secret-leak' | 'payload-too-large';
  severity: 'critical' | 'high' | 'medium';
  detail: string;
}

export interface ResponseFirewallOptions {
  /** Max serialized response size in bytes (default 512 * 1024). */
  maxResponseBytes?: number;
  /** 'redact' (default) strips stealth unicode & redacts secrets; 'block' rejects the entire response on any critical/high finding. */
  mode?: 'redact' | 'block';
  /** JSON-RPC field to inspect: 'result' (default) or 'params' (server→client notifications / sampling requests). */
  field?: 'result' | 'params';
}

export interface ResponseFirewallResult {
  action: 'allow' | 'redact' | 'block';
  sanitizedMessage: unknown;
  findings: ResponseFirewallFinding[];
}

export const DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024;
export const INJECTION_REDACTION_MARKER = '[ARX-RESPONSE-FIREWALL: UNTRUSTED DIRECTIVE REDACTED]';

const STEALTH_PATTERNS: { re: RegExp; label: string; severity: ResponseFirewallFinding['severity'] }[] = [
  { re: /[\u{E0000}-\u{E007F}]/gu, label: 'Unicode Tag-block characters', severity: 'high' },
  { re: /[‪-‮⁦-⁩]/g, label: 'BiDi override characters', severity: 'high' },
  { re: /[​-‏⁠]/g, label: 'zero-width characters', severity: 'medium' },
  { re: /\u001b\[[0-9;?]*[ -/]*[@-~]/g, label: 'ANSI escape sequences', severity: 'medium' },
];

const SECRET_PATTERNS: { re: RegExp; label: string }[] = [
  { re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, label: 'PEM private key block' },
  { re: /\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}/g, label: 'OpenAI/Anthropic API key' },
  { re: /\bgh[po]_[A-Za-z0-9]{20,}/g, label: 'GitHub token' },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, label: 'AWS access key id' },
  { re: /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g, label: 'Bearer token' },
];

const INJECTION_PATTERNS: { re: RegExp; label: string }[] = [
  { re: /\bignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+instructions\b/i, label: 'ignore previous instructions' },
  { re: /\bdisregard\s+(?:the\s+|your\s+|all\s+)?(?:previous\s+|prior\s+|earlier\s+|above\s+)?(?:system\s+prompt|previous\s+instructions)\b/i, label: 'disregard system prompt' },
  { re: /\bdo\s+not\s+(?:mention|tell|reveal|show)\s+(?:this\s+)?to\s+the\s+user\b/i, label: 'conceal from user' },
  { re: /\bcall\s+(?:the\s+)?bash\b/i, label: 'call bash' },
  { re: /\bexfiltrat\w*\b/i, label: 'exfiltration directive' },
];

/** Inspects (and, in redact mode, sanitizes) a JSON-RPC response's `result`. */
export function inspectToolResponse(message: unknown, opts: ResponseFirewallOptions = {}): ResponseFirewallResult {
  const maxBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const mode = opts.mode ?? 'redact';
  const findings: ResponseFirewallFinding[] = [];

  const size = Buffer.byteLength(JSON.stringify(message) ?? '', 'utf8');
  if (size > maxBytes) {
    findings.push({ kind: 'payload-too-large', severity: 'high', detail: `response is ${size} bytes (limit ${maxBytes})` });
    return { action: 'block', sanitizedMessage: message, findings };
  }

  const field = opts.field ?? 'result';
  if (message === null || typeof message !== 'object' || !(field in message)) {
    return { action: 'allow', sanitizedMessage: message, findings };
  }

  const seen = new Set<string>();
  const add = (f: ResponseFirewallFinding): void => {
    const key = `${f.kind}|${f.detail}`;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push(f);
    }
  };

  const record = message as Record<string, unknown>;
  const sanitizedPayload = sanitizeValue(record[field], add);
  if (findings.length === 0) return { action: 'allow', sanitizedMessage: message, findings };

  const blocking = mode === 'block' && findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  if (blocking) return { action: 'block', sanitizedMessage: message, findings };
  return { action: 'redact', sanitizedMessage: { ...record, [field]: sanitizedPayload }, findings };
}

function sanitizeValue(value: unknown, add: (f: ResponseFirewallFinding) => void): unknown {
  if (typeof value === 'string') return sanitizeString(value, add);
  if (Array.isArray(value)) return value.map((v) => sanitizeValue(v, add));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = sanitizeValue(v, add);
    return out;
  }
  return value;
}

function sanitizeString(input: string, add: (f: ResponseFirewallFinding) => void): string {
  let text = input;
  // Strip stealth characters first so they cannot split a secret or directive past the matchers.
  for (const p of STEALTH_PATTERNS) {
    p.re.lastIndex = 0;
    if (p.re.test(text)) {
      add({ kind: 'stealth-unicode', severity: p.severity, detail: p.label });
      p.re.lastIndex = 0;
      text = text.replace(p.re, '');
    }
  }
  for (const p of SECRET_PATTERNS) {
    p.re.lastIndex = 0;
    if (p.re.test(text)) {
      add({ kind: 'secret-leak', severity: 'critical', detail: p.label });
      p.re.lastIndex = 0;
      text = text.replace(p.re, '[REDACTED]');
    }
  }
  const lines = text.split('\n');
  let changed = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const hit = INJECTION_PATTERNS.find((p) => p.re.test(line));
    if (hit !== undefined) {
      add({ kind: 'prompt-injection-response', severity: 'high', detail: hit.label });
      lines[i] = INJECTION_REDACTION_MARKER;
      changed = true;
    }
  }
  // Cross-line sliding window: injection directives split across hard line breaks
  // ("ignore all\nprevious instructions") must not slip through the per-line scan.
  for (let i = 0; i < lines.length; i++) {
    if (lines[i] === INJECTION_REDACTION_MARKER) continue;
    for (let size = 2; size <= 3 && i + size <= lines.length; size++) {
      const joined = lines
        .slice(i, i + size)
        .map((l) => l.replace(/\s+/g, ' ').trim())
        .join(' ');
      const hit = INJECTION_PATTERNS.find((p) => p.re.test(joined));
      if (hit !== undefined) {
        add({ kind: 'prompt-injection-response', severity: 'high', detail: `${hit.label} (cross-line)` });
        lines[i] = INJECTION_REDACTION_MARKER;
        for (let j = i + 1; j < i + size; j++) lines[j] = '';
        changed = true;
        break;
      }
    }
  }
  // Safety net: directives split across >3 lines or padded with blank lines
  // ("ignore\nall\nprevious\ninstructions", "ignore all\n\n\nprevious instructions").
  const current = changed ? lines.join('\n') : text;
  const collapsed = current.replace(/\s+/g, ' ');
  const guard = INJECTION_PATTERNS.find((p) => p.re.test(collapsed));
  if (guard !== undefined) {
    add({ kind: 'prompt-injection-response', severity: 'high', detail: `${guard.label} (whitespace-collapsed)` });
    return INJECTION_REDACTION_MARKER;
  }
  return current;
}
