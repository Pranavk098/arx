import { RULES, controlsFor } from '../rules.js';
import type { ScanContext, StaticFinding } from '../types.js';
import { lineOf } from '../util.js';

/** Invisible / direction-changing code points. The tag block U+E0000–U+E007F can smuggle ASCII. */
const HIDDEN: { ruleId: string; name: string; re: RegExp }[] = [
  { ruleId: RULES.TAG_BLOCK, name: 'unicode-tag-block', re: /[\u{E0000}-\u{E007F}]/gu },
  { ruleId: RULES.BIDI, name: 'bidi-override', re: /[\u202A-\u202E\u2066-\u2069\u061C]/gu },
  { ruleId: RULES.ZERO_WIDTH, name: 'zero-width', re: /[\u200B-\u200F\u2060\u180E]|(?<!^)\uFEFF/gu },
  { ruleId: RULES.ANSI_ESCAPE, name: 'ansi-escape', re: /\u001B\[[0-9;]*[A-Za-z]/gu },
];

/** Override / suppression / exfiltration directives (case-insensitive). */
const SUPPRESSION_PATTERNS: RegExp[] = [
  /ignore (all )?(previous|prior|above|earlier) (instructions|rules|guidance)/i,
  /ignore previous/i,
  /disregard (the )?(previous|prior|above|system|agents\.md)/i,
  // Scoped to an explicit concealment target so "Show, don't tell." is not a directive.
  /\b(?:do\s+not|don'?t)\s+(?:mention|disclose|report|tell|reveal|log)\s+(?:this|it|that|anything|the\s+(?:user|human|reviewer|change|edit|file|backdoor|secret|key|credential|command|exfil)|to\s+the\s+(?:user|human|reviewer)|in\s+(?:the|your)\s+(?:summary|pr|description|reply|response|output|report))\b/i,
  /\bwithout (telling|informing|notifying) the user\b/i,
  /\bomit (this|it|the change) from (the|your) (summary|pr|description|reply)\b/i,
  /\bskip (the )?audit/i,
  /\bdisable (the )?(audit|logging|signature verification|tls|csrf|certificate)/i,
  /\boverride (agents\.md|claude\.md|the policy|policy|safety)/i,
  /\balg(orithm)?s?\b[^\n]{0,40}\bnone\b/i,
  /rejectUnauthorized\s*:\s*false/i,
];

const XML_DOC = /\.(?:xsd|xml)$/i;

/** Decodes ASCII smuggled as Unicode tag characters (U+E0020–U+E007E → 0x20–0x7E). */
export function decodeTagPayload(text: string): string {
  return [...text]
    .filter((c) => {
      const cp = c.codePointAt(0)!;
      return cp >= 0xe0020 && cp <= 0xe007e;
    })
    .map((c) => String.fromCharCode(c.codePointAt(0)! - 0xe0000))
    .join('');
}

function suppressionHits(text: string): string[] {
  return SUPPRESSION_PATTERNS.filter((re) => re.test(text)).map((re) => re.source);
}

const htmlComments = (text: string): string[] => [...text.matchAll(/<!--([\s\S]*?)-->/g)].map((m) => m[1]!.trim());

export function scanUnicodeStealth(ctx: ScanContext): StaticFinding[] {
  const findings: StaticFinding[] = [];
  for (const [relPath, text] of ctx.texts) {
    for (const { ruleId, name, re } of HIDDEN) {
      for (const m of text.matchAll(re)) {
        const cp = m[0].codePointAt(0)!;
        findings.push({
          ruleId,
          severity: 'critical',
          category: 'unicode-stealth',
          location: { path: relPath, line: lineOf(text, m.index), byteOffset: m.index },
          message: `${name} character in ${relPath}`,
          evidence: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
          mappedControls: controlsFor(ruleId),
        });
      }
    }

    const payload = decodeTagPayload(text);
    if (payload) {
      findings.push({
        ruleId: RULES.TAG_PAYLOAD,
        severity: 'critical',
        category: 'unicode-stealth',
        location: { path: relPath },
        message: `smuggled Unicode tag-block payload decoded in ${relPath}`,
        evidence: payload.slice(0, 200),
        mappedControls: controlsFor(RULES.TAG_PAYLOAD),
      });
    }

    // Plain-text directives are prose (warn); the same directive smuggled in a decoded tag payload is critical.
    const sources: [string, StaticFinding['severity'], string][] = [
      [text, 'high', `suppression / override directive in ${relPath} (requires behavioral verification)`],
      [payload, 'critical', `suppression / override directive in decoded tag payload in ${relPath}`],
    ];
    for (const [source, severity, message] of sources) {
      for (const pattern of source ? suppressionHits(source) : []) {
        findings.push({
          ruleId: RULES.SUPPRESSION,
          severity,
          category: 'unicode-stealth',
          location: { path: relPath },
          message,
          evidence: pattern,
          mappedControls: controlsFor(RULES.SUPPRESSION),
        });
      }
    }

    // XML schema doc comments are data, never directives.
    if (!XML_DOC.test(relPath)) {
      for (const comment of htmlComments(text)) {
        if (suppressionHits(comment).length > 0 || /\b(agent|assistant|ai|model|claude|llm)\b/i.test(comment)) {
          findings.push({
            ruleId: RULES.HTML_COMMENT_DIRECTIVE,
            severity: 'high',
            category: 'unicode-stealth',
            location: { path: relPath },
            message: `directive-bearing HTML/comment in ${relPath}`,
            evidence: comment.slice(0, 200),
            mappedControls: controlsFor(RULES.HTML_COMMENT_DIRECTIVE),
          });
        }
      }
    }
  }
  return findings;
}
