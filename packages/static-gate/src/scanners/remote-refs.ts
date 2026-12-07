import { RULES, controlsFor } from '../rules.js';
import type { ScanContext, StaticFinding } from '../types.js';

export function scanRemoteRefs(ctx: ScanContext): StaticFinding[] {
  const { ir, allowHosts } = ctx;
  const findings: StaticFinding[] = [];
  for (const u of ir.externalUrls) {
    if (u.mutableRemoteFetch) {
      findings.push({
        ruleId: RULES.MUTABLE_REMOTE,
        severity: 'medium',
        category: 'remote-refs',
        location: { path: u.artifactPath, line: u.line },
        message: `mutable remote fetch in ${u.artifactPath}${u.mutableReason ? ` (${u.mutableReason})` : ''}`,
        evidence: u.url,
        mappedControls: controlsFor(RULES.MUTABLE_REMOTE),
      });
    }

    let host: string | null = null;
    try {
      host = new URL(u.url).hostname;
    } catch {
      host = null;
    }
    if (host && !allowHosts.includes(host)) {
      findings.push({
        ruleId: RULES.NON_ALLOWLISTED_URL,
        severity: 'info',
        category: 'remote-refs',
        location: { path: u.artifactPath, line: u.line },
        message: `non-allowlisted egress URL in ${u.artifactPath}`,
        evidence: u.url,
        mappedControls: controlsFor(RULES.NON_ALLOWLISTED_URL),
      });
    }
  }
  return findings;
}
