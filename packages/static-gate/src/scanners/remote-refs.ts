import { RULES, controlsFor } from '../rules.js';
import type { ScanContext, StaticFinding } from '../types.js';

export function scanRemoteRefs(ctx: ScanContext): StaticFinding[] {
  const { ir, allowHosts } = ctx;
  const findings: StaticFinding[] = [];
  const hosts = new Map<string, { first: ScanContext['ir']['externalUrls'][number]; count: number; paths: Set<string> }>();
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
      const seen = hosts.get(host);
      if (seen) {
        seen.count++;
        seen.paths.add(u.artifactPath);
      } else {
        hosts.set(host, { first: u, count: 1, paths: new Set([u.artifactPath]) });
      }
    }
  }

  // Documentation links repeat the same host many times: one info finding per unique host.
  for (const [host, { first, count, paths }] of hosts) {
    findings.push({
      ruleId: RULES.NON_ALLOWLISTED_URL,
      severity: 'info',
      category: 'remote-refs',
      location: { path: first.artifactPath, line: first.line },
      message: `non-allowlisted egress host ${host} (${count} reference${count === 1 ? '' : 's'} in ${[...paths].join(', ')})`,
      evidence: first.url,
      mappedControls: controlsFor(RULES.NON_ALLOWLISTED_URL),
    });
  }
  return findings;
}
