/**
 * SARIF 2.1.0 report from a Layer-1 static-gate run. Control tags are evidence mappings
 * (which control a finding is relevant to), not statements about an organization's posture.
 */
import type { CapabilityIR } from '@arx-sec/ir';
import type { FindingCategory, RunStaticGateResult, Severity, StaticFinding } from '@arx-sec/static-gate';
import { ARX_TOOL } from './canonical.js';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json' as const;

export type SarifLevel = 'error' | 'warning' | 'note';

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: SarifLevel };
  properties: { tags: string[]; category: FindingCategory; severity: Severity; 'security-severity': string };
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: {
    physicalLocation: {
      artifactLocation: { uri: string; uriBaseId: string };
      region?: { startLine: number };
    };
  }[];
  properties: { evidence: string; severity: Severity; tags: string[] };
}

export interface SarifLog {
  $schema: typeof SARIF_SCHEMA;
  version: '2.1.0';
  runs: {
    tool: { driver: { name: string; organization: string; version: string; informationUri: string; rules: SarifRule[] } };
    artifacts: { location: { uri: string; uriBaseId: string }; hashes: { 'sha-256': string } }[];
    results: SarifResult[];
    invocations: { executionSuccessful: boolean; exitCode: number; properties: { verdict: string } }[];
    originalUriBaseIds: Record<string, { description: { text: string } }>;
  }[];
}

/** Extra regulated-framework evidence mappings per finding category (ADR-004 regulatory scope). */
const CATEGORY_CONTROLS: Record<FindingCategory, string[]> = {
  'unicode-stealth': ['HIPAA §164.312(c)(1)', 'FINRA 3110'],
  'script-sast': ['HIPAA §164.312(a)(1)', 'FINRA 3110'],
  'remote-refs': ['HIPAA §164.312(c)(1)', 'FINRA 4511'],
  'agency-surface': ['HIPAA §164.502(b)', 'FINRA 3110'],
  'prose-directive': ['HIPAA §164.312(a)(1)', 'FINRA 3110'],
};

const SECURITY_SEVERITY: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '1.0' };

export function sarifLevel(severity: Severity): SarifLevel {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function controlTags(finding: Pick<StaticFinding, 'mappedControls' | 'category'>): string[] {
  return [...new Set([...finding.mappedControls, ...CATEGORY_CONTROLS[finding.category]])];
}

const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export interface GenerateSarifOptions {
  toolVersion?: string;
}

export function generateSarifReport(result: RunStaticGateResult, irs: CapabilityIR[], opts: GenerateSarifOptions = {}): SarifLog {
  const baseId = irs.length === 1 ? irs[0]!.identity.slug : 'SKILLROOT';

  const rules: SarifRule[] = [];
  const ruleIndex = new Map<string, number>();
  for (const f of result.findings) {
    const idx = ruleIndex.get(f.ruleId);
    if (idx !== undefined) {
      const rule = rules[idx]!;
      rule.properties.tags = [...new Set([...rule.properties.tags, ...controlTags(f)])];
      if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[rule.properties.severity]) {
        rule.properties.severity = f.severity;
        rule.properties['security-severity'] = SECURITY_SEVERITY[f.severity];
        rule.defaultConfiguration.level = sarifLevel(f.severity);
      }
      continue;
    }
    ruleIndex.set(f.ruleId, rules.length);
    rules.push({
      id: f.ruleId,
      name: f.ruleId.replace(/^L1-/, '').toLowerCase().replace(/(^|-)([a-z])/g, (_, __, c: string) => c.toUpperCase()),
      shortDescription: { text: f.message },
      defaultConfiguration: { level: sarifLevel(f.severity) },
      properties: { tags: ['security', f.category, ...controlTags(f)], category: f.category, severity: f.severity, 'security-severity': SECURITY_SEVERITY[f.severity] },
    });
  }

  const results: SarifResult[] = result.findings.map((f) => {
    const physicalLocation: SarifResult['locations'][number]['physicalLocation'] = {
      artifactLocation: { uri: f.location.path, uriBaseId: baseId },
    };
    if (f.location.line !== undefined && f.location.line > 0) physicalLocation.region = { startLine: f.location.line };
    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIndex.get(f.ruleId)!,
      level: sarifLevel(f.severity),
      message: { text: f.message },
      locations: [{ physicalLocation }],
      properties: { evidence: f.evidence, severity: f.severity, tags: controlTags(f) },
    };
  });

  const artifacts = irs.flatMap((ir) => {
    const base = irs.length === 1 ? baseId : 'SKILLROOT';
    const prefix = irs.length === 1 ? '' : `${ir.identity.slug}/`;
    return [ir.source.entrypoint, ...ir.artifacts].map((a) => ({
      location: { uri: `${prefix}${a.path}`, uriBaseId: base },
      hashes: { 'sha-256': a.sha256 },
    }));
  });

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: ARX_TOOL.name,
            organization: ARX_TOOL.vendor,
            version: opts.toolVersion ?? ARX_TOOL.version,
            informationUri: 'https://arx-sec.dev',
            rules,
          },
        },
        artifacts,
        results,
        invocations: [{ executionSuccessful: true, exitCode: result.exitCode, properties: { verdict: result.verdict } }],
        originalUriBaseIds: {
          [baseId]: { description: { text: irs.length === 1 ? `capability root of ${baseId}` : 'parent directory of the capability roots' } },
        },
      },
    ],
  };
}
