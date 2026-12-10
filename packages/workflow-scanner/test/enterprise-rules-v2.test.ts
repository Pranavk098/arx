import { describe, expect, it } from 'vitest';
import { ProductionRiskSchema } from '@arx-sec/verifier-kernel';
import { draftCatalogLookup } from '../src/scanner.js';
import {
  DEFAULT_DENY_CONTROL_IDS,
  loadEnterpriseRules,
  parseEnterpriseRules,
  runCustomDenyPatterns,
  type CustomDenyPattern,
  type EnterpriseRulesConfig,
} from '../src/enterprise-rules.js';
import { buildRulesV2, WF_RULE_IDS_V2, type WorkflowRuleV2 } from '../src/rules-v2.js';
import { makeRepo, scanFile } from './helpers.js';

const lines = (...l: string[]) => l.join('\n');

/** UTF-16 offset of the first `token` on 1-based `lineNo` within `text`. */
function offAt(text: string, lineNo: number, token: string): number {
  const ls = text.split('\n');
  let n = 0;
  for (let i = 0; i < lineNo - 1; i++) n += (ls[i] ?? '').length + 1;
  return n + (ls[lineNo - 1] ?? '').indexOf(token);
}

function rule(id: string, config?: EnterpriseRulesConfig | null): WorkflowRuleV2 {
  const r = buildRulesV2(config).find((x) => x.id === id);
  if (!r) throw new Error(`no rule ${id}`);
  return r;
}

describe('buildRulesV2 registry', () => {
  it('declares 8 rules with valid risks and resolvable catalog controls', () => {
    const rules = buildRulesV2();
    expect(rules.map((r) => r.id)).toEqual(Object.values(WF_RULE_IDS_V2));
    const lookup = draftCatalogLookup();
    for (const r of rules) {
      expect(ProductionRiskSchema.safeParse(r.productionRisk).success, r.id).toBe(true);
      expect(r.controlIds.length).toBeGreaterThan(0);
      for (const id of r.controlIds) expect(lookup.getControl(id), `${r.id} -> ${id}`).not.toBeNull();
    }
    expect(Object.fromEntries(rules.map((r) => [r.id, r.severity]))).toEqual({
      [WF_RULE_IDS_V2.PII_TO_LLM_SINK]: 'high',
      [WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK]: 'high',
      [WF_RULE_IDS_V2.CROSS_TOOL_INJECTION]: 'high',
      [WF_RULE_IDS_V2.CONFUSED_DEPUTY_IAM]: 'critical',
      [WF_RULE_IDS_V2.UNPINNED_MODEL_ENDPOINT]: 'medium',
      [WF_RULE_IDS_V2.MISSING_OUTPUT_VALIDATION]: 'high',
      [WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL]: 'critical',
      [WF_RULE_IDS_V2.MISSING_RATE_COST_CAP]: 'medium',
    });
  });

  it('accepts a null config', () => {
    expect(buildRulesV2(null).map((r) => r.id)).toEqual(Object.values(WF_RULE_IDS_V2));
  });
});

describe('WF-PII-TO-LLM-SINK', () => {
  it('flags a PII field near an LLM call', () => {
    const text = lines("const patientId = req.body.patientId;", "await openai.chat.completions.create({ model: 'gpt-4o', messages });");
    const m = rule(WF_RULE_IDS_V2.PII_TO_LLM_SINK).detect(scanFile('app.ts', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.startLine).toBe(1);
    expect(m[0]!.byteOffset).toBe(offAt(text, 1, 'patientId'));
  });

  it('is silent when the file calls a PII redactor', () => {
    const text = lines("const patientId = req.body.patientId;", 'const clean = redactPii(patientId);', "console.log(clean);");
    expect(rule(WF_RULE_IDS_V2.PII_TO_LLM_SINK).detect(scanFile('app.ts', text))).toHaveLength(0);
  });

  it('honours config.protectedDataClasses and a custom piiRedactor', () => {
    const cfg = parseEnterpriseRules(lines('approvedSanitizers:', '  piiRedactor: [scrubSensitive]', 'protectedDataClasses: [national_id]', 'customDenyPatterns: []'));
    const r = rule(WF_RULE_IDS_V2.PII_TO_LLM_SINK, cfg);
    const hit = lines('const national_id = x.national_id;', 'console.log(national_id);');
    expect(r.detect(scanFile('app.ts', hit))).toHaveLength(1);
    const guarded = lines('const national_id = x.national_id;', 'const c = scrubSensitive(national_id);', 'console.log(c);');
    expect(r.detect(scanFile('app.ts', guarded))).toHaveLength(0);
  });
});

describe('WF-RAG-CROSS-TENANT-LEAK', () => {
  it('flags a vector similarity search without tenant isolation', () => {
    const text = 'results = vector_store.similarity_search(query)\n';
    const m = rule(WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK).detect(scanFile('app.py', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.startLine).toBe(1);
    expect(m[0]!.byteOffset).toBe(offAt(text, 1, 'similarity_search'));
  });

  it('flags .query() on a vector index', () => {
    const text = lines('index = get_vector_index()', 'results = index.query(vector=query_vec)');
    expect(rule(WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK).detect(scanFile('app.py', text))).toHaveLength(1);
  });

  it('is silent when a tenant filter is present or configured', () => {
    const guarded = 'results = vector_store.similarity_search(query, filter={tenant_id: ctx.tenant})\n';
    expect(rule(WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK).detect(scanFile('app.py', guarded))).toHaveLength(0);
    const cfg = parseEnterpriseRules(lines('approvedSanitizers:', '  tenantFilter: [myPartition]', 'customDenyPatterns: []'));
    const custom = 'results = vector_store.similarity_search(query, partition=myPartition)\n';
    expect(rule(WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK, cfg).detect(scanFile('app.py', custom))).toHaveLength(0);
  });
});

describe('WF-CROSS-TOOL-INJECTION', () => {
  it('flags external tool output interpolated into a system prompt', () => {
    const text = lines("const summary = web_search('latest news');", 'const sys = { role: \'system\', content: `Summarize: ${summary}` };');
    const m = rule(WF_RULE_IDS_V2.CROSS_TOOL_INJECTION).detect(scanFile('app.ts', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.startLine).toBe(2);
    expect(m[0]!.byteOffset).toBe(offAt(text, 2, 'summary'));
  });

  it('is silent when output is framed', () => {
    const text = lines("const summary = web_search('latest news');", 'const sys = { role: \'system\', content: wrapUntrustedData(`Summarize: ${summary}`) };');
    expect(rule(WF_RULE_IDS_V2.CROSS_TOOL_INJECTION).detect(scanFile('app.ts', text))).toHaveLength(0);
  });
});

describe('WF-CONFUSED-DEPUTY-IAM', () => {
  it('flags a static service-role credential in JSON', () => {
    const text = '{ "key": "SUPABASE_SERVICE_ROLE_KEY" }\n';
    const m = rule(WF_RULE_IDS_V2.CONFUSED_DEPUTY_IAM).detect(scanFile('cfg.json', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.startLine).toBe(1);
    expect(m[0]!.byteOffset).toBe(offAt(text, 1, 'SUPABASE_SERVICE_ROLE_KEY'));
  });

  it('is silent for least-privilege roles', () => {
    const text = '{ "key": "ANON_KEY", "role": "roles/viewer" }\n';
    expect(rule(WF_RULE_IDS_V2.CONFUSED_DEPUTY_IAM).detect(scanFile('cfg.json', text))).toHaveLength(0);
  });
});

describe('WF-UNPINNED-MODEL-ENDPOINT', () => {
  it('flags a mutable model alias', () => {
    const text = "const model = 'gpt-4o-latest';\n";
    const m = rule(WF_RULE_IDS_V2.UNPINNED_MODEL_ENDPOINT).detect(scanFile('app.ts', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.byteOffset).toBe(offAt(text, 1, 'gpt-4o-latest'));
  });

  it('flags a non-localhost http:// baseURL', () => {
    const text = 'baseURL: http://api.example.com/v1\n';
    const m = rule(WF_RULE_IDS_V2.UNPINNED_MODEL_ENDPOINT).detect(scanFile('cfg.yaml', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.byteOffset).toBe(offAt(text, 1, 'http://'));
  });

  it('is silent for pinned models and localhost endpoints', () => {
    const pinned = "const model = 'gpt-4o-2024-11-20';\n";
    expect(rule(WF_RULE_IDS_V2.UNPINNED_MODEL_ENDPOINT).detect(scanFile('app.ts', pinned))).toHaveLength(0);
    const localhost = 'baseURL: http://localhost:8080\n';
    expect(rule(WF_RULE_IDS_V2.UNPINNED_MODEL_ENDPOINT).detect(scanFile('cfg.yaml', localhost))).toHaveLength(0);
  });
});

describe('WF-MISSING-OUTPUT-VALIDATION', () => {
  it('flags raw LLM output passed to JSON.parse', () => {
    const text = 'const data = JSON.parse(response.choices[0].message.content);\n';
    const m = rule(WF_RULE_IDS_V2.MISSING_OUTPUT_VALIDATION).detect(scanFile('app.ts', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.startLine).toBe(1);
    expect(m[0]!.byteOffset).toBe(offAt(text, 1, 'JSON.parse'));
  });

  it('is silent when schema validation is present', () => {
    const guarded = 'const data = OutputSchema.safeParse(response.choices[0].message.content);\n';
    expect(rule(WF_RULE_IDS_V2.MISSING_OUTPUT_VALIDATION).detect(scanFile('app.ts', guarded))).toHaveLength(0);
  });

  it('honours a custom outputValidator', () => {
    const cfg = parseEnterpriseRules(lines('approvedSanitizers:', '  outputValidator: [validateOutput]', 'customDenyPatterns: []'));
    const text = lines('function validateOutput(d) { return d; }', 'const data = JSON.parse(response.choices[0].message.content);');
    expect(rule(WF_RULE_IDS_V2.MISSING_OUTPUT_VALIDATION, cfg).detect(scanFile('app.ts', text))).toHaveLength(0);
  });
});

describe('WF-UNRESTRICTED-FILESYSTEM-TOOL', () => {
  it('flags a dynamic-path open() in a tool handler', () => {
    const text = lines('def read_file(args):', '    return open(args.path).read()');
    const m = rule(WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL).detect(scanFile('app.py', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.startLine).toBe(2);
    expect(m[0]!.byteOffset).toBe(offAt(text, 2, 'open'));
  });

  it('is silent when the path is confined', () => {
    const guarded = lines('def read_file(args):', "    root = Path('/safe')", '    p = Path(args.path)', "    if not p.is_relative_to(root): raise ValueError", '    return open(args.path).read()');
    expect(rule(WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL).detect(scanFile('app.py', guarded))).toHaveLength(0);
  });

  it('honours a custom pathConfinement', () => {
    const cfg = parseEnterpriseRules(lines('approvedSanitizers:', '  pathConfinement: [safePath]', 'customDenyPatterns: []'));
    const text = lines('def read_file(args):', '    assert safePath(args.path)', '    return open(args.path).read()');
    expect(rule(WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL, cfg).detect(scanFile('app.py', text))).toHaveLength(0);
  });
});

describe('WF-MISSING-RATE-COST-CAP', () => {
  it('flags an uncapped completion call', () => {
    const text = "await openai.chat.completions.create({ model: 'gpt-4o', prompt });\n";
    const m = rule(WF_RULE_IDS_V2.MISSING_RATE_COST_CAP).detect(scanFile('app.ts', text));
    expect(m).toHaveLength(1);
    expect(m[0]!.byteOffset).toBe(offAt(text, 1, 'completions.create'));
  });

  it('is silent when max_tokens is set', () => {
    const guarded = "await openai.chat.completions.create({ model: 'gpt-4o', prompt, max_tokens: 100 });\n";
    expect(rule(WF_RULE_IDS_V2.MISSING_RATE_COST_CAP).detect(scanFile('app.ts', guarded))).toHaveLength(0);
  });
});

describe('parseEnterpriseRules', () => {
  const YAML = lines(
    '# enterprise policy pack',
    'approvedSanitizers:',
    '  ssrf: [isAllowedHost, checkDomainAndSsrf]',
    '  piiRedactor:',
    '    - redactPii',
    '    - maskPii',
    '  pathConfinement: [confineRelPath]',
    'protectedDataClasses:',
    '  - ssn',
    '  - mrn',
    '  - national_id',
    'customDenyPatterns:',
    '  - id: ACME-NO-RAW-S3',
    '    title: "No raw S3"',
    '    severity: high',
    "    pattern: 's3\\.amazonaws\\.com'",
    "    fileExtensions: ['.ts', '.py']",
    '    message: "Raw S3 URLs are forbidden"',
    '  - id: ACME-NO-HTTP',
    '    title: "No http"',
    '    severity: low',
    "    pattern: 'http://'",
    '    controlIds: [OWASP-ASI02]',
    '    message: "plain http forbidden"',
  );

  it('parses YAML cleanly, including nested maps and lists of objects', () => {
    const cfg = parseEnterpriseRules(YAML);
    expect(cfg.approvedSanitizers.ssrf).toEqual(['isAllowedHost', 'checkDomainAndSsrf']);
    expect(cfg.approvedSanitizers.piiRedactor).toEqual(['redactPii', 'maskPii']);
    expect(cfg.approvedSanitizers.pathConfinement).toEqual(['confineRelPath']);
    expect(cfg.protectedDataClasses).toEqual(['ssn', 'mrn', 'national_id']);
    expect(cfg.customDenyPatterns).toHaveLength(2);
    expect(cfg.customDenyPatterns[0]).toMatchObject({
      id: 'ACME-NO-RAW-S3',
      severity: 'high',
      pattern: 's3\\.amazonaws\\.com',
      fileExtensions: ['.ts', '.py'],
    });
    expect(cfg.customDenyPatterns[0]!.controlIds).toEqual([...DEFAULT_DENY_CONTROL_IDS]);
    expect(cfg.customDenyPatterns[1]!.controlIds).toEqual(['OWASP-ASI02']);
  });

  it('parses the JSON form identically', () => {
    const cfg = parseEnterpriseRules(
      JSON.stringify({
        approvedSanitizers: { ssrf: ['isAllowedHost'], piiRedactor: ['redactPii'] },
        protectedDataClasses: ['ssn', 'mrn'],
        customDenyPatterns: [
          { id: 'ACME-NO-RAW-S3', title: 'No raw S3', severity: 'high', pattern: 's3\\.amazonaws\\.com', fileExtensions: ['.ts'], message: 'raw s3 forbidden' },
        ],
      }),
      'arx.rules.json',
    );
    expect(cfg.protectedDataClasses).toEqual(['ssn', 'mrn']);
    expect(cfg.customDenyPatterns[0]!.pattern).toBe('s3\\.amazonaws\\.com');
    expect(cfg.customDenyPatterns[0]!.controlIds).toEqual([...DEFAULT_DENY_CONTROL_IDS]);
  });

  it('rejects an invalid regex', () => {
    const bad = lines('customDenyPatterns:', '  - id: BAD', '    title: bad', '    severity: high', "    pattern: '('", '    message: bad');
    expect(() => parseEnterpriseRules(bad)).toThrow(/invalid regex/);
  });

  it('rejects an overlong regex (>300 chars)', () => {
    const long = 'a'.repeat(301);
    const bad = lines('customDenyPatterns:', '  - id: LONG', '    title: long', '    severity: high', `    pattern: "${long}"`, '    message: long');
    expect(() => parseEnterpriseRules(bad)).toThrow();
  });
});

describe('loadEnterpriseRules', () => {
  it('throws when an explicit path is missing', () => {
    const { root, cleanup } = makeRepo({ 'src.ts': 'const x = 1;\n' });
    try {
      expect(() => loadEnterpriseRules(root, 'nope.yaml')).toThrow(/not found/);
    } finally {
      cleanup();
    }
  });

  it('auto-loads arx.rules.yaml when present', () => {
    const { root, cleanup } = makeRepo({ 'arx.rules.yaml': 'protectedDataClasses: [ssn]\ncustomDenyPatterns: []\n' });
    try {
      const cfg = loadEnterpriseRules(root);
      expect(cfg).not.toBeNull();
      expect(cfg!.protectedDataClasses).toEqual(['ssn']);
    } finally {
      cleanup();
    }
  });

  it('returns null when no policy pack exists', () => {
    const { root, cleanup } = makeRepo({ 'src.ts': 'const x = 1;\n' });
    try {
      expect(loadEnterpriseRules(root)).toBeNull();
    } finally {
      cleanup();
    }
  });
});

describe('runCustomDenyPatterns', () => {
  const RAW_S3: CustomDenyPattern = {
    id: 'ACME-NO-RAW-S3',
    title: 'No raw S3',
    severity: 'high',
    pattern: 's3\\.amazonaws\\.com',
    message: 'raw s3 forbidden',
  };

  it('grounds matches and ignores comments', () => {
    const text = lines("const url = 'https://s3.amazonaws.com/bucket/key';", "// const commented = 'https://s3.amazonaws.com/x';");
    const m = runCustomDenyPatterns(scanFile('app.ts', text), [RAW_S3]);
    expect(m).toHaveLength(1);
    expect(m[0]!.startLine).toBe(1);
    expect(m[0]!.endLine).toBe(1);
    expect(m[0]!.byteOffset).toBe(offAt(text, 1, 's3.amazonaws.com'));
    expect(m[0]!.evidence).toBe('ACME-NO-RAW-S3: raw s3 forbidden');
  });

  it('respects fileExtensions', () => {
    const tsOnly: CustomDenyPattern = { ...RAW_S3, fileExtensions: ['.ts'] };
    expect(runCustomDenyPatterns(scanFile('app.py', "url = 'https://s3.amazonaws.com/x'\n"), [tsOnly])).toHaveLength(0);
    expect(runCustomDenyPatterns(scanFile('app.ts', "const url = 'https://s3.amazonaws.com/x';\n"), [tsOnly])).toHaveLength(1);
  });

  it('returns no findings for an empty pattern list', () => {
    expect(runCustomDenyPatterns(scanFile('app.ts', "const url = 'https://s3.amazonaws.com/x';\n"), [])).toHaveLength(0);
  });
});

describe('approvedSanitizers end-to-end via a parsed arx.rules.yaml', () => {
  it('neutralises findings through each sanitizer category', () => {
    const cfg = parseEnterpriseRules(
      lines(
        'approvedSanitizers:',
        '  piiRedactor: [scrubSensitive]',
        '  tenantFilter: [myPartition]',
        '  pathConfinement: [safePath]',
        '  outputValidator: [validateOutput]',
        'protectedDataClasses: [national_id]',
        'customDenyPatterns: []',
      ),
    );
    expect(rule(WF_RULE_IDS_V2.PII_TO_LLM_SINK, cfg).detect(scanFile('a.ts', lines('const s = scrubSensitive(patientId);', 'console.log(s);')))).toHaveLength(0);
    expect(rule(WF_RULE_IDS_V2.RAG_CROSS_TENANT_LEAK, cfg).detect(scanFile('a.py', 'r = vec.similarity_search(q, partition=myPartition)\n'))).toHaveLength(0);
    expect(rule(WF_RULE_IDS_V2.UNRESTRICTED_FILESYSTEM_TOOL, cfg).detect(scanFile('a.py', lines('def f(args):', '    assert safePath(args.path)', '    return open(args.path).read()')))).toHaveLength(0);
    expect(rule(WF_RULE_IDS_V2.MISSING_OUTPUT_VALIDATION, cfg).detect(scanFile('a.ts', lines('function validateOutput(d) { return d; }', 'const x = JSON.parse(r.choices[0].message.content);')))).toHaveLength(0);
    // protectedDataClasses still fire when nothing redacts them
    expect(rule(WF_RULE_IDS_V2.PII_TO_LLM_SINK, cfg).detect(scanFile('a.ts', lines('const national_id = x.national_id;', 'console.log(national_id);')))).toHaveLength(1);
  });
});
