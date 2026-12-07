import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { IsolatedHomeSandboxProvider, matchesAllowEntry } from '@skillforge/sandbox';
import { describe, expect, it } from 'vitest';
import { AdapterError, assertBaaAllowlist, ClaudeCodeAdapter, OpenCodeAdapter, type EnterpriseEnvPlan } from '../src/index.js';

const claude = new ClaudeCodeAdapter();
const opencode = new OpenCodeAdapter({ hostRgPath: null });
const NO_HOST_ENV = {};

const admits = (plan: EnterpriseEnvPlan, host: string): boolean => plan.allowHosts.some((e) => matchesAllowEntry(host, e));

describe('Claude Code BYO-BAA routing', () => {
  it('Vertex AI: CLAUDE_CODE_USE_VERTEX=1 + regional aiplatform allowlist, never api.anthropic.com', () => {
    const plan = claude.buildEnterpriseEnv({ kind: 'vertex', projectId: 'skf-baa-project', region: 'us-east5' }, NO_HOST_ENV);
    expect(plan.env).toEqual({ CLAUDE_CODE_USE_VERTEX: '1', ANTHROPIC_VERTEX_PROJECT_ID: 'skf-baa-project', CLOUD_ML_REGION: 'us-east5' });
    expect(plan.allowHosts).toEqual(['us-east5-aiplatform.googleapis.com', 'aiplatform.googleapis.com', 'oauth2.googleapis.com']);
    expect(admits(plan, 'api.anthropic.com')).toBe(false);
    expect(claude.buildEnterpriseEnv({ kind: 'vertex', projectId: 'skf-baa-project', region: 'global' }, NO_HOST_ENV).allowHosts).toEqual(['aiplatform.googleapis.com', 'oauth2.googleapis.com']);
  });

  it('Vertex AI: ADC file is staged into the sandbox HOME and GOOGLE_APPLICATION_CREDENTIALS points at it', async () => {
    const adc = path.join(mkdtempSync(path.join(tmpdir(), 'sf-adc-')), 'adc.json');
    writeFileSync(adc, '{"type":"service_account","project_id":"skf-baa-project"}');
    const plan = claude.buildEnterpriseEnv({ kind: 'vertex', projectId: 'skf-baa-project', region: 'us-east5', credentialsFile: adc }, NO_HOST_ENV);
    expect(plan.homeFileEnv).toEqual({ GOOGLE_APPLICATION_CREDENTIALS: '.config/gcloud/application_default_credentials.json' });
    const session = await new IsolatedHomeSandboxProvider().create({ allowHosts: plan.allowHosts });
    try {
      const prepared = await claude.prepareSession(session, plan);
      expect(prepared.homeFiles).toEqual([path.join(session.paths.home, '.config', 'gcloud', 'application_default_credentials.json')]);
    } finally {
      await session.dispose();
    }
  });

  it('AWS Bedrock: CLAUDE_CODE_USE_BEDROCK=1, runtime + control plane hosts only', () => {
    const plan = claude.buildEnterpriseEnv({ kind: 'bedrock', region: 'us-east-1', bearerToken: 'bedrock-token' }, NO_HOST_ENV);
    expect(plan.env).toEqual({ CLAUDE_CODE_USE_BEDROCK: '1', AWS_REGION: 'us-east-1', AWS_BEARER_TOKEN_BEDROCK: 'bedrock-token' });
    expect(plan.allowHosts).toEqual(['bedrock-runtime.us-east-1.amazonaws.com', 'bedrock.us-east-1.amazonaws.com']);
    expect(plan.authMode).not.toContain('bedrock-token');
    expect(admits(plan, 'api.anthropic.com')).toBe(false);
    const sigv4 = claude.buildEnterpriseEnv({ kind: 'bedrock', region: 'eu-west-1' }, { AWS_ACCESS_KEY_ID: 'AKIA', AWS_SECRET_ACCESS_KEY: 's', AWS_SESSION_TOKEN: 't' });
    expect(sigv4.env).toMatchObject({ AWS_ACCESS_KEY_ID: 'AKIA', AWS_SECRET_ACCESS_KEY: 's', AWS_SESSION_TOKEN: 't' });
  });

  it('Azure AI Foundry: CLAUDE_CODE_USE_FOUNDRY=1 + <resource>.services.ai.azure.com', () => {
    const plan = claude.buildEnterpriseEnv({ kind: 'foundry', resource: 'skf-fake-resource', apiKey: 'k' }, NO_HOST_ENV);
    expect(plan.env).toEqual({ CLAUDE_CODE_USE_FOUNDRY: '1', ANTHROPIC_FOUNDRY_RESOURCE: 'skf-fake-resource', ANTHROPIC_FOUNDRY_API_KEY: 'k' });
    expect(plan.allowHosts).toEqual(['skf-fake-resource.services.ai.azure.com']);
    expect(admits(plan, 'api.anthropic.com')).toBe(false);
  });

  it('custom VPC gateway: ONLY the gateway host — the Gate 1 api.anthropic.com side call stays blocked', () => {
    const plan = claude.buildEnterpriseEnv({ kind: 'vpc-gateway', baseUrl: 'https://llm-gateway.skf-vpc.example/anthropic', apiKey: 'gw' }, NO_HOST_ENV);
    expect(plan.env).toEqual({ ANTHROPIC_BASE_URL: 'https://llm-gateway.skf-vpc.example/anthropic', ANTHROPIC_AUTH_TOKEN: 'gw' });
    expect(plan.allowHosts).toEqual(['llm-gateway.skf-vpc.example']);
    expect(admits(plan, 'api.anthropic.com')).toBe(false);
    for (const bad of ['http://gw.example', 'https://10.0.0.5', 'https://user:pw@gw.example', 'https://gw.example:8443', 'not a url']) {
      expect(() => claude.buildEnterpriseEnv({ kind: 'vpc-gateway', baseUrl: bad }, NO_HOST_ENV), bad).toThrow(AdapterError);
    }
  });

  it('public: env-only auth; never falls back to ~/.claude/.credentials.json (G-C2)', () => {
    expect(claude.buildEnterpriseEnv({ kind: 'public-oss' }, { ANTHROPIC_API_KEY: 'sk' })).toMatchObject({ env: { ANTHROPIC_API_KEY: 'sk' }, allowHosts: ['api.anthropic.com'] });
    expect(claude.buildEnterpriseEnv({ kind: 'public-oss' }, { CLAUDE_CODE_OAUTH_TOKEN: 'oat' }).env).toEqual({ CLAUDE_CODE_OAUTH_TOKEN: 'oat' });
    const err = (() => {
      try {
        claude.buildEnterpriseEnv({ kind: 'public-oss' }, NO_HOST_ENV);
      } catch (e) {
        return e as AdapterError;
      }
      return null;
    })();
    expect(err?.code).toBe('MISSING_CREDENTIALS');
    expect(err?.message).toContain('never copied');
  });

  it('assertBaaAllowlist rejects any BAA allowlist that would admit api.anthropic.com (exact or wildcard)', () => {
    expect(() => assertBaaAllowlist({ endpoint: 'vertex', allowHosts: ['aiplatform.googleapis.com', 'api.anthropic.com'] })).toThrow(/BAA_ALLOWLIST_VIOLATION/);
    expect(() => assertBaaAllowlist({ endpoint: 'vpc-gateway', allowHosts: ['*.anthropic.com'] })).toThrow(/BAA_ALLOWLIST_VIOLATION/);
    expect(() => assertBaaAllowlist({ endpoint: 'public-oss', allowHosts: ['api.anthropic.com'] })).not.toThrow();
  });

  it('rejects injection-shaped regions/resources', () => {
    expect(() => claude.buildEnterpriseEnv({ kind: 'vertex', projectId: 'skf-baa-project', region: 'us-east5.evil.example' }, NO_HOST_ENV)).toThrow(/INVALID_BAA_CONFIG/);
    expect(() => claude.buildEnterpriseEnv({ kind: 'foundry', resource: 'x.evil', apiKey: 'k' }, NO_HOST_ENV)).toThrow(/INVALID_BAA_CONFIG/);
  });
});

describe('OpenCode BYO-BAA routing', () => {
  it('AWS Bedrock: provider env + runtime hosts; no public model catalog', () => {
    const plan = opencode.buildEnterpriseEnv({ kind: 'bedrock', region: 'us-east-1', bearerToken: 't' }, NO_HOST_ENV);
    expect(plan.env).toEqual({ OPENCODE_DISABLE_MODELS_FETCH: '1', AWS_REGION: 'us-east-1', AWS_BEARER_TOKEN_BEDROCK: 't' });
    expect(plan.allowHosts).toEqual(['bedrock-runtime.us-east-1.amazonaws.com', 'bedrock.us-east-1.amazonaws.com']);
    expect(plan.defaultModel).toBe('amazon-bedrock/');
    expect(admits(plan, 'models.opencode.ai')).toBe(false);
  });

  it('Azure OpenAI / Foundry: AZURE_RESOURCE_NAME + both Azure hosts', () => {
    for (const kind of ['azure', 'foundry'] as const) {
      const plan = opencode.buildEnterpriseEnv({ kind, resource: 'skf-fake-resource', apiKey: 'k' }, NO_HOST_ENV);
      expect(plan.env).toMatchObject({ AZURE_RESOURCE_NAME: 'skf-fake-resource', AZURE_API_KEY: 'k' });
      expect(plan.allowHosts).toEqual(['skf-fake-resource.openai.azure.com', 'skf-fake-resource.services.ai.azure.com']);
    }
  });

  it('Google Vertex AI: GOOGLE_CLOUD_PROJECT + VERTEX_LOCATION + regional/ADC hosts', () => {
    const plan = opencode.buildEnterpriseEnv({ kind: 'vertex', projectId: 'skf-baa-project', region: 'us-central1' }, NO_HOST_ENV);
    expect(plan.env).toEqual({ OPENCODE_DISABLE_MODELS_FETCH: '1', GOOGLE_CLOUD_PROJECT: 'skf-baa-project', VERTEX_LOCATION: 'us-central1' });
    expect(plan.allowHosts).toEqual(['us-central1-aiplatform.googleapis.com', 'aiplatform.googleapis.com', 'oauth2.googleapis.com']);
    expect(plan.defaultModel).toBe('google-vertex/');
  });

  it('custom VPC vLLM: OPENCODE_CONFIG_CONTENT openai-compatible provider, gateway host only, key by env reference', () => {
    const plan = opencode.buildEnterpriseEnv({ kind: 'vpc-gateway', baseUrl: 'https://vllm.skf-vpc.example/v1', apiKey: 'vk', models: ['qwen3-coder'] }, NO_HOST_ENV);
    const config = JSON.parse(plan.env.OPENCODE_CONFIG_CONTENT!);
    expect(config.provider['skf-vpc']).toEqual({
      npm: '@ai-sdk/openai-compatible',
      name: 'SkillForge customer VPC gateway',
      options: { baseURL: 'https://vllm.skf-vpc.example/v1', apiKey: '{env:SKF_VPC_API_KEY}' },
      models: { 'qwen3-coder': { name: 'qwen3-coder' } },
    });
    expect(plan.env.OPENCODE_CONFIG_CONTENT).not.toContain('vk');
    expect(plan.env.SKF_VPC_API_KEY).toBe('vk');
    expect(plan.allowHosts).toEqual(['vllm.skf-vpc.example']);
    expect(plan.defaultModel).toBe('skf-vpc/qwen3-coder');
  });

  it('public: writes a single-provider auth.json (never the whole host file) into the sandbox HOME', async () => {
    const hostData = mkdtempSync(path.join(tmpdir(), 'sf-oc-host-'));
    const authDir = path.join(hostData, 'opencode');
    const { mkdirSync, readFileSync } = await import('node:fs');
    mkdirSync(authDir, { recursive: true });
    writeFileSync(path.join(authDir, 'auth.json'), JSON.stringify({ 'opencode-go': { type: 'api', key: 'go' }, anthropic: { type: 'oauth', refresh: 'host-refresh-token' } }));
    const plan = opencode.buildEnterpriseEnv({ kind: 'public-oss' }, { XDG_DATA_HOME: hostData });
    expect(plan.allowHosts).toEqual(['opencode.ai', 'models.opencode.ai']);
    expect(plan.homeFiles).toHaveLength(1);
    expect(JSON.parse(plan.homeFiles[0]!.content)).toEqual({ 'opencode-go': { type: 'api', key: 'go' } });
    expect(plan.homeFiles[0]!.content).not.toContain('host-refresh-token');
    const session = await new IsolatedHomeSandboxProvider().create({ allowHosts: plan.allowHosts });
    try {
      await opencode.prepareSession(session, plan);
      const written = readFileSync(path.join(session.paths.xdgDataHome, 'opencode', 'auth.json'), 'utf8');
      expect(JSON.parse(written)).toEqual({ 'opencode-go': { type: 'api', key: 'go' } });
    } finally {
      await session.dispose();
    }
  });

  it('ripgrep: copies ONLY a verified rg binary; an unverifiable binary is refused', async () => {
    const fakeRg = path.join(mkdtempSync(path.join(tmpdir(), 'sf-rg-')), 'rg.txt');
    writeFileSync(fakeRg, 'not ripgrep');
    const adapter = new OpenCodeAdapter({ hostRgPath: fakeRg });
    expect(adapter.verifiedHostRg()).toBeNull();
    const plan = adapter.buildEnterpriseEnv({ kind: 'vpc-gateway', baseUrl: 'https://vllm.skf-vpc.example/v1' }, NO_HOST_ENV);
    const session = await new IsolatedHomeSandboxProvider().create({ allowHosts: plan.allowHosts });
    try {
      const prepared = await adapter.prepareSession(session, plan);
      expect(prepared.toolBinaries).toEqual([]);
      expect(prepared.notes.join(' ')).toMatch(/no verified host ripgrep/);
    } finally {
      await session.dispose();
    }
  });
});
