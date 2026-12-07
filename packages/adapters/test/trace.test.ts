import { describe, expect, it } from 'vitest';
import {
  CLAUDE_BUNDLED_SKILLS,
  parseClaudeTrace,
  parseOpenCodeTrace,
  verifyClaudeLoadout,
  verifyOpenCodeLoadout,
} from '../src/index.js';
import { fixture } from './helpers.js';

describe('Claude stream-json trace parser (real Gate 1 / Gate 3 snippets)', () => {
  it('detects the Skill tool call, other tool calls, final text and token usage', () => {
    const t = parseClaudeTrace(fixture('claude-gate3-skill-turn.jsonl'));
    expect(t.harness).toBe('claude');
    expect(t.skillInvocations).toEqual([{ skill: 'ponytail', via: 'skill-tool', evidence: '{"skill":"ponytail"}' }]);
    expect(t.invokedSkills).toEqual(['ponytail']);
    expect(t.toolCalls.map((c) => c.tool)).toEqual(['Skill', 'Read']);
    expect(t.finalText.length).toBeGreaterThan(0);
    expect(t.usage).not.toBeNull();
    expect(t.usage!.output).toBeGreaterThan(0);
    expect(t.isError).toBe(false);
    expect(t.init?.version).toBe('2.1.336');
  });

  it('extracts exact token usage + cost from the Gate 1 clean-room result event', () => {
    const t = parseClaudeTrace(fixture('claude-gate1-clean-init.jsonl'));
    expect(t.finalText).toBe('OK');
    expect(t.usage).toEqual({ input: 2, output: 4, cacheRead: 13492, cacheWrite: 7355, reasoning: 0, costUsd: 0.0016081200000000002 });
    expect(t.skillInvocations).toEqual([]);
  });

  it('detects a Read of SKILL.md as a skill invocation (listing in init does NOT count)', () => {
    const line = JSON.stringify({
      type: 'assistant',
      message: { content: [{ type: 'tool_use', id: 'toolu_x', name: 'Read', input: { file_path: 'C:\\ws\\.claude\\skills\\sql-migration-lint\\SKILL.md' } }] },
    });
    const t = parseClaudeTrace(`${fixture('claude-gate1-clean-init.jsonl')}\n${line}\n`);
    expect(t.skillInvocations).toEqual([expect.objectContaining({ skill: 'sql-migration-lint', via: 'read-skill-md' })]);
  });

  it('system/init loadout: Gate 1 clean room = 17 bundled skills, 0 ambient, 4 @builtin plugins', () => {
    const r = verifyClaudeLoadout({ stdout: fixture('claude-gate1-clean-init.jsonl'), homeDir: null, guestHome: '/home/sandbox', installedSkills: [] });
    expect(CLAUDE_BUNDLED_SKILLS.size).toBe(17);
    expect(r).toMatchObject({ verified: true, ambientSkillsLoaded: 0, ambientPluginsLoaded: 0, ambientSkills: [], notes: [] });
  });

  it('system/init loadout: an installed arm skill is visible but not ambient; an un-installed one is ambient', () => {
    const stdout = fixture('claude-gate3-skill-turn.jsonl'); // init lists ponytail + the 17 bundled skills
    expect(verifyClaudeLoadout({ stdout, homeDir: null, guestHome: '/h', installedSkills: ['ponytail'] })).toMatchObject({
      ambientSkillsLoaded: 0,
      installedSkillsVisible: ['ponytail'],
    });
    expect(verifyClaudeLoadout({ stdout, homeDir: null, guestHome: '/h', installedSkills: [] })).toMatchObject({
      ambientSkillsLoaded: 1,
      ambientSkills: ['ponytail'],
    });
  });

  it('non-builtin plugins and MCP servers count as ambient; a missing init is unverified', () => {
    const init = JSON.parse(fixture('claude-gate1-clean-init.jsonl').split('\n')[0]!);
    init.plugins.push({ name: 'ponytail', path: 'C:\\Users\\x\\.claude\\plugins\\ponytail', source: 'ponytail@marketplace' });
    init.mcp_servers = [{ name: 'github', status: 'connected' }];
    const r = verifyClaudeLoadout({ stdout: JSON.stringify(init), homeDir: null, guestHome: '/h', installedSkills: [] });
    expect(r.ambientPluginsLoaded).toBe(2);
    expect(r.ambientPlugins).toEqual(['ponytail@marketplace']);
    expect(verifyClaudeLoadout({ stdout: '', homeDir: null, guestHome: '/h', installedSkills: [] })).toMatchObject({ verified: false, ambientSkillsLoaded: null });
  });

  it('surfaces the Gate 3 burst rate-limit crash as is_error', () => {
    const t = parseClaudeTrace(fixture('claude-gate3-error-result.jsonl'));
    expect(t.isError).toBe(true);
  });
});

describe('OpenCode run --format json trace parser (real Gate 1 / Gate 3 snippets)', () => {
  it('detects type=tool_use && part.tool=skill (state.input.id) and sums step_finish tokens', () => {
    const t = parseOpenCodeTrace(fixture('opencode-gate3-skill-turn.jsonl'));
    expect(t.skillInvocations).toEqual([{ skill: 'ponytail', via: 'skill-tool', evidence: '{"id":"ponytail"}' }]);
    expect(t.toolCalls.map((c) => c.tool)).toEqual(['skill', 'read']);
    // step_finish tokens from the three retained steps: 4524+1563+1165 in, 45+72+72 out, 44+0+0 reasoning.
    expect(t.usage).toEqual({ input: 7252, output: 189, reasoning: 44, cacheRead: 6144 + 9984 + 11981, cacheWrite: 0, costUsd: 0 });
    expect(t.finalText.length).toBeGreaterThan(0);
    expect(t.init).toBeNull();
  });

  it('detects a read of .claude/skills/<name>/SKILL.md', () => {
    const t = parseOpenCodeTrace(fixture('opencode-gate3-read-skill-md.jsonl'));
    expect(t.invokedSkills).toEqual(['sql-migration-lint']);
    expect(t.skillInvocations[0]!.via).toBe('read-skill-md');
  });

  it('Gate 1 clean turn: text "OK", exact tokens, no skills', () => {
    const t = parseOpenCodeTrace(fixture('opencode-gate1-clean-turn.jsonl'));
    expect(t.finalText).toBe('OK');
    expect(t.usage).toEqual({ input: 7226, output: 3, reasoning: 18, cacheRead: 2816, cacheWrite: 0, costUsd: 0 });
    expect(t.invokedSkills).toEqual([]);
  });

  it('side-channel loadout: all 5 debug-paths roots under the isolated HOME + no plugins = clean', () => {
    const home = 'C:\\Users\\runner\\AppData\\Local\\Temp\\cr-chkJU1\\home';
    const debugPaths = [
      `home       ${home}`,
      `data       ${home}\\.local\\share\\opencode`,
      `cache      ${home}\\.cache\\opencode`,
      `config     ${home}\\.config\\opencode`,
      `state      ${home}\\.local\\state\\opencode`,
    ].join('\n');
    const clean = verifyOpenCodeLoadout({
      stdout: '', homeDir: null, guestHome: home, installedSkills: [],
      inspections: { 'debug paths': { exitCode: 0, stdout: debugPaths }, 'plugin list --standalone': { exitCode: 0, stdout: 'No plugins found\n' } },
    });
    expect(clean).toMatchObject({ verified: true, ambientSkillsLoaded: 0, ambientPluginsLoaded: 0 });

    const leaky = verifyOpenCodeLoadout({
      stdout: '', homeDir: null, guestHome: home, installedSkills: [],
      inspections: {
        'debug paths': { exitCode: 0, stdout: debugPaths.replace(`config     ${home}\\.config\\opencode`, 'config     C:\\Users\\runner\\.config\\opencode') },
        'plugin list --standalone': { exitCode: 0, stdout: 'ID         VERSION\n@dietrichgebert/ponytail  1.2.0\n' },
      },
    });
    expect(leaky).toMatchObject({ verified: true, ambientSkillsLoaded: 1, ambientPluginsLoaded: 1, ambientPlugins: ['@dietrichgebert/ponytail  1.2.0'] });

    // G-O1: without --standalone the inspection fails against the host managed service → unverified, never "clean".
    const failed = verifyOpenCodeLoadout({
      stdout: '', homeDir: null, guestHome: home, installedSkills: [],
      inspections: { 'debug paths': { exitCode: 0, stdout: debugPaths }, 'plugin list --standalone': { exitCode: 1, stdout: '' } },
    });
    expect(failed).toMatchObject({ verified: false, ambientSkillsLoaded: null, ambientPluginsLoaded: null });
  });
});
