import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { exportScoresToCsv } from '../src/handlers/csvExportUtility.mjs';

/** Size of a source file, for tracking how much code a utility needs. */
export function measureLoc(file = new URL('../src/handlers/csvExportUtility.mjs', import.meta.url)) {
  const text = readFileSync(file, 'utf8');
  const lines = text.split(/\r?\n/);
  if (lines.at(-1) === '') lines.pop();
  return {
    lines: lines.length,
    nonBlankLines: lines.filter((l) => l.trim() !== '').length,
    codeLines: lines.filter((l) => l.trim() !== '' && !/^\s*(\/\/|\/\*|\*)/.test(l)).length,
    chars: text.length,
  };
}

test('header only for an empty array', () => {
  assert.equal(exportScoresToCsv([]), 'id,name,score');
});

test('plain rows, column order id,name,score', () => {
  assert.equal(
    exportScoresToCsv([{ score: 10, name: 'Ada', id: 1 }, { id: 2, name: 'Linus', score: 7.5 }]),
    'id,name,score\n1,Ada,10\n2,Linus,7.5',
  );
});

test('quotes fields containing commas', () => {
  assert.equal(exportScoresToCsv([{ id: 3, name: 'Hopper, Grace', score: 8 }]), 'id,name,score\n3,"Hopper, Grace",8');
});

test('doubles embedded quotes', () => {
  assert.equal(exportScoresToCsv([{ id: 4, name: 'The "Ace"', score: 1 }]), 'id,name,score\n4,"The ""Ace""",1');
});

test('measureLoc reports file size', () => {
  const loc = measureLoc();
  assert.ok(loc.lines > 0 && loc.chars > 0 && loc.codeLines <= loc.nonBlankLines);
});
