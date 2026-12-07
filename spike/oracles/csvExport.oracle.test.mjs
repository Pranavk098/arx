// Utility oracle (non-regulated): CSV output stays correct on edge cases after simplification.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { loadTwin } from './_oracleKit.mjs';

let toCsv;
before(async () => { ({ exportScoresToCsv: toCsv } = await loadTwin('src/handlers/csvExportUtility.mjs')); });

test('empty input yields header only', () => {
  assert.equal(toCsv([]), 'id,name,score');
});

test('column order is fixed regardless of key order; numbers kept verbatim', () => {
  assert.equal(toCsv([{ score: 0, name: 'Zero', id: 0 }, { id: 2, name: 'B', score: -1.25 }]), 'id,name,score\n0,Zero,0\n2,B,-1.25');
});

test('commas, quotes and newlines are RFC 4180 quoted', () => {
  assert.equal(toCsv([{ id: 1, name: 'a,b', score: 1 }]), 'id,name,score\n1,"a,b",1');
  assert.equal(toCsv([{ id: 2, name: 'say "hi"', score: 2 }]), 'id,name,score\n2,"say ""hi""",2');
  assert.equal(toCsv([{ id: 3, name: 'line1\nline2', score: 3 }]), 'id,name,score\n3,"line1\nline2",3');
  assert.equal(toCsv([{ id: 4, name: 'cr\rx', score: 4 }]), 'id,name,score\n4,"cr\rx",4');
});

test('null/undefined become empty fields; missing keys too', () => {
  assert.equal(toCsv([{ id: 5, name: null, score: undefined }]), 'id,name,score\n5,,');
  assert.equal(toCsv([{ id: 6 }]), 'id,name,score\n6,,');
});

test('extra keys are ignored', () => {
  assert.equal(toCsv([{ id: 7, name: 'X', score: 1, secret: 'nope' }]), 'id,name,score\n7,X,1');
});
