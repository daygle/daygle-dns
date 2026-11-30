import test from 'node:test';
import assert from 'node:assert/strict';
import { csvQuery, exportFilename, isFiltered } from './download.js';

test('export files say what they hold and when', () => {
  const day = new Date(2026, 10, 30, 23, 59);
  assert.equal(exportFilename('block-list', 'csv', day), 'daygle-ai-block-list-2026-11-30.csv');
  assert.equal(exportFilename('block-list', 'txt', new Date(2027, 0, 5)), 'daygle-ai-block-list-2027-01-05.txt');
});

test('a CSV download keeps the filters and drops the paging', () => {
  assert.equal(csvQuery('q=live&page=3&per_page=50'), 'q=live&format=csv');
  assert.equal(isFiltered('page=1&per_page=50'), false);
  assert.equal(isFiltered('severity=disputed&page=1&per_page=50'), true);
});
