import assert from 'node:assert/strict';
import test from 'node:test';
import { reportBuckets } from './reportTimeline.js';

const iso = (n) => new Date(n).toISOString();
const labels = {
  date: (n) => iso(n).slice(0, 10),
  time: (n) => iso(n).slice(11, 16),
  dateTime: iso,
};

test('the rolling timeline includes both partial hours and fills empty hours', () => {
  const items = reportBuckets({
    since: '2026-12-08T13:37:00Z',
    timeline: [
      { hour: '2026-12-08T13:00:00Z', queries: 8, blocked: 2 },
      { hour: '2026-12-09T13:00:00Z', queries: 4, blocked: 1 },
    ],
  }, 24, labels);
  assert.equal(items.length, 25);
  assert.equal(items[0].queries, 8);
  assert.equal(items[1].queries, 0);
  assert.equal(items.at(-1).queries, 4);
  assert.equal(items.reduce((sum, x) => sum + x.blocked, 0), 3);
});

test('daily grouping preserves partial days and later returned rows', () => {
  const items = reportBuckets({
    since: '2026-12-02T23:59:00Z',
    timeline: [
      { hour: '2026-12-02T23:00:00Z', queries: 1, blocked: 0 },
      { hour: '2026-12-09T23:00:00Z', queries: 2, blocked: 1 },
      { hour: '2026-12-10T00:00:00Z', queries: 3, blocked: 1 },
    ],
  }, 168, labels);
  assert.equal(items[0].label, '2026-12-02');
  assert.equal(items.at(-1).label, '2026-12-10');
  assert.equal(items.reduce((sum, x) => sum + x.queries, 0), 6);
});
