import assert from 'node:assert/strict';
import test from 'node:test';
import { intervalLabel, intervalOptions } from './refreshInterval.js';

test('intervals read in their largest whole unit', () => {
  assert.deepEqual(
    [45, 900, 3600, 5400, 86400, 172800, 604800].map(intervalLabel),
    ['45 Seconds', '15 Minutes', '1 Hour', '90 Minutes', '24 Hours', '2 Days', '7 Days'],
  );
});

test('an interval of its own is offered beside the usual ones', () => {
  assert.equal(intervalOptions(86400).length, 6);
  assert.deepEqual(intervalOptions(900).slice(0, 2), [900, 3600]);
});
