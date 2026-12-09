import test from 'node:test';
import assert from 'node:assert/strict';

import { backupBanner } from './haBanner.js';

test('only an enabled backup shows the banner', () => {
  assert.equal(backupBanner(null), '');
  assert.equal(backupBanner({ enabled: true, role: 'primary', node_name: 'dns1' }), '');
  assert.equal(backupBanner({ enabled: false, role: 'backup', node_name: 'dns2' }), '');
  const text = backupBanner({ enabled: true, role: 'backup', node_name: 'dns2', sync: { primary_node: 'dns1' } });
  assert.match(text, /backup \(dns2\)/);
  assert.match(text, /managed on dns1/);
});

test('a backup that has not synced yet names "the primary"', () => {
  assert.match(backupBanner({ enabled: true, role: 'backup', node_name: 'dns2', sync: {} }), /managed on the primary/);
});
