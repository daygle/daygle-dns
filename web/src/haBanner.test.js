import test from 'node:test';
import assert from 'node:assert/strict';

import { backupBanner, syncedReadOnly, usersReadOnly, acmeReadOnly, mixedNotice } from './haBanner.js';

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

const backup = { enabled: true, role: 'backup', node_name: 'dns2', sync: { primary_node: 'dns1', users_synced: false } };
const primary = { enabled: true, role: 'primary', node_name: 'dns1' };

test('the banner says local changes are overwritten', () => {
  assert.match(backupBanner(backup), /changes made here are overwritten/);
});

test('synced sections are read-only only on a backup', () => {
  assert.equal(syncedReadOnly(null), '');
  assert.equal(syncedReadOnly(primary), '');
  assert.match(syncedReadOnly(backup), /Managed on dns1/);
  assert.equal(mixedNotice(primary, 'ports'), '');
  assert.match(mixedNotice(backup, 'ports'), /only ports can be changed here/);
});

test('users are read-only only when the primary sends them', () => {
  assert.equal(usersReadOnly(backup), '');
  assert.match(usersReadOnly({ ...backup, sync: { ...backup.sync, users_synced: true } }), /dns1/);
});

test('Let\'s Encrypt settings are read-only only on a backup that received them', () => {
  assert.equal(acmeReadOnly(null), '');
  assert.equal(acmeReadOnly(primary), '');
  assert.equal(acmeReadOnly(backup), '');
  const synced = { ...backup, sync: { ...backup.sync, acme_synced: true } };
  assert.match(acmeReadOnly(synced), /Managed on dns1/);
});
