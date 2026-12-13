import test from 'node:test';
import assert from 'node:assert/strict';

import { canSeeTab, visibleTabs } from './navigation.js';

// The shape of the sidebar entries in App.svelte.
const tabs = [
  { id: 'status' },
  { id: 'logs' },
  { id: 'ha', adminOnly: true },
  { id: 'cache' },
];

const ids = (list) => list.map((t) => t.id);

test('a viewer sees only the tabs that need no admin role', () => {
  assert.deepEqual(ids(visibleTabs(tabs, 'viewer')), ['status', 'logs', 'cache']);
  assert.equal(canSeeTab({ id: 'ha', adminOnly: true }, 'viewer'), false);
});

test('an administrator sees every tab', () => {
  assert.deepEqual(ids(visibleTabs(tabs, 'admin')), ['status', 'logs', 'ha', 'cache']);
});

test('with sign-in off there is no role, so every tab shows', () => {
  // The console stores no user when `api.auth_required = false`.
  assert.deepEqual(ids(visibleTabs(tabs, undefined)), ['status', 'logs', 'ha', 'cache']);
});
