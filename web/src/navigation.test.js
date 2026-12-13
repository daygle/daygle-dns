import test from 'node:test';
import assert from 'node:assert/strict';

import { canSeeTab, visibleTabs, TABS } from './navigation.js';

const ids = (list) => list.map((t) => t.id);

test('the High Availability tab is admin-only', () => {
  // Without `adminOnly` a viewer sees the tab and its /ha/status call gets 403.
  const ha = TABS.find((t) => t.id === 'ha');
  assert.ok(ha, 'the sidebar has an ha tab');
  assert.equal(ha.adminOnly, true);
});

test('a viewer sees only the tabs that need no admin role', () => {
  const seen = ids(visibleTabs(TABS, 'viewer'));
  assert.equal(seen.includes('ha'), false);
  assert.equal(seen.includes('settings'), false);
  assert.equal(seen.includes('zones'), false);
  assert.equal(seen.includes('status'), true);
  assert.equal(seen.includes('cache'), true);
  assert.deepEqual(
    seen,
    ids(TABS.filter((t) => !t.adminOnly)),
  );
});

test('an administrator sees every tab', () => {
  assert.deepEqual(ids(visibleTabs(TABS, 'admin')), ids(TABS));
});

test('with sign-in off there is no role, so every tab shows', () => {
  // The console stores no user when `api.auth_required = false`.
  assert.deepEqual(ids(visibleTabs(TABS, undefined)), ids(TABS));
});
