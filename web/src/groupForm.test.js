import assert from 'node:assert/strict';
import test from 'node:test';
import { SECTIONS, bodyOf, formOf, onTopOf } from './groupForm.js';

const sections = (own = {}) => ({ ...Object.fromEntries(SECTIONS.map((s) => [s.key, 'default'])), ...own });
const group = (own = {}) => ({
  id: 'g1', name: 'Kids', enabled: true, clients: ['10.0.0.1', '10.0.0.2'],
  allow: ['ok.test'], block: [], allow_regex: [], block_regex: ['a{1,3}'], blocklists: ['ads'],
  response: { kind: 'redirect', address: '192.0.2.1' }, ai_mode: null,
  safe_search: false, youtube_restricted: false,
  schedule: [{ days: ['mon'], start: '08:00', end: '12:00' }],
  blocked_services: [], blocked_categories: [], blocked_security: ['phishing'], blocked_tlds: ['zip'],
  block_local_addresses: false, limit_payloads: false,
  sections: sections({ rules: 'add', response: 'override' }), ...own,
});
const body = (own) => bodyOf(formOf(group(own)));

test('a group goes through the form unchanged', () => {
  const once = body();
  assert.deepEqual(once.response, { kind: 'redirect', address: '192.0.2.1' });
  assert.deepEqual(once.block_regex, ['a{1,3}']);
  assert.deepEqual(once.blocked_tlds, ['.zip']);
  assert.deepEqual(once.sections, sections({ rules: 'add', response: 'override' }));
  // Also when what a save works out is put back in the form.
  assert.deepEqual(bodyOf(formOf(once)), once);
  assert.equal(body({ id: 'default' }).sections, null);
});

test('changes to different parts of a group are both kept', () => {
  const saved = body({ allow: ['ok.test', 'theirs.test'], sections: sections({ rules: 'add', response: 'override', services: 'add' }) });
  const mine = body({ name: 'Children', allow: ['ok.test', 'mine.test'], blocked_categories: ['adult'] });
  const { conflict, next } = onTopOf(saved, body(), mine);
  assert.equal(conflict, null);
  assert.equal(next.name, 'Children');
  assert.deepEqual(next.allow, ['ok.test', 'theirs.test', 'mine.test']);
  assert.deepEqual(next.blocked_categories, ['adult']);
  assert.deepEqual(next.sections, sections({ rules: 'add', response: 'override', services: 'add' }));
  assert.deepEqual(Object.keys(next).sort(), Object.keys(mine).sort());
});

test('two clients taken out at once never leave a group for everyone', () => {
  const { conflict, next } = onTopOf(body({ clients: ['10.0.0.1'] }), body(), body({ clients: ['10.0.0.2'] }));
  assert.match(conflict.message, /: clients\. /);
  assert.deepEqual(next.clients, ['10.0.0.2']);
});

test('a section is not mixed once its mode was changed', () => {
  // Elsewhere the rules became the group's own; here one was added to the
  // Default's.
  const own = body({ allow: [], sections: sections({ rules: 'override', response: 'override' }) });
  const { conflict, next } = onTopOf(own, body(), body({ block: ['mine.test'] }));
  assert.match(conflict.message, /: rules section, allow\. /);
  assert.equal(next.sections.rules, 'add');
  assert.deepEqual(next.allow, ['ok.test']);
});

test('a block response and its address stay together', () => {
  const saved = body({ response: { kind: 'redirect', address: '192.0.2.9' } });
  const { conflict, next } = onTopOf(saved, body(), body({ response: { kind: 'refused' } }));
  assert.match(conflict.message, /: response\. /);
  assert.deepEqual(next.response, { kind: 'refused' });
});

test('the AI mode and how the group uses it are told apart', () => {
  const saved = body({ sections: sections({ rules: 'add', response: 'override', ai: 'override' }), ai_mode: 'block' });
  const { conflict, next } = onTopOf(saved, body(), body({ enabled: false }));
  assert.equal(conflict, null);
  assert.deepEqual([next.ai_mode, next.sections.ai, next.enabled], ['block', 'override', false]);
});

test('schedules are taken as a whole', () => {
  const windows = (start) => [{ days: ['mon'], start, end: '12:00' }];
  const { conflict, next } = onTopOf(body({ schedule: windows('09:00') }), body(), body({ schedule: windows('10:00') }));
  assert.match(conflict.message, /: schedule\. /);
  assert.deepEqual(next.schedule, windows('10:00'));
});
