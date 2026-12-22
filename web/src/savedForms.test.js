import assert from 'node:assert/strict';
import test from 'node:test';
import { changedFields, rebase, withChanges, withSettingsChanges } from './savedForms.js';

test('only the fields a form changed are saved', () => {
  const loaded = { enabled: false, zone: '', scopes: [] };
  const saved = { enabled: true, zone: '', scopes: [{ name: 'a' }] };
  assert.deepEqual(withChanges(saved, loaded, { enabled: false, zone: 'home.arpa' }), {
    enabled: true, zone: 'home.arpa', scopes: [{ name: 'a' }],
  });
});

const mergeList = (saved, loaded, form) => withChanges({ n: saved }, { n: loaded }, { n: form }).n;

test('entries added to and removed from a list are merged into it', () => {
  // Here a was kept, b removed and c added; elsewhere x was added and a removed.
  assert.deepEqual(mergeList(['b', 'x'], ['a', 'b'], ['a', 'c']), ['x', 'c']);
  assert.deepEqual(mergeList(['a', 'c'], ['a'], ['a', 'c']), ['a', 'c']);
  // Untouched here: whatever is saved, as a copy.
  const saved = ['x'];
  assert.deepEqual(mergeList(saved, ['a'], ['a']), saved);
  assert.notEqual(mergeList(saved, ['a'], ['a']), saved);
});

test('a new order is kept when nobody else touched the list', () => {
  assert.deepEqual(mergeList(['a', 'b'], ['a', 'b'], ['b', 'a']), ['b', 'a']);
});

test('named entries are merged field by field', () => {
  const a = { name: 'a', secs: 60, on: true, note: 'old' };
  const b = { name: 'b', secs: 60, on: true };
  const c = { name: 'c', secs: 60, on: true };
  // Here: a slower and its note cleared, b edited, c added. Elsewhere: a
  // turned off, b deleted, d added.
  const form = [{ name: 'a', secs: 90, on: true }, { ...b, secs: 5 }, c];
  const d = { name: 'd', secs: 1, on: true };
  const got = mergeList([{ ...a, on: false }, d], [a, b], form);
  assert.deepEqual(JSON.parse(JSON.stringify(got)), [
    { name: 'a', secs: 90, on: false }, d, { ...b, secs: 5 }, c,
  ]);
  // Deleted elsewhere and not edited here: it stays deleted.
  assert.deepEqual(mergeList([a], [a, b], [a, b, c]), [a, c]);
});

const listener = { self_signed: false, certificate: '', cert_path: '/c', key_path: '/k', port: 853 };
const settings = () => ({
  dot: { ...listener }, doh: { ...listener }, doq: { ...listener },
  web: { http_enabled: true, https_enabled: true, redirect_http: true, http_port: 80 },
  alerts: { smtp_server: 'old', smtp_port: 25, smtp_security: 'none', smtp_username: '', smtp_password: '', on: true },
  log_export: { url: 'https://old', format: 'x', authorization: 'one' },
  telemetry: { endpoint: '', headers: '' },
});

test('fields that belong together are never mixed', () => {
  const [loaded, saved, form] = [settings(), settings(), settings()];
  Object.assign(saved.dot, { certificate: 'theirs', port: 8853 });
  Object.assign(form.dot, { self_signed: true });
  saved.log_export.url = 'https://theirs';
  form.log_export.authorization = 'mine';
  saved.web.https_enabled = saved.web.redirect_http = false;
  form.web.http_enabled = form.web.redirect_http = false;
  saved.alerts.smtp_server = 'theirs';
  form.alerts.on = false;
  const next = withSettingsChanges(saved, loaded, form);
  assert.deepEqual(next.dot, { ...listener, self_signed: true, port: 8853 });
  assert.deepEqual(next.log_export, { url: 'https://old', format: 'x', authorization: 'mine' });
  assert.deepEqual(next.web, form.web);
  // Untouched here: theirs, whole.
  assert.equal(next.alerts.smtp_server, 'theirs');
  assert.equal(next.alerts.on, false);
});

function page(config) {
  const p = {
    text: '',
    fill: (c) => { p.text = c.s.hosts.join(' '); p.on = c.s.on; },
    read: () => ({ s: { hosts: p.text.split(/\s+/).filter(Boolean), on: p.on } }),
  };
  p.fill(config);
  return p;
}

test('a form keeps its changes and takes in what changed elsewhere', () => {
  const config = { s: { hosts: ['a'], on: true, other: 1 }, t: 1 };
  const p = page(config);
  const loaded = p.read();
  p.text = 'a  b';
  // Another section changed: the text stays as typed.
  let r = rebase(p, config, loaded, { ...config, t: 2 });
  assert.equal(p.text, 'a  b');
  assert.deepEqual(changedFields(r.saved.s, r.next.s), { hosts: ['a', 'b'] });

  r = rebase(p, config, loaded, { s: { hosts: ['a', 'x'], on: false, other: 2 }, t: 2 });
  assert.equal(p.text, 'a x b');
  assert.deepEqual(r.saved, { s: { hosts: ['a', 'x'], on: false } });
  assert.deepEqual(r.next, { s: { hosts: ['a', 'x', 'b'], on: false } });
  assert.deepEqual(p.read(), r.next);
});

test('an unrelated save does not overwrite a newer active threshold', () => {
  const saved = { workers: 2, block_threshold: 0.99, authority: { enabled: false } };
  const patch = changedFields(saved, { ...saved, workers: 3, authority: { enabled: false } });
  assert.deepEqual(patch, { workers: 3 });
  assert.equal({ ...saved, block_threshold: 0.94, ...patch }.block_threshold, 0.94);
});

test('explicit threshold and authority changes are included', () => {
  const saved = { block_threshold: 0.99, authority: { enabled: false, model_stage: 'propose' } };
  const edited = { block_threshold: 0.95, authority: { enabled: true, model_stage: 'propose' } };
  assert.deepEqual(changedFields(saved, edited), edited);
});
