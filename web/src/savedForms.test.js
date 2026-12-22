import assert from 'node:assert/strict';
import test from 'node:test';
import {
  changedFields, conflictOf, rebase, settingsConflict, versionsIn, withChanges, withSettingsChanges, withVersions, withoutVersions,
} from './savedForms.js';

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

test('entries without a name are taken as a whole', () => {
  const [a, b, c] = ['1', '2', '3'].map((content) => ({ rtype: 'A', content }));
  assert.deepEqual(mergeList([a], [a], [a, b]), [a, b]);
  assert.deepEqual(mergeList([a, c], [a], [a, b]), [a, b]);
  assert.match(conflictOf({ n: [a, c] }, { n: [a] }, { n: [a, b] }).message, /: n\. /);
  assert.deepEqual(mergeList([], [a], [b]), [b]);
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

const conflict = (saved, loaded, form, ...groups) => conflictOf(saved, loaded, form, ...groups)?.message ?? null;

test('only what both sides changed, and not alike, is a conflict', () => {
  const loaded = { a_b: 1, c: 1, list: ['x'], o: { p: 1, q: 1 } };
  assert.equal(conflict({ ...loaded, c: 2 }, loaded, { ...loaded, a_b: 2 }), null);
  assert.equal(conflict({ ...loaded, c: 2 }, loaded, { ...loaded, c: 2 }), null);
  assert.equal(conflict({ ...loaded, list: ['x', 'y'] }, loaded, { ...loaded, list: ['z'] }), null);
  assert.match(conflict({ ...loaded, a_b: 3 }, loaded, { ...loaded, a_b: 2 }), /page: a b\. /);
  assert.match(conflict({ ...loaded, o: { p: 2, q: 2 } }, loaded, { ...loaded, o: { p: 3, q: 1 } }), /page: o p\. /);
  // Saving once more, from the settings as they were found, goes through.
  const saved = { ...loaded, c: 3 };
  const mine = { ...loaded, c: 2 };
  assert.equal(conflict(saved, saved, withChanges(saved, loaded, mine)), null);
});

test('a named entry conflicts only with itself', () => {
  const list = (a, b) => ({ zones: [a, b].filter(Boolean) });
  const [a, b] = [{ name: 'a', on: true, secs: 1 }, { name: 'b', on: true, secs: 1 }];
  const loaded = list(a, b);
  assert.equal(conflict(list({ ...a, on: false }, b), loaded, list({ ...a, secs: 2 }, { ...b, on: false })), null);
  assert.match(conflict(list({ ...a, secs: 3 }, b), loaded, list({ ...a, secs: 2 }, b)), /zones a secs/);
  // Deleted on one side and edited on the other.
  assert.match(conflict(list(b), loaded, list({ ...a, secs: 2 }, b)), /page: zones a\./);
  assert.match(conflict(list({ ...a, secs: 2 }, b), loaded, list(b)), /page: zones a\./);
});

test('fields that belong together conflict together, and every section is named', () => {
  const loaded = { url: 'u', token: 't', on: true };
  const groups = [['url', 'token']];
  assert.match(conflict({ ...loaded, url: 'v' }, loaded, { ...loaded, token: 'mine' }, ...groups), /page: url\. /);
  assert.equal(conflict({ ...loaded, url: 'v' }, loaded, { ...loaded, on: false }, ...groups), null);

  const [was, saved, form] = [settings(), settings(), settings()];
  assert.equal(settingsConflict(saved, was, form), null);
  saved.log_export.url = 'https://theirs';
  form.log_export.authorization = 'mine';
  saved.web.http_port = 81;
  form.web.http_port = 82;
  assert.match(settingsConflict(saved, was, form).message, /page: web http port, log export url\. /);
});

test('a form with a conflict keeps its own value for the next save', () => {
  const config = { s: { hosts: ['a'], on: 1 } };
  const p = page(config);
  const loaded = p.read();
  p.on = 2;
  const now = { s: { hosts: ['b'], on: 3 } };
  const first = rebase(p, config, loaded, now);
  assert.match(first.conflict.message, /s on/);
  assert.deepEqual(p.read(), { s: { hosts: ['b'], on: 2 } });
  const second = rebase(p, now, first.saved, now);
  assert.equal(second.conflict, null);
  assert.deepEqual(changedFields(second.saved.s, second.next.s), { on: 2 });
});

test('a stored secret that was replaced is told by its version', () => {
  const stored = { user: 'a', password: '[redacted]' };
  const one = withVersions(stored, { password: '1' });
  assert.deepEqual(withoutVersions(one), stored);
  assert.deepEqual(withVersions(stored, undefined), stored);
  assert.match(conflictOf(withVersions(stored, { password: '2' }), one, { ...one, password: 'mine' }).message, /: password\. /);
  assert.deepEqual(versionsIn({ secret_versions: { 'ha.a': '1', 'alerts.b': '2' } }, 'ha'), { a: '1' });
  assert.deepEqual(versionsIn({}, 'ha'), {});
});

test('a form does not send its mail server a password that was replaced meanwhile', () => {
  const config = (version, server = 'old') => ({
    ...settings(),
    alerts: { ...settings().alerts, smtp_server: server, smtp_password: '[redacted]' },
    secret_versions: { 'alerts.smtp_password': version },
  });
  const edited = (change) => {
    let form = settings();
    const fill = ({ secret_versions: _, ...sections }) => { form = JSON.parse(JSON.stringify(sections)); };
    fill(config('1'));
    const loaded = JSON.parse(JSON.stringify(form));
    Object.assign(form.alerts, change);
    const read = () => form;
    const result = rebase({ read, fill, merge: withSettingsChanges, conflictIn: settingsConflict }, config('1'), loaded, config('2'));
    return { ...result, form };
  };
  const server = edited({ smtp_server: 'new' });
  assert.match(server.conflict.message, /: alerts smtp password\. /);
  assert.equal(server.form.alerts.smtp_password, '[redacted]');
  assert.match(edited({ smtp_password: 'mine' }).conflict.message, /: alerts smtp password\. /);
  // A change to something else keeps the new password, whichever it is.
  const other = edited({ on: false });
  assert.equal(other.conflict, null);
  assert.deepEqual(changedFields(other.saved, other.next), { alerts: { ...other.saved.alerts, on: false } });
  assert.equal(other.next.alerts.smtp_password, '[redacted]');
});
