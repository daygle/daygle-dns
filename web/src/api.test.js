import test from 'node:test';
import assert from 'node:assert/strict';
import { api } from './api.js';

// Answer every request with `response`, recording what was asked.
function answerWith(response) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, method: init.method });
    return response;
  };
  return calls;
}

test('an accepted request with no body is not a JSON error', async () => {
  // Renewing an ACME certificate starts it in the background: 202, no body.
  const calls = answerWith(new Response(null, { status: 202 }));
  assert.equal(await api.renewCertificate('Daygle-DNS'), null);
  assert.deepEqual(calls, [{ url: '/api/certificates/Daygle-DNS/renew', method: 'POST' }]);
});

test('a JSON body is still parsed', async () => {
  answerWith(new Response('[{"name":"lan"}]', { status: 200 }));
  assert.deepEqual(await api.certificates(), [{ name: 'lan' }]);
});

test('an error keeps the server message', async () => {
  answerWith(new Response('{"error":"certificate \'x\' is already being requested"}', { status: 409 }));
  await assert.rejects(api.renewCertificate('x'), {
    message: "Certificate 'x' is already being requested",
    status: 409,
  });
});

// A server with one setting and a version, which `others` change just before
// each save arrives.
function versionedServer(others) {
  const calls = [];
  let n = 1;
  globalThis.fetch = async (url, init) => {
    const sent = init.headers['If-Match'];
    calls.push([init.method, sent, init.body && JSON.parse(init.body)]);
    if (init.method === 'PUT' && others > 0) {
      others -= 1;
      n += 1;
    }
    const headers = { ETag: `"${n}"` };
    if (init.method === 'PUT' && sent !== headers.ETag) {
      return new Response('{"error":"the settings were changed"}', { status: 412, headers });
    }
    return new Response(JSON.stringify({ n }), { status: 200, headers });
  };
  return calls;
}

test('a save refused as out of date starts over from the newer settings', async () => {
  const calls = versionedServer(1);
  assert.deepEqual(await api.changeSettings(({ n }) => ({ n: n + 10 })), { n: 2 });
  assert.deepEqual(calls, [
    ['GET', undefined, undefined], ['PUT', '"1"', { n: 11 }],
    ['GET', undefined, undefined], ['PUT', '"2"', { n: 12 }],
  ]);
});

test('a save gives up in the end, and one with nothing to change is not sent', async () => {
  let calls = versionedServer(100);
  await assert.rejects(api.changeHa(() => ({})), { status: 412 });
  assert.equal(calls.length, 10);

  calls = versionedServer(0);
  assert.equal(await api.changeAcmeSettings(() => null), null);
  assert.equal(calls.length, 1);
  await assert.rejects(api.changeSettings(() => { throw new Error('no'); }), /^Error: no$/);
  assert.equal(calls.length, 2);
});

test('settings without a version are saved without a check', async () => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push([url, init.method, init.headers['If-Match']]);
    return new Response('{"policy":{"blocklist_sources":[{"name":"a"}]}}', { status: 200 });
  };
  await api.changeBlocklistSources((sources) => ({ sources: sources.slice(1) }));
  assert.deepEqual(calls, [['/api/config', 'GET', undefined], ['/api/policy/blocklist/sources', 'PUT', undefined]]);
});

test('each request for a record needs the version the one before it left', async () => {
  const calls = versionedServer(1);
  const sent = [];
  await api.changeRecord('z', 'r/1', ({ n }) => [
    { body: { n }, query: 'update_ptr=true', done: (answer) => sent.push(answer.n) },
    { path: '/weight', body: { weight: 2 } },
    { method: 'DELETE', path: '/health' },
  ]);
  assert.deepEqual(sent, [2]);
  assert.deepEqual(calls.map(([method, version]) => [method, version]), [
    ['GET', undefined], ['PUT', '"1"'], ['GET', undefined], ['PUT', '"2"'], ['PUT', '"2"'], ['DELETE', '"2"'],
  ]);
});

// Each of these dialogs reads the one item it changes and saves it with the
// version it read.
for (const [name, args, read, method, path, change, body] of [
  ['changeBlockingGroup', ['g/1'], '/policy/blocking/g%2F1', 'POST', '/policy/blocking', (g) => ({ id: g.id }), { id: 7 }],
  ['changeNetwork', ['My LAN'], '/networks/My%20LAN', 'POST', '/networks', () => ({ name: 'B' }), { original_name: 'My LAN', name: 'B' }],
  ['changeSplitHorizonEntry', ['e1'], '/split-horizon/entries/e1', 'PUT', '/split-horizon/entries/e1', (e) => ({ ttl: e.id }), { ttl: 7 }],
  ['changeAccount', ['a1'], '/accounts/a1', 'PUT', '/accounts/a1', (a) => ({ name: a.name }), { name: 'n' }],
  ['changeDeviceName', ['fd00::1', ''], '/devices/name?address=fd00%3A%3A1&mac=', 'PUT', '/devices/name', (now) => `${now}2`, { address: 'fd00::1', mac: '', name: 'n2' }],
  ['changePreferences', [], '/auth/preferences', 'PUT', '/auth/preferences', (p) => ({ ...p, theme: 'dark' }), { time_zone: 'UTC', theme: 'dark' }],
  ['changeColumns', ['zones'], '/auth/columns', 'PUT', '/auth/columns', (hidden) => [...hidden, 'b'], { table: 'zones', hidden: ['a', 'b'] }],
  ['changeZone', ['z1'], '/zones/z1', 'PUT', '/zones/z1/soa', (z) => [{ path: '/soa', body: { retry: z.id } }], { retry: 7 }],
]) {
  test(`${name} saves over the version it read`, async () => {
    const calls = [];
    globalThis.fetch = async (url, init) => {
      calls.push([init.method, url, init.headers['If-Match'], init.body && JSON.parse(init.body)]);
      const answer = { id: 7, name: 'n', preferences: { time_zone: 'UTC' }, columns: { zones: ['a'] } };
      return new Response(JSON.stringify(answer), { status: 200, headers: { ETag: '"5"' } });
    };
    await api[name](...args, change);
    assert.deepEqual(calls, [
      ['GET', `/api${read}`, undefined, undefined],
      [method, `/api${path}`, '"5"', body],
    ]);
  });
}
