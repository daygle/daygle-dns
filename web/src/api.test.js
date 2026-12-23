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

// Each of these goes by the item as it is now, and does nothing when that is
// not what was shown.
for (const [name, args, read, method, path, body, rest = []] of [
  ['deleteZone', ['z/1'], '/zones/z%2F1', 'DELETE', '/zones/z%2F1'],
  ['signZone', ['z1'], '/zones/z1', 'POST', '/zones/z1/sign', { nsec3: true }, [{ nsec3: true }]],
  ['unsignZone', ['z1'], '/zones/z1', 'POST', '/zones/z1/unsign'],
  ['deleteRecord', ['z1', 'r1'], '/zones/z1/records/r1', 'DELETE', '/zones/z1/records/r1?update_ptr=true', undefined, ['update_ptr=true']],
  ['deleteBlockingGroup', ['g1'], '/policy/blocking/g1', 'DELETE', '/policy/blocking/g1'],
  ['moveBlockingGroup', ['g1', 'up'], '/policy/blocking', 'POST', '/policy/blocking/g1/move', { direction: 'up' }],
  ['deleteNetwork', ['My LAN'], '/networks/My%20LAN', 'DELETE', '/networks/My%20LAN'],
  ['deleteSplitHorizonEntry', ['e1'], '/split-horizon/entries/e1', 'DELETE', '/split-horizon/entries/e1'],
  ['moveSplitHorizonEntry', ['e1', 'down'], '/split-horizon', 'POST', '/split-horizon/entries/e1/move', { direction: 'down' }],
  ['deleteAccount', ['a1'], '/accounts/a1', 'DELETE', '/accounts/a1'],
  ['newAccountClientId', ['a1'], '/accounts/a1', 'POST', '/accounts/a1/new-id', {}],
  ['deleteUser', ['sam'], '/users/sam', 'DELETE', '/users/sam'],
  ['deleteCertificate', ['web'], '/certificates/web', 'DELETE', '/certificates/web'],
  ['replaceCertificate', [{ name: 'web' }], '/certificates/web', 'POST', '/certificates', { name: 'web' }],
  ['haShareCertificate', ['web', true], '/certificates/web', 'PUT', '/ha/certificates/web/shared', { shared: true }],
  ['haLocalizeCertificate', ['web'], '/certificates/web', 'POST', '/ha/certificates/web/localize', {}],
  ['deleteDhcpLease', ['fd00::1'], '/dhcp/leases/fd00%3A%3A1', 'DELETE', '/dhcp/leases/fd00%3A%3A1'],
]) {
  test(`${name} is for the item as it was shown`, async () => {
    const calls = [];
    globalThis.fetch = async (url, init) => {
      calls.push([init.method, url, init.headers['If-Match'], init.body && JSON.parse(init.body)]);
      return new Response('{"name":"n","entries":[]}', { status: 200, headers: { ETag: '"5"' } });
    };
    const get = ['GET', `/api${read}`, undefined, undefined];
    const seen = [];
    await api[name](...args, (now) => seen.push(now), ...rest);
    assert.equal(seen.length, 1);
    assert.deepEqual(calls.splice(0), [get, [method, `/api${path}`, '"5"', body]]);
    await assert.rejects(api[name](...args, () => { throw new Error('no'); }, ...rest), /^Error: no$/);
    assert.deepEqual(calls, [get]);
  });
}

test('a refused action looks at the item again', async () => {
  let n = 1;
  const seen = [];
  globalThis.fetch = async (url, init) => {
    if (init.method === 'GET') return new Response(JSON.stringify({ n }), { status: 200, headers: { ETag: `"${n}"` } });
    n += 1;
    return new Response('{}', { status: 412 });
  };
  const only = (now) => { seen.push(now.n); if (now.n > 1) throw new Error('changed'); };
  await assert.rejects(api.deleteZone('z1', only), /^Error: changed$/);
  assert.deepEqual(seen, [1, 2]);
});

test('a password reset is for the account as it was read, and is not repeated', async () => {
  const calls = [];
  let status = 200;
  globalThis.fetch = async (url, init) => {
    calls.push([init.method, init.headers['If-Match']]);
    return new Response('{"username":"sam"}', { status, headers: { ETag: `"${calls.length}"` } });
  };
  let seen = await api.user('sam');
  seen = await api.resetUserPassword(seen, 'secret');
  status = 412;
  await assert.rejects(api.resetUserTwoFactor(seen), { status: 412 });
  assert.deepEqual(calls, [['GET', undefined], ['PATCH', '"1"'], ['DELETE', '"2"']]);
});

// Each of these goes by the answer the page shows, without reading it again.
for (const [name, args, read, method, path, body] of [
  ['haPairingToken', [], 'ha', 'POST', '/ha/pairing-token', {}],
  ['haPair', ['https://a', 't', 'f'], 'ha', 'POST', '/ha/pair', { url: 'https://a', token: 't', fingerprint: 'f' }],
  ['haSetupZones', ['c.test'], 'ha', 'POST', '/ha/zones', { catalog_zone: 'c.test' }],
  ['haPromote', [], 'ha', 'POST', '/ha/promote', {}],
  ['aiRollback', [], 'aiStatus', 'POST', '/ai/rollback'],
  ['aiDetectorRollback', [], 'aiStatus', 'POST', '/ai/detector/rollback'],
  ['aiThresholdApply', [3], 'aiThreshold', 'POST', '/ai/threshold/apply', { id: 3 }],
  ['aiThresholdRollback', [3], 'aiThreshold', 'POST', '/ai/threshold/rollback', { id: 3 }],
  ['aiThresholdDeleteUnsuccessful', [], 'aiThreshold', 'DELETE', '/ai/threshold/trials'],
  ['aiCalibrationApply', ['cal-1'], 'aiCalibration', 'POST', '/ai/calibration/apply', { version: 'cal-1' }],
  ['aiCalibrationDisable', [], 'aiCalibration', 'POST', '/ai/calibration/disable'],
  ['aiLlmPull', ['m:1'], 'aiLlm', 'POST', '/ai/llm/pull', { model: 'm:1' }],
  ['aiLlmDelete', ['m:1'], 'aiLlm', 'POST', '/ai/llm/delete', { model: 'm:1' }],
  ['aiLlmService', ['update'], 'aiLlm', 'POST', '/ai/llm/service', { action: 'update' }],
]) {
  test(`${name} is for the page as it was shown`, async () => {
    const calls = [];
    let status = 200;
    globalThis.fetch = async (url, init) => {
      calls.push([init.method, url, init.headers['If-Match'], init.body && JSON.parse(init.body)]);
      return new Response('{}', { status, headers: { ETag: '"5"' } });
    };
    const seen = await api[read]();
    calls.length = 0;
    await api[name](seen, ...args);
    status = 412;
    await assert.rejects(api[name](seen, ...args), { status: 412, message: /changed elsewhere.*nothing was done/ });
    status = 400;
    await assert.rejects(api[name](seen, ...args), { status: 400 });
    assert.deepEqual(calls, Array(3).fill([method, `/api${path}`, '"5"', body]));
  });
}

test('a decision on a domain, and evidence, go by what was there', async () => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push([init.method, url, init.headers['If-Match'], init.body && JSON.parse(init.body)]);
    const answer = { domain: 'a.test', action: 'allow', verified_domains: [{ domain: 'a.test', threat: true }] };
    return new Response(JSON.stringify(answer), { status: 200, headers: { ETag: '"5"' } });
  };
  const seen = [];
  const check = (now) => seen.push(now.action ?? now.threat);
  await api.aiOverride('a.test', 'clear', { check });
  await api.aiThresholdRemoveEvidence('a.test', check);
  assert.equal(await api.aiThresholdAddEvidence(['b.test'], false, (now) => seen.push(now[0].domain)), true);
  assert.equal(await api.aiThresholdAddEvidence(['b.test'], false, () => false), null);
  assert.deepEqual(seen, ['allow', true, 'a.test']);
  assert.deepEqual(calls.splice(0), [
    ['GET', '/api/ai/overrides/a.test', undefined, undefined],
    ['POST', '/api/ai/override', '"5"', { domain: 'a.test', action: 'clear', reason: '', category: '' }],
    ['GET', '/api/ai/threshold', undefined, undefined],
    ['DELETE', '/api/ai/threshold/evidence/a.test', '"5"', undefined],
    ['GET', '/api/ai/threshold', undefined, undefined],
    ['POST', '/api/ai/threshold/evidence', '"5"', { domains: ['b.test'], threat: false }],
    ['GET', '/api/ai/threshold', undefined, undefined],
  ]);
  const no = () => { throw new Error('no'); };
  await assert.rejects(api.aiOverride('a.test', 'clear', { check: no }), /^Error: no$/);
  await assert.rejects(api.aiThresholdRemoveEvidence('a.test', no), /^Error: no$/);
  assert.deepEqual(calls.map(([method]) => method), ['GET', 'GET']);
});

test('new groups, certificates and networks never replace one of the same name', async () => {
  const sent = [];
  globalThis.fetch = async (url, init) => {
    sent.push([url, init.headers['If-None-Match']]);
    return new Response('{}', { status: 200 });
  };
  await api.addBlockingGroup({ name: 'a' });
  await api.createCertificate({ name: 'a' });
  await api.createNetwork({ name: 'a' });
  assert.deepEqual(sent, [['/api/policy/blocking', '*'], ['/api/certificates', '*'], ['/api/networks', '*']]);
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
