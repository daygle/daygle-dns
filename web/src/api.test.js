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
