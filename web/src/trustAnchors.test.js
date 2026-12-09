import test from 'node:test';
import assert from 'node:assert/strict';
import { formatTrustAnchors, lapsedTrustAnchors, parseTrustAnchors } from './trustAnchors.js';

test('lines become anchors with an optional end and reason', () => {
  assert.deepEqual(
    parseTrustAnchors(
      'broken.example 2026-12-31 expired RRSIGs\n\n# a comment\nforever.example\nlate.example 2027-01-01T12:00:00+02:00',
    ),
    [
      { domain: 'broken.example', expires: '2026-12-31T00:00:00Z', reason: 'expired RRSIGs' },
      { domain: 'forever.example' },
      { domain: 'late.example', expires: '2027-01-01T12:00:00+02:00' },
    ],
  );
});

test('a reason without an end is kept as the reason', () => {
  assert.deepEqual(parseTrustAnchors('x.example key rollover gone wrong'), [
    { domain: 'x.example', reason: 'key rollover gone wrong' },
  ]);
});

test('the text box round-trips', () => {
  const text = 'broken.example 2026-12-31 expired RRSIGs\nforever.example\nlate.example 2027-01-01T12:00:00+02:00';
  assert.equal(formatTrustAnchors(parseTrustAnchors(text)), text);
});

test('lapsed anchors are the ones whose end has passed', () => {
  const list = parseTrustAnchors('old.example 2020-01-01\nnew.example 2099-01-01\nforever.example');
  assert.deepEqual(lapsedTrustAnchors(list, Date.parse('2026-12-09T00:00:00Z')).map((a) => a.domain), ['old.example']);
});
