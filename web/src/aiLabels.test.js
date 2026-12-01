import test from 'node:test';
import assert from 'node:assert/strict';
import { sentence } from './aiLabels.js';

test('server fragments read as sentences', () => {
  assert.equal(
    sentence('the new model flagged 107 of 300 established domains'),
    'The new model flagged 107 of 300 established domains.',
  );
  assert.equal(sentence('Already a sentence.'), 'Already a sentence.');
  assert.equal(sentence('  rejected: why?  '), 'Rejected: why?');
  assert.equal(sentence(''), '');
  assert.equal(sentence(null), '');
});
