import test from 'node:test';
import assert from 'node:assert/strict';
import { foundBy, retrainDeclined, sentence } from './aiLabels.js';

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

test('found by names the model behind a threat', () => {
  assert.equal(foundBy('fasttext-binary+minilm-onnx'), 'Binary Threat Detector');
  assert.equal(foundBy('fasttext-binary+starter'), 'Binary Threat Detector (Starter)');
  assert.equal(foundBy('fasttext+minilm-onnx'), 'Category Model');
  assert.equal(foundBy('heuristic'), 'Category Model');
  assert.equal(foundBy(''), '-');
});

test('retrainDeclined turns a declined retrain into a note', () => {
  const declined = Object.assign(
    new Error('Configuration error: no new independent outcomes since the last threat detector retrain'),
    { status: 400 },
  );
  assert.equal(
    retrainDeclined(declined, 'threat detector'),
    'Not retrained: no new independent outcomes since the last threat detector retrain. The current threat detector stays in use.',
  );
  assert.equal(retrainDeclined(Object.assign(new Error('Internal error'), { status: 500 }), 'model'), null);
  assert.equal(retrainDeclined(Object.assign(new Error('Not found: x'), { status: 400 }), 'model'), null);
  assert.equal(retrainDeclined(new Error('Configuration error: x'), 'model'), null);
});
