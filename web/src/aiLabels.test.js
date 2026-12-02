import test from 'node:test';
import assert from 'node:assert/strict';
import { detectorCheck, foundBy, retrainDeclined, sentence } from './aiLabels.js';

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

test('detectorCheck rewords the detector checks in plain words', () => {
  assert.equal(detectorCheck('97% of training data reproduced'), 'It got 97% of its own training examples right.');
  assert.equal(
    detectorCheck('163 of 1300 held-out threat-feed names detected (live 12)'),
    `It caught 163 of ${(1300).toLocaleString()} threat-feed domains it had never seen (the detector it replaced caught 12).`,
  );
  assert.equal(
    detectorCheck('3 of 800 established domains flagged (live 5)'),
    'It wrongly flagged 3 of 800 ordinary domains it had never seen (the detector it replaced flagged 5).',
  );
  assert.equal(detectorCheck('something else'), 'Something else.');
});
