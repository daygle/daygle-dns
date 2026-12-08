import test from 'node:test';
import assert from 'node:assert/strict';
import { detectorCheck, evidenceItems, foundBy, retrainDeclined, sentence, threatVerdict } from './aiLabels.js';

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
  assert.equal(
    detectorCheck('that is over the 3% target (34) but at least a quarter fewer than the detector it replaced (167), so it went live'),
    'That is over the 3% target (34) but at least a quarter fewer than the detector it replaced (167), so it went live.',
  );
  assert.equal(
    detectorCheck('it wrongly flagged 46 of those 1160 ordinary domains, over the 3% target (34) but at least a quarter fewer than the 167 the detector it replaced flagged'),
    'That is over the 3% target (34) but at least a quarter fewer than the detector it replaced (167), so it went live.',
  );
  assert.equal(
    detectorCheck('it had to wrongly flag no more than 34 of those 1160 ordinary domains (3%), whatever the detector it replaced did'),
    `That is within the 3% target (at most 34 of ${(1160).toLocaleString()}).`,
  );
  assert.equal(detectorCheck('something else'), 'Something else.');
});

test('evidence splits into short items with the whole note kept', () => {
  const items = evidenceItems(
    'no threat in the name, listed by Phishing Army as phishing\npage not read: cannot resolve x.example: failed to lookup address information: Name or service not known',
  );
  assert.deepEqual(items.map((i) => i.short), [
    'No threat in the name',
    'Listed by Phishing Army as phishing',
    'Page not read: the name does not resolve',
  ]);
  assert.match(items[2].full, /failed to lookup address/);
  assert.equal(evidenceItems('page not read: TLS handshake failed: bad certificate')[0].short, 'Page not read: TLS handshake failed');
  assert.deepEqual(
    evidenceItems("keyword 'bet'; the model scored 'gambling' 91% although it labelled this 'sports'").map((i) => i.short),
    ['Keyword \'bet\'', "The model scored 'gambling' 91% although it labelled this 'sports'"],
  );
  assert.deepEqual(evidenceItems(''), []);
});

test('threat verdict reads as one line', () => {
  assert.equal(threatVerdict({ category: 'phishing', severity: 'threat', label_role: 'threat' }), 'Judged a Phishing threat');
  assert.equal(threatVerdict({ category: 'phishing', severity: 'disputed', label_role: 'threat' }), 'Judged a Phishing threat, disputed');
});
