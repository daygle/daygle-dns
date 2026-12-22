import assert from 'node:assert/strict';
import test from 'node:test';
import { movedItem, newDomains, withChanges, withItem, withoutItem } from './savedLists.js';

const a = { name: 'a', v: 1 };
const b = { name: 'b', v: 1 };
const c = { name: 'c', v: 1 };
const names = (list) => list.map((x) => x.name).join('');

test('a change made elsewhere survives an edit, and the order is kept', () => {
  // The page was opened with [a, b]; c has been put first since.
  assert.deepEqual(withItem([c, a, b], { name: 'a2', v: 2 }, a), [c, { name: 'a2', v: 2 }, b]);
  assert.equal(names(withItem([c, a, b], { name: 'd' })), 'cabd');
  assert.equal(names(withItem([c, a, b], { name: 'd' }, null, 'a')), 'cadb');
  assert.equal(names(withoutItem([c, a, b], 'a')), 'cb');
  assert.equal(names(withoutItem([c, b], 'a')), 'cb');
});

test('an item changed, renamed or deleted elsewhere is not overwritten', () => {
  assert.throws(() => withItem([{ name: 'a', v: 5 }, b], { name: 'a', v: 2 }, a), /changed elsewhere/);
  assert.throws(() => withItem([b], { name: 'a', v: 2 }, a), /no longer in the list/);
  assert.throws(() => movedItem([b], 'a', 1), /no longer in the list/);
});

test('a name in use is refused, for a new item and a renamed one', () => {
  assert.throws(() => withItem([a, b], { name: ' B' }), /already exists/);
  assert.throws(() => withItem([a, b], { name: 'B' }, a), /already exists/);
  assert.equal(names(withItem([a, b], { name: 'A' }, a)), 'Ab');
});

test('an item moves by its name and stays in the list', () => {
  assert.equal(names(movedItem([a, b, c], 'a', 1)), 'bac');
  assert.equal(names(movedItem([a, b, c], 'c', -1)), 'acb');
  assert.equal(names(movedItem([a, b, c], 'a', -1)), 'abc');
  assert.equal(names(movedItem([a, b, c], 'c', 1)), 'abc');
});

test('only the fields a form changed are saved', () => {
  const loaded = { enabled: false, zone: '', scopes: [] };
  const saved = { enabled: true, zone: '', scopes: [a] };
  assert.deepEqual(withChanges(saved, loaded, { enabled: false, zone: 'home.arpa' }), {
    enabled: true, zone: 'home.arpa', scopes: [a],
  });
});

test('domains already listed or given twice are not added', () => {
  assert.deepEqual(newDomains(['A.example.'], ['a.example', 'b.example', 'B.example.', '*.a.example']), [
    'B.example.', '*.a.example',
  ]);
});
