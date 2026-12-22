import assert from 'node:assert/strict';
import test from 'node:test';
import { withNamedZone } from './namedZones.js';

const list = [{ name: 'a.example', nss: ['1'] }, { name: 'b.example', nss: ['2'] }];

test('adding a zone that exists is refused, not a replacement', () => {
  assert.equal(withNamedZone(list, { name: 'A.example.', nss: ['9'] }), null);
  assert.deepEqual(withNamedZone(list, { name: 'c.example' }).map((z) => z.name), [
    'a.example', 'b.example', 'c.example',
  ]);
});

test('editing replaces the zone and may rename it, but not onto another', () => {
  assert.deepEqual(withNamedZone(list, { name: 'a.example', nss: ['9'] }, 'a.example.'), [
    list[1], { name: 'a.example', nss: ['9'] },
  ]);
  assert.deepEqual(withNamedZone(list, { name: 'c.example' }, 'a.example').map((z) => z.name), [
    'b.example', 'c.example',
  ]);
  assert.equal(withNamedZone(list, { name: 'b.example' }, 'a.example'), null);
});
