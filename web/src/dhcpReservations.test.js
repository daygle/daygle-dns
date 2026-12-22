import assert from 'node:assert/strict';
import test from 'node:test';
import { parseReservations, reservationsText } from './dhcpReservations.js';

const existing = [
  { client: 'AA:BB:CC:DD:EE:01', address: '192.0.2.10', hostname: 'printer', description: 'Hall' },
  { client: 'aa:bb:cc:dd:ee:02', address: '192.0.2.11', hostname: '', description: '' },
];

test('saving a scope keeps the descriptions of its reservations', () => {
  assert.deepEqual(parseReservations(reservationsText(existing), existing), existing);
  const [moved, added] = parseReservations('aa:bb:cc:dd:ee:01 192.0.2.20\n# note\n\nnew, 192.0.2.30, box', existing);
  assert.deepEqual(moved, { client: 'aa:bb:cc:dd:ee:01', address: '192.0.2.20', hostname: '', description: 'Hall' });
  assert.deepEqual(added, { client: 'new', address: '192.0.2.30', hostname: 'box', description: '' });
});

test('a new scope has no reservations to take from', () => {
  assert.equal(reservationsText(undefined), '');
  assert.deepEqual(parseReservations('', undefined), []);
});
