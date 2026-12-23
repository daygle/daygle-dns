import assert from 'node:assert/strict';
import test from 'node:test';
import { asShown, markAsShown, sameNeighbour } from './shownItems.js';

test('an item is as shown until what it is changes', () => {
  const shown = { name: 'a', ttl: 60, position: 1, last_used_at: null, acme: { domains: ['a'], status: 'pending' }, extra: 1 };
  const check = asShown('entry', shown);
  // Being used, moved or renewed is no change, nor is what only one side has.
  check({
    name: 'a', ttl: 60, position: 4, last_used_at: 'now', acme: { domains: ['a'], status: 'valid' }, other: 2,
  });
  asShown('entry', { records: [{ rtype: 'A', content: 'x' }] })({ records: [{ content: 'x', rtype: 'A' }] });
  assert.throws(() => check({ ...shown, ttl: 5 }), /The entry was changed elsewhere in the meantime \(ttl\)\. .*nothing was done/);
  assert.throws(() => check({ ...shown, acme: { domains: ['b'], status: 'pending' } }), /\(acme\)/);
});

test('a decision on a domain is told by its row in any of the lists', () => {
  const none = { action: null, reason: '', created_at: null, category: null };
  const exempt = { ...none, action: 'allow', reason: 'ours', created_at: 't1' };
  const disputed = { ...none, action: 'not_threat', reason: 'no', created_at: 't2' };
  // In the lists of exemptions, threats and categories. The category in a row
  // may be the scanner's own.
  const exemption = markAsShown({ domain: 'a', action: 'allow', reason: 'ours', created_at: 't1' });
  exemption(exempt);
  assert.throws(() => exemption(disputed), /decision on this domain was changed elsewhere/);
  const threat = markAsShown({ category: 'malware', overridden: false, not_threat: false, reason: 'the model' });
  threat(none);
  assert.throws(() => threat(disputed), /\(not threat\)/);
  const labelled = markAsShown({ category: 'news', category_override: 'news', overridden: true, not_threat: false });
  labelled({ ...exempt, category: 'news' });
  assert.throws(() => labelled(exempt), /\(category\)/);
  const verdict = markAsShown({ category: 'news', category_overridden: false, overridden: false });
  verdict(none);
  assert.throws(() => verdict({ ...none, category: 'news' }), /\(category\)/);
  markAsShown(undefined)(disputed);
});

test('an item moves past the neighbour it is shown beside', () => {
  const list = (ids) => [...ids].map((id) => ({ id }));
  const move = (now, id, direction) => () => sameNeighbour(list('abc'), list(now), id, direction);
  move('abc', 'b', 'up')();
  move('abcd', 'b', 'up')(); // one added further on
  assert.throws(move('acb', 'b', 'down'), /order was changed elsewhere.*nothing was moved/);
  assert.throws(move('bac', 'b', 'up'), /order was changed/);
  assert.throws(move('ac', 'b', 'up'), /order was changed/);
});
