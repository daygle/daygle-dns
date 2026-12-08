import { test } from 'node:test';
import assert from 'node:assert/strict';
import { blockGroup, matchedLabel, withoutDomain } from './blockSources.js';

test('withoutDomain drops the quoted domain a reason starts with', () => {
  assert.equal(
    withoutDomain("'ads.example.com' blocked by category policy (category 'ads', group 'Kids')", 'ads.example.com'),
    "Blocked by category policy (category 'ads', group 'Kids')",
  );
  assert.equal(withoutDomain('ads.example.com is on Custom Block', 'ADS.example.com'), 'Is on Custom Block');
  // Text that does not start with the domain is left alone.
  assert.equal(withoutDomain('192.168.1.5 is not in a denied network', 'ads.example.com'), '192.168.1.5 is not in a denied network');
  // A longer name that only starts like the domain is not cut.
  assert.equal(withoutDomain("'ads.example.com.evil' matched", 'ads.example.com'), "'ads.example.com.evil' matched");
});

test('blockGroup reads the real group of AI blocks logged with the placeholder', () => {
  assert.equal(
    blockGroup({ source: 'ai', group: 'ai', reason: "'x.com' blocked by category policy (category 'ads', group 'Glen (DNS)')" }),
    'Glen (DNS)',
  );
  assert.equal(blockGroup({ source: 'ai', group: 'ai', reason: "'x.com' auto-blocked by AI threat detection (category 'malware')" }), null);
  assert.equal(blockGroup({ source: 'group', group: 'Kids', reason: '' }), 'Kids');
  assert.equal(blockGroup(null), null);
});

test('matchedLabel names what matched', () => {
  assert.equal(matchedLabel('ai', 'ads'), 'category Ads');
  assert.equal(matchedLabel('ai', 'real-estate'), 'category Real Estate');
  assert.equal(matchedLabel('blocklist_source', 'OISD'), 'list OISD');
  assert.equal(matchedLabel('plugin', 'x'), 'x');
  assert.equal(matchedLabel('ai', null), '');
});
