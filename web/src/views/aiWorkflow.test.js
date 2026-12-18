import { test } from 'node:test';
import assert from 'node:assert/strict';
import { latestRequest, canManageAi, activeThreatLabels, correctFinding, explainEligibility, latestExactQuery } from './aiWorkflow.js';

test('latest response wins, even after invalidation or teardown', () => {
  const gate = latestRequest();
  const first = gate.begin();
  const second = gate.begin();
  assert.equal(first(), false);
  assert.equal(second(), true);
  gate.invalidate();
  assert.equal(second(), false);
  const third = gate.begin();
  gate.close();
  assert.equal(third(), false);
  assert.equal(gate.begin()(), false);
});

test('viewer cannot manage; no-sign-in and administrators can', () => {
  assert.equal(canManageAi({role: 'viewer'}), false);
  assert.equal(canManageAi({role: 'admin'}), true);
  assert.equal(canManageAi(null), true);
});

test('active labels include binary detector and preserve explicit empty list', () => {
  assert.deepEqual(activeThreatLabels({active_threat_labels:['binary-threat'], threat_labels:['malware']}), ['binary-threat']);
  assert.deepEqual(activeThreatLabels({active_threat_labels:[], threat_labels:['malware']}), []);
  assert.deepEqual(activeThreatLabels({auto_block_categories:['Malware','scam'], auto_block_removals:['malware']}), ['scam']);
});

test('correction reports partial success only when the second write fails', async () => {
  const calls = [];
  const failure = new Error('relabel failed');
  const result = await correctFinding(async (...args) => {
    calls.push(args);
    if (args[1] === 'category') throw failure;
  }, 'example.com', 'safe', 'news');
  assert.deepEqual(calls.map(c => c[1]), ['not_threat','category']);
  assert.deepEqual(result, {partial:true,error:failure});
  await assert.rejects(correctFinding(async () => {throw failure}, 'example.com', '', 'news'), failure);
  assert.deepEqual(await correctFinding(async () => {}, 'example.com', '', ''), {partial:false});
});

test('eligibility never implies a client DNS outcome', () => {
  assert.equal(explainEligibility({blocked:true}), 'Threat Block Eligible');
  assert.equal(explainEligibility({blocked:false, category_blocking_groups:['Kids']}), 'Category Block Eligible');
  assert.equal(explainEligibility({blocked:false}), 'No Global AI Block Match');
  assert.equal(explainEligibility({}), 'Eligibility Unknown');
});

test('historical outcome matches the exact queried name, not substring matches', () => {
  const exact = {qname:'ExAmPlE.com.',outcome:'recursive'};
  const rows = [{qname:'sub.example.com',outcome:'blocked'}, exact, {qname:'example.com',outcome:'blocked'}];
  assert.equal(latestExactQuery(rows,'example.com'), exact);
  assert.equal(latestExactQuery(rows,'other.example.com'), null);
});
