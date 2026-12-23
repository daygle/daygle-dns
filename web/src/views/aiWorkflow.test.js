import { test } from 'node:test';
import assert from 'node:assert/strict';
import { latestRequest, canManageAi, activeThreatLabels, changedThreatLabels, binaryPreference, correctFinding, relabelled, explainEligibility, latestExactQuery } from './aiWorkflow.js';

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
  // The second goes only on top of the first.
  calls[1][2].check({action:'not_threat'});
  assert.throws(() => calls[1][2].check({action:'allow'}), /changed elsewhere/);
  assert.deepEqual(result, {partial:true,error:failure});
  await assert.rejects(correctFinding(async () => {throw failure}, 'example.com', '', 'news'), failure);
  assert.deepEqual(await correctFinding(async () => {}, 'example.com', '', ''), {partial:false});
});

test('evidence given the other label is told, however its name is typed', () => {
  const saved = [{domain:'a.test',threat:true},{domain:'b.test',threat:false},{domain:'xn--bcher-kva.example',threat:true}];
  assert.deepEqual(relabelled(saved, [' A.Test. ','b.test','new.test','Bücher.example'], false), ['a.test','xn--bcher-kva.example']);
  assert.deepEqual(relabelled(saved, ['a.test','b.test'], true), ['b.test']);
  assert.deepEqual(relabelled(saved, ['not a name'], true), []);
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

test('binary preferences follow the running backend independently of saved labels', () => {
  for (const active of [true, false]) {
    for (const listed of [true, false]) {
      for (const removed of [true, false]) {
        const pref = binaryPreference({
          binary_detector_active: active,
          binary_threat_detector: !active,
          auto_block_categories: listed ? ['Binary-Threat'] : [],
          auto_block_removals: removed ? ['BINARY-THREAT'] : [],
        });
        assert.equal(pref.active, active);
        assert.equal(pref.allowed, !removed);
      }
    }
  }
});

test('starter limitations and authority restrictions are independent', () => {
  const status = {binary_detector_active:true, binary_backend_can_block:false};
  assert.equal(binaryPreference(status).starter, true);
  for (const model of ['monitor','propose','enforce']) {
    const authority = {enabled:true, model_stage:'enforce', effective_stages:{model}};
    assert.equal(binaryPreference({...status, authority}).restricted, model !== 'enforce');
    authority.enabled = false;
    assert.equal(binaryPreference({...status, authority}).restricted, false);
  }
});

test('saving threat labels applies only what was ticked and unticked', () => {
  const loaded = ['malware', 'phishing', 'scam', 'gambling', 'binary-threat'];
  // Elsewhere: phishing turned off, dating added. Here: scam and gambling
  // off, News on.
  const saved = {
    auto_block_categories: ['Malware', 'scam', 'gambling', 'dating'],
    auto_block_removals: ['Phishing', 'news'],
  };
  assert.deepEqual(changedThreatLabels(saved, loaded, ['malware', 'phishing', 'binary-threat', 'News']), {
    auto_block_categories: ['malware', 'dating', 'news'],
    auto_block_removals: ['phishing', 'scam', 'gambling'],
  });
  // Turning the implicit binary label off and on again.
  const off = changedThreatLabels(saved, ['binary-threat'], []);
  assert.ok(off.auto_block_removals.includes('binary-threat'));
  assert.ok(!changedThreatLabels(off, [], ['binary-threat']).auto_block_removals.includes('binary-threat'));
});
