// Exercises the production console against deterministic API responses.
// Run npm run build, then npm run test:browser. Install Chromium with
// npx playwright install chromium (or set CHROMIUM_PATH to a local binary).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';

const dist = resolve('dist');
const server = createServer(async (req, res) => {
  try {
    const path = resolve(dist, '.' + new URL(req.url, 'http://localhost').pathname.replace(/\/$/, '/index.html'));
    if (!path.startsWith(dist + '/')) throw new Error('Invalid path');
    const body = await readFile(path);
    res.setHeader('Content-Type', ({'.js':'text/javascript','.css':'text/css','.html':'text/html','.svg':'image/svg+xml'})[extname(path)] || 'application/octet-stream');
    res.end(body);
  } catch { res.writeHead(404).end(); }
});
let browser, base;
before(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = 'http://127.0.0.1:' + server.address().port;
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined, args: ['--no-sandbox'] });
});
after(async () => {
  await browser?.close();
  server.close();
});

const domain = 'suspect.example.com';
const row = {domain, category:'phishing', backend:'fasttext-binary', severity:'threat', decision:'block', blocked:true, confidence:.97, threat_score:.95, observations:7, signals:[{signal:'model',direction:'threat',value:.95,detail:'Model score'}], reason:'model finding', evidence:'Model flagged the domain'};
const status = {enabled:true,mode:'enforce',workers:2,backend:'fasttext',threat_backend:'fasttext-binary',block_threshold:.9,confidence_floor:.5,scan_interval_secs:300,expire_check_secs:300,category_ttl_secs:86400,threat_ttl_secs:86400,active_threat_labels:['phishing','binary-threat'],backend_categories:['news','phishing','binary-threat'],threat_counts:{phishing:1},snapshot_len:1,authority:{enabled:true,effective_stages:{feed:'enforce',model:'propose'},feed_stage:'enforce',model_stage:'enforce'}};
const explain = {domain,blocked:true,mode:'enforce',block_threshold:.9,gate_score:.96,threat:{...row,over_threshold:true},reasons:['Current snapshot contains this name.'],signals:row.signals,category_blocking_groups:['Kids']};
// The console signed in as `role`. `overrides.routes` answers a path in place
// of the fixture: `(method, body, headers, url) => data`, or a promise of it.
async function open(role = 'admin', width = 1280, overrides = {}) {
  const live = {...status, ...overrides};
  const acme = {email:'old@example.com', directory:'', agree_terms:false, ca_certificate:'', renew_days:30,
    cloudflare_api_token:'', ...overrides.acme};
  const haSettings = {
    sync_models:false, ai_failover_delay_secs:0, role: overrides.haRole || 'primary', enabled: true, sync_interval_secs: 60,
    sync_ai: {enabled:true, threats:true, labels:true, exemptions:true},
    ...overrides.haSettings,
  };
  const haStatus = () => ({
    role:haSettings.role, enabled:true, warnings:[], peer:{}, synced_ai:{threats:2, labels:5, exemptions:1},
    sync:{last_contact:Math.floor(Date.now()/1000)}, node_name:'dns1',
    ai_source:{selection:haSettings.sync_ai, backend:'fasttext-binary', enforce:true},
  });
  const page = await browser.newPage({ viewport:{width,height:900} });
  page.setDefaultTimeout(10000);
  const errors = [];
  const writes = [];
  const queries = [];
  const requests = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.addInitScript(role => localStorage.setItem('daygle_user', JSON.stringify({username:'operator',role})), role);
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url());
    const path = url.pathname.slice(4);
    const method = route.request().method();
    requests.push({path,method});
    let data = null;
    let code = 200;
    // Someone else saves just before this save arrives.
    if (method === 'PUT' && overrides.before?.length) {
      overrides.before.shift()({haSettings, acme, live});
      await route.fulfill({status:412, json:{error:'the settings were changed since they were read'}});
      return;
    }
    if (method !== 'GET') writes.push({path,method,body:route.request().postDataJSON()});
    const custom = overrides.routes?.[path];
    if (custom) {
      data = await custom(method, method === 'GET' ? null : route.request().postDataJSON(), route.request().headers(), url);
      if (data?.refused) { code = data.refused; data = {error:data.error, login:data.login}; }
    }
    else switch (path) {
      case '/auth/me': data = {username:'operator',role}; break;
      case '/ha/status': data = haStatus(); break;
      case '/ha':
        if (method === 'PUT') Object.assign(haSettings, route.request().postDataJSON());
        data = {settings:haSettings, status:haStatus()}; break;
      case '/ai/status': data = live; break;
      case '/ai/llm': if (overrides.llm) data = overrides.llm; else code = 404; break;
      case '/config':
        if (method === 'PUT') Object.assign(live, route.request().postDataJSON().ai);
        data = {ai:{...live, autonomy:true,max_domains_per_scan:500,threshold_fpr_target:.01,authority:{}}}; break;
      case '/ai/threats':
        if (url.searchParams.get('q') === 'slow') await new Promise(r => setTimeout(r, 700));
        data = {entries:url.searchParams.get('q') === 'slow' ? [{...row, domain:'stale.example.com'}] : [row],total:1,page:1}; break;
      case '/certificates':
        data = writes.filter(w => w.path === '/certificates/acme')
          .map(w => ({name:w.body.name, names:w.body.domains, acme:{status:'pending', domains:w.body.domains}})); break;
      case '/certificates/acme': data = {}; break;
      case '/acme':
        if (method === 'PUT') Object.assign(acme, route.request().postDataJSON());
        data = {settings:acme, directory_url:acme.directory || 'https://le.example/dir',
          lets_encrypt:'https://le.example/dir', lets_encrypt_staging:'https://staging.example/dir'}; break;
      case '/ai/verdicts': data = {entries:[],total:0,page:1}; break;
      case '/ai/explain': data = explain; break;
      case '/ai/overrides': data = []; break;
      case '/ai/threshold': data = {block_threshold:.9,model:'test-model',fpr_target:.01,trials:[],readiness:{ready:true}}; break;
      case '/ai/calibration': data = {candidates:[],live_model:'test-model',calibration_active:false}; break;
      case `/ai/overrides/${domain}`: data = {domain,
        action:writes.filter(w => w.path === '/ai/override').at(-1)?.body.action || null, reason:'', created_at:null, category:null}; break;
      case '/ai/override':
        if (route.request().postDataJSON().action === 'category') {code=500;data={error:'relabel rejected'};}
        else data={};
        break;
      case '/querylogs': queries.push(url.searchParams.get('qname')); data={entries:[{id:1,qname:domain,ts:'2026-12-17T23:00:00Z',client:'192.168.1.15',qtype:'A',protocol:'udp',outcome:'recursive',rcode:'NOERROR',elapsed_us:1500}],total:1}; break;
      case '/blocking/groups': data=[]; break;
      default: code=404; data={error:'not available in fixture'};
    }
    await route.fulfill({status:code,json:data});
  });
  await page.goto(base);
  if (width < 900) await page.getByRole('button',{name:'Menu'}).click();
  if (!overrides.signedOut) await page.getByRole('button',{name: role === 'viewer' ? 'Logs' : 'AI',exact:true}).waitFor();
  return {page,live,acme,haSettings,errors,writes,queries,requests};
}

test('desktop decision, nested engineering tabs, keyboard and historical DNS outcome', async () => {
  const {page,errors,queries} = await open();
  try {
    await page.getByRole('button',{name:'AI',exact:true}).click();
    const overview=page.getByRole('tab',{name:'Overview'});
    await overview.focus();
    await overview.press('ArrowRight');
    assert.equal(await page.getByRole('tab',{name:'Classifications'}).evaluate(el=>el===document.activeElement),true);
    await page.getByRole('button',{name:'Threshold trials',exact:true}).click();
    await page.getByRole('heading',{name:'Threshold Trials'}).waitFor();
    await page.getByRole('tab',{name:'Primary Models'}).waitFor();
    await page.getByRole('tab',{name:'Threats'}).click();
    await page.getByRole('button',{name:domain,exact:true}).click();
    await page.getByText('Actual DNS outcome (latest matching query)',{exact:true}).waitFor();
    assert.match(await page.locator('.decision-grid').innerText(),/96% \/ 90% threshold/);
    assert.match(await page.locator('.decision-grid').innerText(),/Model: Propose/);
    await page.locator('.decision-grid').getByText('Recursive',{exact:true}).waitFor();
    await page.getByRole('button',{name:'View Query Log'}).click();
    await page.getByRole('tab',{name:'Query Log'}).waitFor();
    await page.waitForFunction(() => document.body.innerText.includes('Query Log'));
    await new Promise(r=>setTimeout(r,150));
    assert.ok(queries.filter(q=>q===domain).length >= 2);
    assert.deepEqual(errors,[]);
  } finally {await page.close();}
});

test('correction partial save is retained, stale table results are ignored, destructive cancel is safe', async () => {
  const {page,errors,writes} = await open();
  try {
    await page.getByRole('button',{name:'AI',exact:true}).click();
    await page.getByRole('tab',{name:'Threats'}).click();
    await page.getByRole('button',{name:domain,exact:true}).waitFor();
    const search=page.getByRole('searchbox',{name:'Search domains',exact:true});
    await search.fill('slow'); await new Promise(r=>setTimeout(r,350));
    await search.fill('new'); await new Promise(r=>setTimeout(r,950));
    assert.equal(await page.getByText('stale.example.com',{exact:true}).count(),0);
    await page.getByRole('checkbox',{name:'Phishing',exact:true}).uncheck();
    page.once('dialog',d=>d.dismiss());
    await page.getByRole('button',{name:'Save Labels'}).click();
    assert.equal(writes.length,0);
    await page.getByRole('button',{name:/Mislabelled: not a threat/}).click();
    const dialog=page.getByRole('dialog');
    await dialog.getByLabel('Reason',{exact:true}).selectOption('Misclassified');
    await dialog.getByLabel('Relabel As (optional)').selectOption('news');
    await dialog.getByRole('button',{name:'Mark Not a Threat'}).click();
    await page.getByRole('alert').filter({hasText:'was marked not a threat, but the category change failed'}).waitFor();
    assert.deepEqual(writes.map(x=>x.body.action),['not_threat','category']);
    assert.deepEqual(errors,[]);
  } finally {await page.close();}
});

test('mobile widths fit the viewport, and viewer cannot access AI admin screen', async () => {
  for (const width of [390,320]) {
    const {page,errors} = await open('admin',width);
    try {
      await page.getByRole('button',{name:'AI',exact:true}).click();
      await page.getByRole('tab',{name:'Threats'}).click();
      await page.getByRole('button',{name:domain,exact:true}).click();
      await page.getByText('Actual DNS outcome (latest matching query)',{exact:true}).waitFor();
      await page.evaluate(() => scrollTo(0,0));
      if (process.env.AI_SCREENSHOT_DIR) await page.screenshot({path:resolve(process.env.AI_SCREENSHOT_DIR,'daygle-ai-'+width+'.png'),fullPage:true});
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth+1),'page overflows at '+width);
      assert.deepEqual(errors,[]);
    } finally {await page.close();}
  }
  const {page} = await open('viewer');
  try {assert.equal(await page.getByRole('button',{name:'AI',exact:true}).count(),0);}
  finally {await page.close();}
});

test('AI Settings loads once, preserves edits and handles navigation and explicit reload', async () => {
  const {page,errors,requests} = await open();
  const countConfig = () => requests.filter(r => r.path === '/config' && r.method === 'GET').length;
  try {
    await page.getByRole('button',{name:'AI',exact:true}).click();
    await page.getByRole('tab',{name:'Overview'}).waitFor();
    await page.getByRole('button',{name:'Threshold trials',exact:true}).waitFor();
    const before = countConfig();
    await page.getByRole('tab',{name:'Settings'}).click();
    const threshold = page.getByRole('spinbutton',{name:'Block Threshold (%)',exact:true});
    await threshold.waitFor();
    await page.waitForFunction(() => !document.querySelector('fieldset.settings-form')?.disabled);
    await new Promise(r => setTimeout(r, 300));
    assert.equal(countConfig(), before + 1, 'settings must not reload when loading becomes false');
    await threshold.fill('92');
    await new Promise(r => setTimeout(r, 300));
    assert.equal(await threshold.inputValue(), '92');
    assert.equal(countConfig(), before + 1);
    assert.equal(await page.getByRole('button',{name:'Save Changes'}).isEnabled(), true);

    page.once('dialog', d => d.dismiss());
    await page.getByRole('tab',{name:'Overview'}).click();
    assert.equal(await page.getByRole('tab',{name:'Settings'}).getAttribute('aria-selected'), 'true');
    assert.equal(await threshold.inputValue(), '92');

    page.once('dialog', d => d.accept());
    await page.getByRole('button',{name:'Discard Changes',exact:true}).click();
    await page.getByRole('button',{name:'Reload',exact:true}).waitFor();
    await page.waitForFunction(() => !document.querySelector('fieldset.settings-form')?.disabled);
    await new Promise(r => setTimeout(r, 300));
    assert.equal(countConfig(), before + 2, 'explicit reload should fetch configuration once');
    assert.equal(await threshold.inputValue(), '90');
    await page.getByRole('tab',{name:'Overview'}).click();
    assert.equal(await page.getByRole('tab',{name:'Overview'}).getAttribute('aria-selected'), 'true');
    assert.deepEqual(errors,[]);
  } finally {await page.close();}
});

test('binary blocking respects effective authority and persists opt-out and restoration', async () => {
  const {page, writes, errors} = await open();
  try {
    await page.getByRole('button',{name:'AI',exact:true}).click();
    await page.getByRole('tab',{name:'Threats'}).click();
    const box = page.getByRole('checkbox',{name:'Allow Binary Threat Blocking'});
    const save = page.getByRole('button',{name:'Save Labels'});
    await page.getByText(/authority currently prevents model-only/).waitFor();
    assert.equal(await box.isChecked(), true);
    await box.uncheck();
    await save.click();
    await page.getByText(/Threat labels saved and applied/).waitFor();
    assert.deepEqual(writes[0].body.ai.auto_block_removals, ['binary-threat']);
    assert.equal(await box.isChecked(), false);
    await box.check();
    await save.click();
    await page.getByText(/Threat labels saved and applied/).waitFor();
    assert.deepEqual(writes[1].body.ai.auto_block_removals, []);
    assert.equal(await box.isChecked(), true);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

for (const allowed of [true, false]) {
  test('inactive detector preserves binary preference on unrelated save, allowed=' + allowed, async () => {
    const removals = allowed ? [] : ['binary-threat'];
    const {page, writes, errors} = await open('admin', 1280, {
      binary_detector_active:false, threat_backend:'fasttext',
      active_threat_labels:['phishing'], auto_block_removals:removals,
    });
    try {
      await page.getByRole('button',{name:'AI',exact:true}).click();
      await page.getByRole('tab',{name:'Threats'}).click();
      const box = page.getByRole('checkbox',{name:'Allow Binary Threat Blocking'});
      assert.equal(await box.isDisabled(), true);
      assert.equal(await box.isChecked(), allowed);
      await page.getByRole('checkbox',{name:'News',exact:true}).check();
      await page.getByRole('button',{name:'Save Labels'}).click();
      await page.getByText(/Threat labels saved and applied/).waitFor();
      assert.deepEqual(writes[0].body.ai.auto_block_removals, removals);
      assert.deepEqual(writes[0].body.ai.auto_block_categories, ['phishing','news']);
      assert.deepEqual(errors, []);
    } finally { await page.close(); }
  });
}


test('threat labels saved elsewhere survive a save here', async () => {
  // As the settings API gives them: no active_threat_labels.
  const {page, live, writes, errors} = await open('admin', 1280, {active_threat_labels:undefined,
    auto_block_categories:['phishing','scam'], auto_block_removals:[]});
  try {
    await page.getByRole('button',{name:'AI',exact:true}).click();
    await page.getByRole('tab',{name:'Threats'}).click();
    await page.getByRole('checkbox',{name:'News',exact:true}).check();
    Object.assign(live, {auto_block_categories:['phishing','gambling'], auto_block_removals:['scam']});
    await page.getByRole('button',{name:'Save Labels'}).click();
    await page.getByText(/Threat labels saved and applied/).waitFor();
    assert.deepEqual(writes[0].body.ai, {
      auto_block_categories:['phishing','gambling','news'], auto_block_removals:['scam'],
    });
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('the language model form sends only its changes and follows the rest', async () => {
  // A download in progress keeps the page refreshing.
  const llm = {enabled:false, url:'http://127.0.0.1:11434', model:'one', candidates_per_scan:6, timeout_secs:60,
    release_after_scan:true, reachable:true, version:'1', models:[], model_present:true, service:{}, pull:{done:false, model:'one'}};
  const {page, writes, errors} = await open('admin', 1280, {llm});
  try {
    await page.getByRole('button',{name:'AI',exact:true}).click();
    await page.getByRole('tab',{name:'Engineering',exact:true}).click();
    await page.getByRole('tab',{name:'Ollama (Optional)'}).click();
    const pages = page.getByLabel('Pages Per Scan');
    const limit = page.getByLabel('Answer Time Limit (Seconds)');
    const save = page.getByRole('button',{name:'Save',exact:true});
    await pages.waitFor();
    llm.timeout_secs = 90;
    await page.waitForFunction(() => [...document.querySelectorAll('input[type=number]')].some(i => i.value === '90'));
    assert.equal(await save.isDisabled(), true, 'a change made elsewhere is not an unsaved edit');
    await pages.fill('9');
    llm.timeout_secs = 120;
    await page.waitForFunction(() => [...document.querySelectorAll('input[type=number]')].some(i => i.value === '120'));
    assert.equal(await pages.inputValue(), '9');
    await save.click();
    await page.getByText('Language model settings saved.').waitFor();
    assert.deepEqual(writes[0].body, {ai:{llm_candidates_per_scan:9}});
    await limit.fill('120');
    await page.getByLabel('Model',{exact:true}).fill('two');
    await save.click();
    while (writes.length < 2) await new Promise(r => setTimeout(r, 20));
    assert.deepEqual(writes[1].body.ai.llm_model, 'two');
    assert.deepEqual(writes[1].body.ai.llm_url, 'http://127.0.0.1:11434');
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('each part of High Availability saves only its own changes', async () => {
  const {page, haSettings, writes, errors} = await open('admin', 1280, {haSettings:{
    node_name:'dns1', interface:'eth0', virtual_address:'192.0.2.5/24', virtual_router_id:51, peer_address:'192.0.2.7',
    preempt_delay_secs:60, vrrp_password:'[redacted]', peer_url:'https://old.example', witness_address:'', witness_secret:'',
  }});
  try {
    await page.getByRole('button', {name:'High Availability', exact:true}).first().click();
    await page.getByRole('tab', {name:'Floating Address'}).click();
    await page.getByLabel('Node Name').fill('mine');
    await page.getByRole('tab', {name:'AI Sync'}).click();
    // Changed elsewhere since the page was opened.
    Object.assign(haSettings, {peer_address:'192.0.2.8', sync_models:true,
      sync_ai:{...haSettings.sync_ai, labels:false}});
    const save = page.getByRole('button', {name:'Save AI Sync'});
    page.once('dialog', d => d.accept());
    await page.getByRole('checkbox', {name:/Operator exemptions/}).uncheck();
    await save.click();
    await page.getByText(/AI sync settings saved/).waitFor();
    assert.deepEqual(writes[0].body.sync_ai, {enabled:true, threats:true, labels:false, exemptions:false});
    assert.equal(writes[0].body.sync_models, true);
    assert.equal(writes[0].body.node_name, 'dns1');
    assert.equal(writes[0].body.peer_address, '192.0.2.8');
    assert.equal(await save.isDisabled(), true);
    assert.equal(await page.getByRole('checkbox', {name:/Category labels/}).isChecked(), false);
    // The edit on the other tab is still there, next to what changed.
    await page.getByRole('tab', {name:'Floating Address'}).click();
    assert.equal(await page.getByLabel('Node Name').inputValue(), 'mine');
    assert.equal(await page.getByLabel(/^Peer Address/).inputValue(), '192.0.2.8');
    Object.assign(haSettings, {virtual_router_id:60, sync_models:false});
    await page.getByRole('button', {name:'Save', exact:true}).click();
    await page.getByText(/keepalived is being configured/).waitFor();
    const {node_name, virtual_router_id, sync_models, vrrp_password} = writes[1].body;
    assert.deepEqual([node_name, virtual_router_id, sync_models, vrrp_password], ['mine', 60, false, '[redacted]']);
    assert.equal(await page.getByLabel('Virtual Router ID').inputValue(), '60');
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('a save someone else got ahead of is repeated on top of theirs', async () => {
  const before = [
    ({haSettings}) => { haSettings.ai_failover_delay_secs = 30; },
    ({haSettings}) => { haSettings.sync_ai = {...haSettings.sync_ai, labels:false}; },
  ];
  const {page, writes, requests, errors} = await open('admin', 1280, {before});
  try {
    await page.getByRole('button', {name:'High Availability', exact:true}).first().click();
    await page.getByRole('tab', {name:'AI Sync'}).click();
    page.once('dialog', d => d.accept());
    await page.getByRole('checkbox', {name:/Operator exemptions/}).uncheck();
    await page.getByRole('button', {name:'Save AI Sync'}).click();
    await page.getByText(/AI sync settings saved/).waitFor();
    assert.equal(requests.filter(r => r.method === 'PUT').length, 3);
    assert.equal(writes.length, 1);
    assert.equal(writes[0].body.ai_failover_delay_secs, 30);
    assert.deepEqual(writes[0].body.sync_ai, {enabled:true, threats:true, labels:false, exemptions:false});
    assert.equal(await page.getByRole('checkbox', {name:/Category labels/}).isChecked(), false);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});
test('a setting both sides changed is pointed out before it is saved', async () => {
  const {page, acme, haSettings, writes, errors} = await open('admin', 1280, {haSettings:{node_name:'dns1', virtual_router_id:51}});
  try {
    await page.getByRole('button', {name:'High Availability', exact:true}).first().click();
    await page.getByRole('tab', {name:'Floating Address'}).click();
    await page.getByLabel('Node Name').fill('mine');
    Object.assign(haSettings, {node_name:'theirs', virtual_router_id:60});
    const save = page.getByRole('button', {name:'Save', exact:true});
    await save.click();
    await page.getByText(/Changed elsewhere too since you opened this page: node name\./).waitFor();
    assert.equal(writes.length, 0);
    assert.equal(await page.getByLabel('Node Name').inputValue(), 'mine');
    assert.equal(await page.getByLabel('Virtual Router ID').inputValue(), '60');
    await save.click();
    await page.getByText(/keepalived is being configured/).waitFor();
    assert.deepEqual([writes[0].body.node_name, writes[0].body.virtual_router_id], ['mine', 60]);

    await page.getByRole('button', {name:'Certificates', exact:true}).click();
    await page.getByRole('button', {name:"Let's Encrypt Settings"}).click();
    await page.getByLabel('Renew Days Before Expiry').fill('20');
    Object.assign(acme, {renew_days:10, email:'new@example.com'});
    const saveAcme = page.getByRole('dialog').getByRole('button', {name:/^Save/});
    await saveAcme.click();
    await page.getByText(/Changed elsewhere too since you opened this page: renew days\./).waitFor();
    assert.equal(writes.length, 1);
    await saveAcme.click();
    await page.getByText("Let's Encrypt settings saved.").waitFor();
    assert.deepEqual([writes[1].body.renew_days, writes[1].body.email], [20, 'new@example.com']);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});
test('a DNS record keeps what was changed elsewhere, and says when both changed it', async () => {
  const zone = {id:'z1', name:'home.test', kind:'primary', enabled:true};
  const record = {id:'r1', zone_id:'z1', name:'www.home.test', rtype:'A', content:'192.0.2.1', ttl:60, priority:0,
    disabled:false, last_modified_at:'2026-12-22T12:00:00Z', last_used_at:null, weight:0, health_check:null};
  const base = '/zones/z1/records/r1';
  const set = (fields) => (method, body) => { if (method !== 'GET') Object.assign(record, fields(body)); return record; };
  const {page, writes, errors} = await open('admin', 1280, {routes:{
    '/zones': () => [zone],
    '/zones/z1/records': () => [record],
    '/health-checks': () => record.health_check ? [{zone_id:'z1', healthy:true, ...record.health_check}] : [],
    '/record-weights': () => ({r1:record.weight}),
    [base]: set(({name, rtype, content, ttl, priority}) => ({name:`${name}.home.test`, rtype, content, ttl, priority})),
    [`${base}/disabled`]: set(({disabled}) => ({disabled})),
    [`${base}/weight`]: set(({weight}) => ({weight})),
    [`${base}/health`]: set((check) => ({health_check:check && {record_id:'r1', ...check}})),
  }});
  try {
    await page.getByRole('button', {name:'Zones', exact:true}).click();
    await page.getByRole('button', {name:'Records', exact:true}).last().click();
    const dialog = page.getByRole('dialog');
    const edit = () => page.getByRole('button', {name:/^Edit/}).last().click();
    const save = dialog.getByRole('button', {name:'Save Record'});
    await edit();
    Object.assign(record, {content:'192.0.2.9', weight:5});
    await dialog.getByLabel(/^TTL/).fill('300');
    await save.click();
    await page.getByText(/A record saved and applied live/).waitFor();
    assert.deepEqual(writes.map(w => [w.path, w.body]),
      [[base, {name:'www', rtype:'A', content:'192.0.2.9', ttl:300, priority:0}]]);
    assert.equal(record.weight, 5);

    writes.length = 0;
    await edit();
    record.content = '192.0.2.10';
    const value = dialog.getByLabel(/^Value/);
    await value.fill('192.0.2.20');
    await save.click();
    await dialog.getByText(/Changed elsewhere too since you opened this page: content\./).waitFor();
    assert.equal(writes.length, 0);
    assert.equal(await value.inputValue(), '192.0.2.20');
    await save.click();
    await page.getByText(/A record saved and applied live/).waitFor();
    assert.equal(record.content, '192.0.2.20');

    writes.length = 0;
    await page.getByRole('button', {name:/Health/}).last().click();
    record.health_check = {record_id:'r1', kind:'tcp', port:22, path:'', host:'', interval_secs:30};
    const saveHealth = dialog.getByRole('button', {name:/^Save/});
    await saveHealth.click();
    await dialog.getByText(/The health check was changed elsewhere/).waitFor();
    assert.equal(writes.length, 0);
    await saveHealth.click();
    await page.getByText(/Health check saved/).waitFor();
    assert.equal(record.health_check.port, 443);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});
test('a console account keeps what was changed elsewhere, and says when both changed it', async () => {
  const other = {username:'other', password_hash:'[redacted]', role:'admin', enabled:true, first_name:'', last_name:'',
    email:'old@example.com', created_at:'2026-12-01T00:00:00Z', two_factor:false, last_login_at:null, preferences:{}};
  const operator = {...other, username:'operator'};
  const {page, writes, errors} = await open('admin', 1280, {routes:{
    '/users': () => [operator, other],
    '/users/other': (method, body) => (method === 'PATCH' ? Object.assign(other, body) : other),
  }});
  try {
    await page.getByRole('button', {name:'Users', exact:true}).click();
    await page.locator('tr', {hasText:'other'}).getByRole('button', {name:/Edit/}).click();
    const dialog = page.getByRole('dialog');
    const save = dialog.getByRole('button', {name:/^Save/});
    Object.assign(other, {email:'theirs@example.com', role:'viewer'});
    await dialog.getByLabel('Email').fill('mine@example.com');
    await dialog.getByLabel('First Name').fill('Sam');
    await save.click();
    await dialog.getByText(/Changed elsewhere too since you opened this page: email\./).waitFor();
    assert.equal(writes.length, 0);
    assert.equal(await dialog.getByRole('combobox').inputValue(), 'viewer');
    await save.click();
    await page.getByText(/Account 'other' updated/).waitFor();
    assert.deepEqual(writes[0].body, {first_name:'Sam', email:'mine@example.com'});
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});
// The saves in `writes` that go to `path`.
const savesTo = (writes, path) => writes.filter(w => w.path === path).map(w => w.body);

test('a zone keeps what was changed elsewhere, and sends only what was changed', async () => {
  const zone = {id:'z', name:'example.com', zone_type:'primary', enabled:true, serial:5, primary_ns:'ns1.example.com.',
    admin_mailbox:'hostmaster.example.com.', refresh:100, retry:200, expire:300, minimum:60, last_modified_at:'2026-12-17T23:00:00Z'};
  let aliases = [{name:'one.test', zone_id:'z'}];
  const save = change => (method, body) => { if (method === 'PUT') change(body); return zone; };
  const {page, writes, errors} = await open('admin', 1280, {routes:{
    '/zones':() => [{...zone}], '/zone-aliases':() => aliases, '/zones/z':() => ({...zone, aliases}),
    '/zones/z/soa':save(({bump_serial, ...soa}) => Object.assign(zone, soa, {serial:zone.serial + (bump_serial ? 1 : 0)})),
    '/zones/z/enabled':save(({enabled}) => { zone.enabled = enabled; }),
    '/zones/z/aliases':save(body => { aliases = body.aliases.map(name => ({name, zone_id:'z'})); }),
  }});
  try {
    await page.getByRole('button',{name:'Zones',exact:true}).first().click();
    const edit = () => page.locator('tr',{hasText:'example.com'}).getByRole('button',{name:/^Edit/}).click();
    const dialog = page.getByRole('dialog');
    const save = dialog.getByRole('button',{name:/^Save/});
    await edit();
    await dialog.getByLabel(/^Refresh/).fill('111');
    await dialog.getByLabel(/Increment Serial/).uncheck();
    await dialog.getByLabel(/Also Serve/).fill('one.test\nmine.test');
    Object.assign(zone, {retry:222, enabled:false, serial:9});
    aliases = [{name:'one.test'}, {name:'theirs.test'}];
    await save.click();
    await dialog.waitFor({state:'detached'});
    const [soa] = savesTo(writes, '/zones/z/soa');
    assert.deepEqual([soa.refresh, soa.retry, soa.serial], [111, 222, undefined]);
    assert.deepEqual(savesTo(writes, '/zones/z/aliases'), [{aliases:['one.test', 'theirs.test', 'mine.test']}]);
    assert.deepEqual(savesTo(writes, '/zones/z/enabled'), []);

    // The same setting changed on both sides is pointed out first.
    await edit();
    await dialog.getByLabel(/^Expire/).fill('333');
    zone.expire = 444;
    await save.click();
    await dialog.getByText(/Changed elsewhere too since you opened this page: expire\./).waitFor();
    assert.equal(savesTo(writes, '/zones/z/soa').length, 1);
    await save.click();
    await dialog.waitFor({state:'detached'});
    assert.equal(savesTo(writes, '/zones/z/soa')[1].expire, 333);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('a filtering group keeps what was changed elsewhere, and a new one replaces none', async () => {
  let group = {id:'g', name:'Kids', enabled:true, clients:['10.0.0.1','10.0.0.2'], allow:['ok.test'], block:[], allow_regex:[],
    block_regex:[], blocklists:[], response:{kind:'nx_domain'}, ai_mode:null, schedule:[], sections:{rules:'add'}, position:0};
  const {page, errors} = await open('admin', 1280, {routes:{
    '/policy/blocking':(method, body, headers) => {
      if (method !== 'POST') return [group];
      if (headers['if-none-match'] === '*') return {refused:412, error:"a filtering group named 'mine' already exists"};
      return (group = {...group, ...body});
    },
    '/policy/blocking/g':() => group,
  }});
  try {
    await page.getByRole('button',{name:'Clients',exact:true}).first().click();
    await page.getByText('Filtering Groups',{exact:true}).first().click();
    const row = page.locator('tr',{hasText:'10.0.0.1'});
    const dialog = page.getByRole('dialog');
    const save = dialog.getByRole('button',{name:/^(Save|Add) Group$/});
    await row.getByRole('button',{name:/^Edit/}).click();
    await dialog.getByLabel(/^Name/).fill('Children');
    group = {...group, allow:['ok.test','theirs.test']};
    await save.click();
    await dialog.waitFor({state:'detached'});
    assert.deepEqual([group.name, group.allow], ['Children', ['ok.test','theirs.test']]);

    await row.getByRole('button',{name:/^Edit/}).click();
    await dialog.getByLabel(/^Name/).fill('Mine');
    group = {...group, name:'Theirs'};
    await save.click();
    await dialog.getByText(/Changed elsewhere too since you opened this page: name\./).waitFor();
    await save.click();
    await dialog.waitFor({state:'detached'});
    assert.equal(group.name, 'Mine');

    // The server is asked not to overwrite another group of that name.
    await page.getByRole('button',{name:/^Add .*Group/}).click();
    await dialog.getByLabel(/^Name/).fill('mine');
    await save.click();
    await dialog.getByText(/A filtering group named 'mine' already exists/).waitFor();
    assert.equal(group.name, 'Mine');
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('an item changed or moved elsewhere is shown again before it is deleted or moved', async () => {
  const group = (id, name) => ({id, name, enabled:true, clients:[], allow:[], block:[], allow_regex:[], block_regex:[],
    blocklists:[], response:{kind:'nx_domain'}, ai_mode:null, schedule:[], sections:null, position:0});
  let groups = [group('a','Kids'), group('b','Guests'), group('c','Office')];
  const routes = {
    '/policy/blocking':() => groups,
    '/policy/blocking/b':(method) => {
      const found = groups.find(g => g.id === 'b') || {refused:404, error:'filtering group not found'};
      if (method === 'DELETE') groups = groups.filter(g => g.id !== 'b');
      return found;
    },
    '/policy/blocking/c/move':() => (groups = [groups[0], groups[2], groups[1]]),
  };
  const {page, writes, errors} = await open('admin', 1280, {routes});
  page.on('dialog', d => d.accept());
  try {
    await page.getByRole('button',{name:'Clients',exact:true}).first().click();
    await page.getByText('Filtering Groups',{exact:true}).first().click();
    const button = (name) => page.getByRole('button',{name, exact:true});
    await button('Move Office up').waitFor();
    // Shown after Guests, and by now after Kids.
    groups = [groups[1], groups[0], groups[2]];
    await button('Move Office up').click();
    await page.getByText(/The order was changed elsewhere .* nothing was moved/).waitFor();
    assert.equal(await button('Move Guests up').isDisabled(), true);
    assert.equal(writes.length, 0);
    await button('Move Office up').click();
    await page.locator('tbody tr').nth(1).getByText('Office').waitFor();
    assert.equal(await page.getByText(/The order was changed elsewhere/).count(), 0);
    assert.deepEqual(writes.splice(0), [{path:'/policy/blocking/c/move', method:'POST', body:{direction:'up'}}]);

    groups = groups.map(g => (g.id === 'b' ? {...g, name:'Visitors'} : g));
    await button('Delete Guests').click();
    await page.getByText(/The group was changed elsewhere in the meantime \(name\)/).waitFor();
    assert.equal(writes.length, 0);
    await button('Delete Visitors').click();
    await page.getByText('Group "Visitors" deleted.').waitFor();
    assert.equal(writes.length, 1);

    // One that is gone already goes from the list too.
    groups = [group('b','Visitors'), ...groups];
    await button('Status').click();
    await button('Clients').first().click();
    await page.getByText('Filtering Groups',{exact:true}).first().click();
    await button('Delete Visitors').waitFor();
    groups = groups.slice(1);
    await button('Delete Visitors').click();
    await page.getByText('Filtering group not found').waitFor();
    assert.equal(await button('Delete Visitors').count(), 0);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('an action on a page that is out of date is not carried out, and the page is shown again', async () => {
  // What each page shows, with its version, and what was done to it.
  const settings = {role:'primary', enabled:true, sync_interval_secs:60, sync_ai:{enabled:true, threats:true, labels:true, exemptions:true},
    sync_models:false, ai_failover_delay_secs:0, node_name:'dns1', interface:'eth0', virtual_address:'192.0.2.5/24',
    virtual_router_id:51, peer_address:'192.0.2.7', preempt_delay_secs:60, vrrp_password:'[redacted]', peer_url:'',
    witness_address:'', witness_secret:''};
  const pages = {
    '/ha':{n:1, data:{settings, secret_versions:{}, paired:false, status:{role:'primary', enabled:true, warnings:[], peer:{}, sync:{}, node_name:'dns1'}}},
    '/ai/status':{n:1, data:{...status, learned_model:{active:true, previous:true, last:null}}},
    '/ai/llm':{n:1, data:{enabled:true, url:'http://one:11434', model:'a', candidates_per_scan:6, timeout_secs:60, release_after_scan:true,
      reachable:true, version:'1', models:['a','b'].map(name => ({name, size:1})), model_present:true, service:{}}},
    '/ai/overrides/site.test':{n:1, data:{domain:'site.test', action:'allow', reason:'ours', created_at:'2026-12-17T23:00:00Z', category:null}},
  };
  const actions = {'/ha/pairing-token':'/ha', '/ai/rollback':'/ai/status', '/ai/llm/delete':'/ai/llm', '/ai/override':'/ai/overrides/site.test'};
  const done = [];
  const {page, errors} = await open('admin', 1280, {routes:{
    '/ai/overrides':() => ({overrides:pages['/ai/overrides/site.test'].data.action ? [pages['/ai/overrides/site.test'].data] : []}),
  }});
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname.slice(4);
    const at = pages[path];
    if (at) return route.fulfill({json:at.data, headers:{etag:`"${at.n}"`}});
    const of = pages[actions[path]];
    if (!of) return route.fallback();
    if (route.request().headers()['if-match'] !== `"${of.n}"`) return route.fulfill({status:412, json:{error:'was changed'}});
    of.n += 1;
    done.push(path);
    if (path === '/ai/override') of.data = {...of.data, action:null};
    return route.fulfill({json:{token:'dgl_ha_mine', console_fingerprint:'AB', message:'The previous model is in use again.'}});
  });
  page.on('dialog', d => d.accept());
  const button = (name) => page.getByRole('button',{name, exact:true});
  // Changed elsewhere: refused once, and carried out when asked again.
  const twice = async (path, press, says, then) => {
    pages[path].n += 1;
    const before = done.length;
    await press();
    await page.getByText(says).waitFor();
    assert.equal(done.length, before);
    await press();
    await page.getByText(then).waitFor();
    assert.equal(done.length, before + 1);
    assert.equal(await page.getByText(says).count(), 0);
  };
  try {
    await button('High Availability').first().click();
    await page.getByRole('tab',{name:/Pairing|Config Sync/}).first().click();
    await button('New Pairing Token').waitFor();
    pages['/ha'].data = {...pages['/ha'].data, paired:true};
    await twice('/ha', () => page.getByRole('button',{name:/^(New|Replace) Pairing Token$/}).click(),
      /High Availability was changed elsewhere .* nothing was done/, 'dgl_ha_mine');

    await button('AI').click();
    await page.getByRole('tab',{name:'Engineering',exact:true}).click();
    await page.getByRole('tab',{name:'Primary Models'}).click();
    await button('Restore Previous Model').waitFor();
    await twice('/ai/status', () => button('Restore Previous Model').click(),
      /model, calibration or threshold in use was changed elsewhere/, 'The previous model is in use again.');

    await page.getByRole('tab',{name:'Ollama (Optional)'}).click();
    await button('Delete b').waitFor();
    pages['/ai/llm'].data = {...pages['/ai/llm'].data, url:'http://two:11434'};
    await twice('/ai/llm', () => button('Delete b').click(), /Ollama address or model was changed elsewhere/, 'Deleted b.');

    // An exemption that became another decision stays.
    await page.getByRole('tab',{name:'Threats'}).click();
    const remove = button('Remove AI exemption for site.test');
    await remove.waitFor();
    pages['/ai/overrides/site.test'].data = {...pages['/ai/overrides/site.test'].data, action:'not_threat', reason:'reviewed'};
    await twice('/ai/overrides/site.test', () => remove.click(), /decision on this domain was changed elsewhere/, 'site.test is no longer exempt.');
    assert.deepEqual(done, Object.keys(actions));
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('evidence is not given the other label without asking', async () => {
  let evidence = [{domain:'a.test', threat:true}];
  let race = null;
  const {page, writes, errors} = await open('admin', 1280, {routes:{
    '/ai/threshold':() => ({block_threshold:.9, model:'m', fpr_target:.01, trials:[], readiness:{ready:true}, verified_domains:evidence}),
    '/ai/threshold/evidence':(method, {domains, threat}) => {
      if (race) { race(); race = null; return {refused:412, error:'was changed'}; }
      evidence = [...evidence.filter(e => !domains.includes(e.domain)), ...domains.map(domain => ({domain, threat}))];
      return {};
    },
  }});
  const asked = [];
  let answer = false;
  page.on('dialog', d => { asked.push(d.message()); return answer ? d.accept() : d.dismiss(); });
  try {
    await page.getByRole('button',{name:'AI',exact:true}).click();
    await page.getByRole('tab',{name:'Engineering',exact:true}).click();
    await page.getByText(/^Verified domains/).click();
    const box = page.getByLabel('Hostnames, one per line');
    const save = page.getByRole('button',{name:'Save Verified Domains'});
    await box.fill('a.test\nb.test');
    await save.click();
    await page.waitForFunction(() => !document.querySelector('#ai-threshold-domains').disabled);
    assert.deepEqual(asked.splice(0), ['a.test is listed as Threat. Change to Benign?']);
    assert.equal(writes.length, 0);
    assert.equal(await box.inputValue(), 'a.test\nb.test');

    // Another one was added while the save was on its way: only that is asked.
    answer = true;
    race = () => evidence.push({domain:'b.test', threat:true});
    await save.click();
    await page.getByRole('button',{name:'Remove b.test'}).waitFor();
    assert.deepEqual(asked, ['a.test is listed as Threat. Change to Benign?', 'b.test is listed as Threat. Change to Benign?']);
    assert.equal(writes.length, 2);
    assert.equal(await box.inputValue(), '');
    assert.deepEqual(evidence, [{domain:'a.test', threat:false}, {domain:'b.test', threat:false}]);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('a zone whose records were changed elsewhere is not deleted unnoticed', async () => {
  const zone = {id:'z', name:'example.com', zone_type:'primary', enabled:true, serial:5};
  const {page, writes, errors} = await open('admin', 1280, {routes:{
    '/zones':() => [{...zone}], '/zone-aliases':() => [],
    '/zones/z':() => { const { zone_type, ...one } = zone; return {...one, aliases:[]}; },
  }});
  page.on('dialog', d => d.accept());
  try {
    await page.getByRole('button',{name:'Zones',exact:true}).first().click();
    const remove = page.locator('tr',{hasText:'example.com'}).getByRole('button',{name:/^Delete/});
    await remove.waitFor();
    zone.serial = 6;
    await remove.click();
    await page.getByText(/Records of example\.com were changed elsewhere .* Nothing was deleted/).waitFor();
    assert.equal(writes.length, 0);
    await remove.click();
    await page.getByText('Zone example.com deleted.').waitFor();
    // A copy follows its primary: that is not a change made here.
    zone.zone_type = 'secondary';
    await page.getByRole('button',{name:'Status',exact:true}).click();
    await page.getByRole('button',{name:'Zones',exact:true}).first().click();
    await remove.waitFor();
    zone.serial = 7;
    await remove.click();
    await page.getByText('Zone example.com deleted.').waitFor();
    assert.deepEqual(writes.map(w => `${w.method} ${w.path}`), ['DELETE /zones/z', 'DELETE /zones/z']);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('networks are listed when a text in their row repeats', async () => {
  const network = {name:'LAN', cidrs:['10.0.0.0/24','10.0.0.0/24'], description:'', builtin:false, used_by:['Split horizon: a','Split horizon: a']};
  const {page, errors} = await open('admin', 1280, {routes:{'/networks':() => ({networks:[network]})}});
  try {
    await page.getByRole('button',{name:'Clients',exact:true}).first().click();
    await page.getByRole('tab',{name:'Networks',exact:true}).click();
    await page.getByRole('cell',{name:'LAN',exact:true}).waitFor();
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('a password reset does not follow one made elsewhere unnoticed', async () => {
  const other = {username:'other', password_hash:'[redacted]', role:'admin', enabled:true, first_name:'', last_name:'',
    email:'', created_at:'2026-12-01T00:00:00Z', two_factor:true, last_login_at:null, preferences:{}};
  let refuse = true;
  const change = () => { if (!refuse) return other; refuse = false; return {refused:412, error:'the account was changed'}; };
  const {page, writes, errors} = await open('admin', 1280, {routes:{
    '/users':() => [{...other, username:'operator'}, other],
    '/users/other':(method) => (method === 'PATCH' ? change() : other),
    '/users/other/two-factor':() => { const done = change(); if (!done.refused) other.two_factor = false; return done; },
  }});
  page.on('dialog', d => d.accept());
  try {
    await page.getByRole('button', {name:'Users', exact:true}).click();
    await page.locator('tr', {hasText:'other'}).getByRole('button', {name:/Edit/}).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Email').fill('typed@example.com');
    const reset = dialog.getByRole('button', {name:'Reset Password'});
    await dialog.getByLabel('New password').fill('correct horse');
    other.first_name = 'Theirs';
    await reset.click();
    await dialog.getByText(/two-factor login of this account was changed elsewhere since you opened it.*Nothing was done/).waitFor();
    // What was typed is still there, next to what changed.
    assert.equal(await dialog.getByLabel('Email').inputValue(), 'typed@example.com');
    assert.equal(await dialog.getByLabel('First Name').inputValue(), 'Theirs');
    await reset.click();
    await dialog.getByText(/^Password reset\./).waitFor();
    assert.equal(writes.length, 2);

    refuse = true;
    const off = dialog.getByRole('button', {name:'Reset Two-Factor Login'});
    await off.click();
    await dialog.getByText(/two-factor login of this account was changed elsewhere/).waitFor();
    await off.click();
    await dialog.getByText(/^Two-factor login turned off/).waitFor();
    assert.equal(await off.count(), 0);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('a new peer secret set elsewhere is pointed out with the witness it belongs to', async () => {
  const settings = {role:'primary', enabled:true, sync_interval_secs:60, sync_ai:{enabled:true, threats:true, labels:true, exemptions:true},
    sync_models:false, ai_failover_delay_secs:0, node_name:'dns1', interface:'eth0', virtual_address:'192.0.2.5/24',
    virtual_router_id:51, peer_address:'192.0.2.7', preempt_delay_secs:60, vrrp_password:'[redacted]', peer_url:'',
    witness_address:'192.0.2.9', witness_secret:'[redacted]'};
  const secret_versions = {vrrp_password:'1', witness_secret:'1'};
  const {page, writes, errors} = await open('admin', 1280, {routes:{'/ha':(method, body) => {
    if (method === 'PUT') Object.assign(settings, body);
    return {settings, secret_versions, status:{role:'primary', enabled:true, warnings:[], peer:{}, sync:{}, node_name:'dns1'}};
  }}});
  try {
    await page.getByRole('button', {name:'High Availability', exact:true}).first().click();
    await page.getByRole('tab', {name:'Floating Address'}).click();
    const save = page.getByRole('button', {name:'Save', exact:true});
    await page.getByLabel(/^Witness Address/).fill('192.0.2.10');
    secret_versions.witness_secret = '2';
    await save.click();
    await page.getByText(/Changed elsewhere too since you opened this page: witness secret\./).waitFor();
    assert.equal(writes.length, 0);
    assert.equal(await page.getByLabel(/^Witness Secret/).inputValue(), '[redacted]');
    await save.click();
    await page.getByText(/keepalived is being configured/).waitFor();
    assert.deepEqual([writes[0].body.witness_address, writes[0].body.witness_secret], ['192.0.2.10', '[redacted]']);
    assert.equal(writes[0].body.vrrp_password, '[redacted]');
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('single settings are saved over what they were chosen from', async () => {
  const policy = {cname_inspection:true, safe_browsing_key:'[redacted]'};
  let key = 1;
  let columns = {};
  const {page, writes, errors} = await open('admin', 1280, {routes:{
    '/config':(method, body) => {
      if (method === 'PUT') Object.assign(policy, body.policy);
      return {policy, secret_versions:{'policy.safe_browsing_key':`v${key}`}};
    },
    '/auth/columns':(method, body) => { if (method === 'PUT') columns = {...columns, [body.table]:body.hidden}; return {columns}; },
    '/zones':() => [],
  }});
  const last = path => savesTo(writes, path).at(-1);
  // A column is shown or hidden at once, and saved after that.
  const columnsSaved = async hidden => {
    for (let n = 0; n < 50 && last('/auth/columns')?.hidden.join() !== hidden.join(); n += 1) await new Promise(r => setTimeout(r, 20));
    assert.deepEqual(last('/auth/columns'), {table:'zones', hidden});
  };
  const error = text => page.getByText(text).waitFor();
  try {
    await page.getByRole('button',{name:'Filtering',exact:true}).first().click();
    await page.getByRole('tab',{name:'Response Filters'}).click();
    const card = title => page.locator('.card',{has:page.getByRole('heading',{name:title,exact:true})});
    const save = title => card(title).getByRole('button',{name:'Save'}).click();
    await card('CNAME Inspection').waitFor();
    // Turned off elsewhere, and not touched here.
    policy.cname_inspection = false;
    await save('CNAME Inspection');
    await error('CNAME inspection off.');
    assert.deepEqual(last('/config'), {policy:{cname_inspection:false}});

    // A stored key replaced by another reads back the same.
    const saves = writes.length;
    await card('Google Safe Browsing').getByLabel('API Key').fill('mine');
    key = 2;
    await save('Google Safe Browsing');
    await error(/Changed elsewhere too since you opened this page: safe browsing key\./);
    assert.equal(writes.length, saves);
    await save('Google Safe Browsing');
    await error(/Safe Browsing key saved/);
    assert.deepEqual(last('/config'), {policy:{safe_browsing_key:'mine'}});
    policy.safe_browsing_key = '[redacted]';

    // A column hidden in another tab stays hidden.
    await page.getByRole('button',{name:'Zones',exact:true}).first().click();
    await page.getByRole('button',{name:/^Columns/}).click();
    columns = {zones:['type'], devices:['mac']};
    await page.getByLabel('DNSSEC',{exact:true}).click();
    await page.getByRole('button',{name:/^Columns ?\(4\/6\)/}).waitFor();
    await columnsSaved(['type', 'dnssec']);
    await page.getByRole('button',{name:'Show All'}).click();
    await page.getByRole('button',{name:'Columns',exact:true}).waitFor();
    await columnsSaved([]);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('AI choices are saved over what they were chosen from', async () => {
  let updates = {check_enabled:true, auto_refresh_models:false};
  let ai = {page_rule:'corroborate', fetch_pages:true};
  let fail = false;
  const llm = {enabled:true, url:'http://one:11434', model:'a', candidates_per_scan:6, timeout_secs:60, release_after_scan:true,
    reachable:true, version:'1', models:['a','b','c'].map(name => ({name, size:1})), model_present:true, service:{}};
  const {page, writes, errors} = await open('admin', 1280, {llm, routes:{
    '/config':(method, body) => {
      if (method === 'PUT') { ai = {...ai, ...body.ai}; updates = body.updates || updates; llm.model = body.ai?.llm_model || llm.model; }
      return {ai, updates};
    },
    '/ai/status':() => ({...status, ...ai, auto_refresh_models:updates.auto_refresh_models}),
  }});
  await page.route('**/api/config', route => (fail && route.request().method() === 'PUT'
    ? route.fulfill({status:500, json:{error:'disk full'}}) : route.fallback()));
  const saved = () => savesTo(writes, '/config');
  try {
    await page.getByRole('button',{name:'AI',exact:true}).click();
    // Another rule was chosen elsewhere: it is shown, and chosen again wins.
    const rule = page.getByLabel('Reading rule');
    await rule.waitFor();
    ai.page_rule = 'evidence';
    await rule.selectOption('decide');
    await page.getByText(/reading rule was changed elsewhere/).waitFor();
    assert.equal(await rule.inputValue(), 'evidence');
    assert.deepEqual(saved(), []);
    await rule.selectOption('decide');
    await page.getByText(/Reading rule: Decide/).waitFor();
    assert.deepEqual(saved(), [{ai:{page_rule:'decide'}}]);
    // A switch that could not be saved shows what is still in force.
    fail = true;
    const pages = page.getByRole('checkbox',{name:'Read Pages'});
    await pages.click();
    await page.getByText(/disk full/i).waitFor();
    assert.equal(await pages.isChecked(), true);
    fail = false;

    await page.getByRole('tab',{name:'Engineering',exact:true}).click();
    await page.getByRole('tab',{name:'Primary Models'}).click();
    // The update settings are replaced as a whole: this switch must not
    // undo another one of them.
    const ship = page.getByRole('checkbox',{name:'Install New Shipped Models'});
    await ship.waitFor();
    updates.check_enabled = false;
    await ship.check();
    await page.getByText(/New shipped models will install automatically/).waitFor();
    assert.deepEqual(saved().at(-1), {updates:{check_enabled:false, auto_refresh_models:true}});
    await page.getByRole('tab',{name:'Ollama (Optional)'}).click();
    const use = name => page.getByRole('button',{name:`Use ${name}`,exact:true}).click();
    await page.getByRole('button',{name:'Use b'}).waitFor();
    llm.model = 'c';
    await use('b');
    await page.getByText(/language model was changed to c elsewhere/).waitFor();
    llm.url = 'http://two:11434';
    await use('b');
    await page.getByText(/Ollama address was changed elsewhere/).waitFor();
    assert.equal(saved().length, 2);
    await use('b');
    await page.getByText('Language model selected.').waitFor();
    assert.deepEqual(saved().at(-1), {ai:{llm_model:'b'}});
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('ACME settings are saved over the current ones', async () => {
  const {page, acme, writes, errors} = await open();
  try {
    await page.getByRole('button', {name:'Certificates', exact:true}).click();
    const settings = page.getByRole('button', {name:"Let's Encrypt Settings"});
    await settings.click();
    acme.email = 'new@example.com';
    await page.getByLabel('Renew Days Before Expiry').fill('20');
    await page.getByRole('dialog').getByRole('button', {name:/^Save/}).click();
    await page.getByText("Let's Encrypt settings saved.").waitFor();
    assert.equal(writes[0].body.email, 'new@example.com');
    assert.equal(writes[0].body.renew_days, 20);

    // Requesting a certificate saves the accepted terms, and nothing stale.
    await page.getByRole('button', {name:'Add Certificate'}).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByText("Let's Encrypt", {exact:true}).first().click();
    await dialog.getByPlaceholder('lan-dns').fill('cert');
    await dialog.getByLabel(/Domain Names/).fill('dns.example.com');
    await dialog.getByLabel(/I accept the terms/).check();
    const request = dialog.locator('button:not([type=button])').last();
    Object.assign(acme, {email:'newer@example.com', directory:'https://ca.example/dir'});
    await request.click();
    await dialog.getByText(/certificate authority was changed to/).waitFor();
    assert.equal(writes.length, 1, 'terms accepted for one CA are not sent for another');
    assert.equal(await dialog.getByLabel(/I accept the terms/).isChecked(), false);
    await dialog.getByLabel(/I accept the terms/).check();
    await request.click();
    await page.getByText(/Requesting 'cert'/).waitFor();
    assert.deepEqual(writes[1].body, {email:'newer@example.com', directory:'https://ca.example/dir', agree_terms:true,
      ca_certificate:'', renew_days:20, cloudflare_api_token:''});
    assert.equal(writes[2].path, '/certificates/acme');
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('HA AI Sync confirms withdrawals and shows the applied selection on the backup', async () => {
  for (const haRole of ['primary', 'backup']) {
    const {page, writes, errors} = await open('admin', 1280, {haRole});
    try {
      await page.getByRole('button', {name:'High Availability', exact:true}).first().click();
      await page.getByRole('tab', {name:'AI Sync'}).click();
      await page.getByText('fasttext-binary', {exact:true}).waitFor();
      const save = page.getByRole('button', {name:'Save AI Sync'});
      if (haRole === 'primary') {
        const master = page.getByRole('checkbox', {name:/Sync AI results/});
        const labels = page.getByRole('checkbox', {name:/Category labels/});
        await master.uncheck();
        assert.equal(await labels.isDisabled(), true);
        await master.check();
        await labels.uncheck();
        page.once('dialog', d => d.dismiss());
        await save.click();
        assert.equal(writes.length, 0);
        page.once('dialog', d => d.accept());
        await save.click();
        await page.getByText(/AI sync settings saved/).waitFor();
        assert.deepEqual(writes[0].body.sync_ai, {enabled:true, threats:true, labels:false, exemptions:true});
      } else {
        assert.equal(await save.count(), 0);
        await page.getByText('In contact', {exact:true}).waitFor();
        await page.getByText(/2 threats, 5 labels, 1 exemption/).waitFor();
        await page.getByLabel('Stage trained models on the backup').check();
        const delay = page.getByLabel(/Scanner takeover delay/);
        const recovery = page.getByRole('button', {name:'Save Recovery Settings'});
        await delay.fill('10');
        assert.equal(await recovery.isDisabled(), true);
        await delay.fill('300');
        await recovery.click();
        await page.getByText('Recovery settings saved.').waitFor();
        assert.equal(writes[0].body.ai_failover_delay_secs, 300);
        assert.equal(writes[0].body.sync_models, true);
      }
      assert.deepEqual(errors, []);
    } finally { await page.close(); }
  }
});

// Serves the Update page from a mutable `live` object.
async function openUpdate(live) {
  const opened = await open();
  const {page} = opened;
  const dismissals = [];
  await page.route('**/api/update**', async route => {
    const path = new URL(route.request().url()).pathname.slice(4);
    let data;
    if (path === '/update') data = {version:live.version, can_update:true, gates:[], latest_release:'2.0.0', updater_outdated:live.version !== '2.0.0', updater_bootstrap_required:false, checks_enabled:true, check_interval_secs:3600, latest_checked_secs_ago:5, state:live.state};
    else if (path === '/update/status') data = {version:live.version, can_update:true, gates:[], state:live.state, log:'build output'};
    else if (path === '/update/preflight') data = {ready:true, checks:[]};
    else if (path === '/update/start') { live.state = run('building'); data = {started:true, pid:1}; }
    else if (path === '/update/dismiss') { dismissals.push(path); live.state = {phase:''}; data = {dismissed:true}; }
    await route.fulfill({status:200, json:data});
  });
  await page.route('**/api/auth/setup', route => route.fulfill({status:200, json:{}}));
  const show = () => page.getByRole('button',{name:'Update',exact:true}).click();
  return {...opened, dismissals, show};
}
const run = (phase, message = phase) => ({kind:'install', phase, pid:1, started_at:'2026-12-17T23:00:00Z', message, exit_code:phase === 'error' ? 1 : 0});

test('a finished update needs no dismissal', async () => {
  const live = {version:'2.0.0', state:run('done')};
  const {page,errors,dismissals,show} = await openUpdate(live);
  try {
    await show();
    await page.getByText('Up to date',{exact:true}).waitFor();
    await page.getByText(/Last update completed/).waitFor();
    assert.equal(await page.getByRole('button',{name:'Dismiss'}).count(), 0);
    assert.deepEqual(dismissals, []);
    // An older success does not hide a newer release either.
    live.version = '1.0.0';
    await page.getByRole('button',{name:'Status',exact:true}).click();
    await show();
    await page.getByRole('button',{name:'Update Now'}).waitFor();
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('an update started here reloads the console when it completes', async () => {
  const live = {version:'1.0.0', state:run('error','old failure')};
  const {page,errors,show} = await openUpdate(live);
  try {
    await show();
    page.once('dialog', d => d.accept());
    await page.getByRole('button',{name:'Update Now'}).click();
    await page.getByText('Updating...').waitFor();
    assert.equal(await page.getByText(/old failure/).count(), 0);
    const reloaded = page.waitForEvent('load');
    live.version = '2.0.0';
    live.state = run('done','Installed v2.0.0.');
    await page.getByText('Reloading the console automatically...').waitFor();
    assert.equal(await page.getByRole('button',{name:'Update Now'}).count(), 0);
    await reloaded;
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('a failed update can be retried without dismissing it', async () => {
  const live = {version:'1.0.0', state:run('building')};
  const {page,errors,dismissals,show} = await openUpdate(live);
  try {
    await show();
    await page.getByText('Updating...').waitFor();
    live.state = run('error','compiler exited');
    await page.getByText(/The last update failed: compiler exited/).waitFor();
    assert.equal(await page.getByRole('button',{name:'Update Now'}).isEnabled(), true);
    if (process.env.SHOT) await page.screenshot({path:process.env.SHOT});
    await page.getByRole('button',{name:'Dismiss'}).click();
    await page.getByText(/The last update failed/).waitFor({state:'detached'});
    assert.equal(dismissals.length, 1);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('an update page that was left stops asking, even when an answer is still on its way', async () => {
  const {page,errors,show} = await openUpdate({version:'1.0.0', state:run('building')});
  let asked = 0;
  const answer = later();
  await page.route('**/api/update/status', async route => {
    asked += 1;
    await answer.given;
    await route.fulfill({status:200, json:{version:'1.0.0', can_update:true, gates:[], state:run('building'), log:''}});
  });
  try {
    await show();
    await page.waitForFunction(() => document.body.innerText.includes('Updating...'));
    while (!asked) await page.waitForTimeout(50);
    await page.getByRole('button',{name:'About',exact:true}).click();
    await page.getByText('Updating...').waitFor({state:'detached'});
    answer.give();
    // It would ask again after a second and a half.
    await page.waitForTimeout(2500);
    assert.equal(asked, 1);
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

// A promise and the function that keeps it.
function later() {
  let give;
  const given = new Promise(resolve => { give = resolve; });
  return {given, give};
}

test('a browser that was signed in before the server was set up again is shown the setup page', async () => {
  const {page, errors} = await open('admin', 1280, {signedOut:true, routes:{
    '/auth/me':() => ({refused:401, error:'sign in', login:true}),
    '/auth/setup':() => ({setup_pending:true}),
  }});
  try {
    await page.getByRole('heading',{name:'Create your administrator account'}).waitFor();
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('a new stub or forwarder zone does not replace one of the same name', async () => {
  const config = {
    authoritative:{stub_zones:[{name:'branch.test', nss:['192.0.2.1'], refresh_secs:3600, enabled:true}]},
    recursive:{conditional_zones:[{name:'corp.test', upstreams:['192.0.2.2']}]},
  };
  const {page, writes, errors} = await open('admin', 1280, {routes:{
    '/zones':() => [], '/config':(method, body) => {
      for (const [section, values] of Object.entries(body || {})) Object.assign(config[section], values);
      return config;
    },
  }});
  const dialog = page.getByRole('dialog');
  const create = dialog.getByRole('button',{name:'Create Zone'});
  try {
    await page.getByRole('button',{name:'Zones',exact:true}).click();
    for (const [type, name, servers, already] of [
      ['stub', 'Branch.test.', 'Nameservers', /A stub zone named .* already exists/],
      ['forwarder', 'CORP.test', 'Upstream Servers', /A conditional forwarder for .* already exists/],
    ]) {
      await page.getByRole('button',{name:'Add Zone',exact:true}).click();
      await dialog.getByLabel('Zone Type').selectOption(type);
      await dialog.getByLabel('Zone Name').fill(name);
      await dialog.getByLabel(servers).fill('198.51.100.9');
      await create.click();
      await dialog.getByText(already).waitFor();
      assert.equal(writes.length, 0);
      await dialog.getByLabel('Zone Name').fill('other.test');
      await create.click();
      await dialog.waitFor({state:'detached'});
      const [{body}] = writes.splice(0);
      const names = Object.values(Object.values(body)[0])[0].map(z => z.name);
      assert.deepEqual(names, [type === 'stub' ? 'branch.test' : 'corp.test', 'other.test']);
    }
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

// On each page, an older question is answered after a newer one: `routes` get
// `held`, which answers when `ask` is done and the newer answer is shown.
const zonesOf = names => names.map((name, i) => ({id:`z${i}`, name, zone_type:'primary', enabled:true, serial:1}));
const recordOf = (id, content) => ({id, name:'www', rtype:'A', content, ttl:60, priority:0, disabled:false});
const deviceOf = address => ({address, name:'', mac:'', queries:1, blocked:0, last_seen:null});
const auditOf = (id, action) => ({id, ts:1, username:'operator', via:'session', action, method:'PUT', path:'/x', status:200, client:'192.0.2.9'});
for (const [what, routes, ask, older, newer] of [
  ['devices', held => ({
    '/devices':(...[,,, url]) => url.searchParams.get('hours') === '168'
      ? held({devices:[deviceOf('192.0.2.7')]}) : {devices:[deviceOf('192.0.2.24')]},
  }), async page => {
    await page.getByRole('button',{name:'Clients',exact:true}).click();
    await page.getByRole('tab',{name:'Devices',exact:true}).click();
    await page.getByLabel('Period').selectOption({index:0});
  }, '192.0.2.7', '192.0.2.24'],
  ['audit entries', held => ({
    '/audit':(...[,,, url]) => ({old:() => held([auditOf(1, 'Old action')]), new:() => [auditOf(2, 'New action')]})[
      url.searchParams.get('q')]?.() || [],
  }), async page => {
    await page.getByRole('button',{name:'Logs',exact:true}).click();
    await page.getByRole('tab',{name:/Audit/}).click();
    const search = page.getByLabel('Search audit actions');
    for (const text of ['old', 'new']) {
      await search.fill(text);
      await search.press('Enter');
    }
  }, 'Old action', 'New action'],
  ['records', held => ({
    '/zones':() => zonesOf(['first.test', 'second.test']), '/health-checks':() => [], '/record-weights':() => ({}),
    '/zones/z0/records':() => held([recordOf('r0', '198.51.100.1')]),
    '/zones/z1/records':() => [recordOf('r1', '198.51.100.2')],
  }), async page => {
    await page.getByRole('button',{name:'Zones',exact:true}).click();
    await page.locator('tr',{hasText:'first.test'}).getByRole('button',{name:'Records',exact:true}).click();
    await page.getByRole('combobox').fill('second');
    await page.getByRole('option',{name:/second\.test/}).click();
  }, '198.51.100.1', '198.51.100.2'],
]) {
  test(`${what} asked for earlier do not replace newer ones`, async () => {
    const slow = later();
    let answered = false;
    const {page, errors} = await open('admin', 1280, {routes:routes(async old => {
      await slow.given;
      answered = true;
      return old;
    })});
    const shown = text => page.locator('td',{hasText:text});
    try {
      await ask(page);
      await shown(newer).waitFor();
      slow.give();
      while (!answered) await page.waitForTimeout(20);
      await page.waitForTimeout(300);
      assert.equal(await shown(older).count(), 0);
      assert.equal(await shown(newer).count(), 1);
      assert.deepEqual(errors, []);
    } finally { await page.close(); }
  });
}

test('the live query log shows something on a server slower than its interval', async () => {
  let live = false;
  const {page, errors} = await open('admin', 1280, {routes:{
    '/querylogs':async () => {
      if (!live) return {entries:[], total:0};
      await new Promise(resolve => setTimeout(resolve, 3600));
      return {entries:[{id:1, qname:'slow.example.com', ts:'2026-12-17T23:00:00Z', client:'192.0.2.9', qtype:'A',
        protocol:'udp', outcome:'recursive', rcode:'NOERROR', elapsed_us:1500}], total:1};
    },
  }});
  try {
    await page.getByRole('button',{name:'Logs',exact:true}).click();
    await page.getByRole('tab',{name:'Query Log'}).click();
    await page.getByText(/No (matching )?queries/i).first().waitFor();
    live = true;
    await page.getByLabel('Live Update').check();
    await page.getByText('slow.example.com').first().waitFor();
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

test('server resources are shown when slower than the refresh, and never replaced by older ones', async () => {
  const answers = [];
  const {page, errors} = await open('admin', 1280, {routes:{
    '/status':() => ({version:'1.0.0', uptime_secs:60, zones:0, records:0}), '/metrics':() => ({}), '/stats':() => ({series:[]}),
    '/host-stats':async () => {
      const slow = later();
      answers.push(slow.give);
      const n = answers.length;
      await slow.given;
      return {supported:true, hostname:'answer-' + n, uptime_secs:60, cpu:{usage_percent:5, cores:4}};
    },
  }});
  const asked = async n => { while (answers.length < n) await page.waitForTimeout(20); };
  const shown = n => page.getByText('answer-' + n, {exact:false});
  try {
    await asked(1);
    await page.getByRole('button',{name:'6 Hours',exact:true}).click();
    await asked(2);
    await page.getByRole('button',{name:'24 Hours',exact:true}).click();
    await asked(3);
    // Newer ones are asked for, but this is the newest there is to show.
    answers[1]();
    await shown(2).waitFor();
    answers[0]();
    await page.waitForTimeout(300);
    assert.equal(await shown(1).count(), 0);
    answers[2]();
    await shown(3).waitFor();
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
});

// The page and its tab, what is changed there, the button that saves it (the
// first one in the card with that heading, if one is given), the settings that
// changes, and those changed elsewhere in the meantime.
for (const [name, tab, change, [save, heading], mine, theirs] of [
  ['Settings', 'General', page => page.getByLabel('Time Format').selectOption('24h'), ['Save Changes'],
    {display:{time_format:'24h'}}, {display:{date_format:'iso'}, syslog:{server:'192.0.2.5:514'}}],
  ['Zones', 'Settings', page => page.getByLabel('Default Record TTL').fill('120'), ['Save Changes'],
    {authoritative:{default_record_ttl:120}}, {authoritative:{default_admin_mailbox:'dns@example.com', axfr_networks:['192.0.2.0/24']}}],
  ['Cache', 'Settings', page => page.getByLabel('Minimum Cache TTL').fill('30'), ['Save Changes'],
    {recursive:{min_cache_ttl:30}}, {recursive:{max_cache_ttl:7200}}],
  ['Update', null, page => page.getByLabel('Keep AI Models up to Date').check(), ['Save'],
    {updates:{auto_refresh_models:true}}, {updates:{check_interval_secs:86400}}],
  ['Clients', 'Access', page => page.getByLabel('Who May Use Recursion').selectOption('deny'), ['Save Access'],
    {recursive:{recursion_access:'deny'}}, {policy:{denied_networks:['198.51.100.0/24']}}],
  ['Clients', 'DNS Accounts', page => page.getByLabel('Account Domain').fill('dns.example.com'), ['Save', 'How Devices Connect'],
    {accounts:{domain:'dns.example.com'}}, {accounts:{exempt_networks:['192.0.2.0/24']}}],
  ['Filtering', 'Response Filters', page => page.getByLabel(/Force Safe Search/).check(), ['Save', 'Safe Search'],
    {policy:{safe_search:true}}, {policy:{youtube_restricted:true}}],
]) {
  test(`settings changed elsewhere survive a save under ${[name, tab].filter(Boolean).join(' → ')}`, async () => {
    const config = {server:{}, web:{http_enabled:true, http_port:5380}, dot:{}, doh:{}, doq:{}, api:{}, updates:{}, syslog:{},
      display:{time_format:'system', date_format:'system'},
      authoritative:{default_record_ttl:3600, default_admin_mailbox:'', axfr_networks:[]},
      recursive:{mode:'recursive', min_cache_ttl:0, max_cache_ttl:86400, recursion_access:'allow'},
      policy:{denied_networks:[], safe_search:false, youtube_restricted:false},
      accounts:{domain:'', require:false, exempt_networks:[], log_refusals:false}};
    // As the server does: the fields sent for a section replace those it has.
    const put = changes => {
      for (const [section, fields] of Object.entries(changes)) config[section] = {...config[section], ...fields};
    };
    const {page, errors} = await open('admin', 1280, {routes:{
      // Slow enough that a form shown before its settings would be used.
      '/config':async (method, body) => {
        if (method === 'PUT') put(body);
        else await new Promise(resolve => setTimeout(resolve, 200));
        return config;
      },
      '/accounts':() => ({accounts:[], settings:config.accounts}),
      '/update':() => ({version:'1.0.0', can_update:true, gates:[], checks_enabled:true, state:{phase:''}}),
      '/zones':() => [], '/networks':() => ({networks:[]}),
    }});
    try {
      await page.locator('nav').getByRole('button',{name,exact:true}).click();
      if (tab) await page.getByRole('tab',{name:tab,exact:true}).click();
      await change(page);
      put(theirs);
      const saved = page.waitForResponse(r => r.url().endsWith('/api/config') && r.request().method() === 'PUT');
      const card = heading ? page.locator('.card',{has:page.getByRole('heading',{name:heading,exact:true})}) : page;
      await card.getByRole('button',{name:save,exact:true}).click();
      await saved;
      for (const expected of [mine, theirs]) {
        for (const [section, fields] of Object.entries(expected)) {
          for (const [field, value] of Object.entries(fields)) assert.deepEqual(config[section][field], value, `${section}.${field}`);
        }
      }
      assert.deepEqual(errors, []);
    } finally { await page.close(); }
  });
}
