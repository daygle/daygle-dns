<script>
  import AiFeedback from './AiFeedback.svelte';
  import { latestRequest, canManageAi } from './aiWorkflow.js';
  import { onDestroy } from 'svelte';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { formatDateTime } from '../datetime.svelte.js';
  import { titleCase } from '../aiLabels.js';

  // Checks threats against more than the domain name: the threat feeds, this
  // network's own usage, and the domain's registration age.
  let status = $state(null);
  let notice = $state(null);
  let error = $state(null);
  let refreshError = $state(null);
  let switching = $state(false);
  let feedsBusy = $state(false);
  let feedsBusyTimer = null;
  let feedTimers = [];
  const requests = latestRequest();
  let destroyed = false;

  // Viewers are read-only; with sign-in off there is no stored user at all.
  const isAdmin = canManageAi(getStoredUser());

  async function load({ duringSwitch = false } = {}) {
    if (destroyed || (switching && !duringSwitch)) return;
    const current = requests.begin();
    refreshError = null;
    try {
      const next = await api.aiStatus();
      if (current()) status = next;
    } catch (e) {
      if (!current()) return;
      if (e.status === 404) status = null;
      else refreshError = formatApiError(e);
    }
  }

  async function saveSwitch(body, apply, message) {
    if (!isAdmin || switching || destroyed) return;
    switching = true;
    requests.invalidate(); // An older refresh must not overwrite this switch's result.
    notice = null;
    error = null;
    // Shown at once: a switch left as it was clicked would not follow when it
    // is put back after a failure.
    const before = status;
    status = { ...status, ...apply };
    try {
      await api.updateSettings(body);
      if (destroyed) return;
      notice = message;
      await load({ duringSwitch: true });
    } catch (e) {
      error = formatApiError(e);
      status = before;
      await load({ duringSwitch: true });
    } finally {
      switching = false;
    }
  }

  const SWITCHES = {
    threat_feeds: [
      'Threat feeds are on. They download within a minute.',
      'Threat feeds are off.',
    ],
    domain_age: [
      'Domain age checks are on.',
      'Domain age checks are off.',
    ],
    network_evidence: [
      'Threats are now checked against the feeds and your network\'s usage.',
      'Evidence checks are off.',
    ],
  };

  function setSwitch(key, value) {
    const [on, off] = SWITCHES[key];
    return saveSwitch({ ai: { [key]: value } }, { [key]: value }, value ? on : off);
  }

  // The download runs in the background: re-read the status a few times so
  // the table shows each feed's result as it lands.
  async function updateFeeds() {
    if (!isAdmin || feedsBusy || switching || destroyed) return;
    notice = null;
    error = null;
    feedsBusy = true;
    try {
      await api.aiUpdateThreatFeeds();
      if (destroyed) return;
      notice = 'Downloading the threat feeds. The table below updates as each one finishes.';
      feedTimers.forEach(clearTimeout);
      feedTimers = [5000, 15000, 40000].map((ms) => setTimeout(() => load(), ms));
      clearTimeout(feedsBusyTimer);
      feedsBusyTimer = setTimeout(() => (feedsBusy = false), 15000);
    } catch (e) {
      error = formatApiError(e);
      feedsBusy = false;
    }
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }

  onDestroy(() => {
    destroyed = true;
    requests.close();
    clearTimeout(feedsBusyTimer);
    feedTimers.forEach(clearTimeout);
  });

  load();
</script>

{#if refreshError}<AiFeedback error={refreshError} />{/if}
{#if !status && error}<AiFeedback {error} />{/if}
{#if status}
  <div class="card" style="margin-bottom: 14px">
    <div class="spread" style="margin-bottom: 8px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">Outside Evidence</h3>
      {#if isAdmin}
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.threat_feeds}
            onchange={(event) => setSwitch('threat_feeds', event.currentTarget.checked)}
            disabled={switching}
          />
          <span>Use Threat Feeds</span>
        </label>
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.network_evidence}
            onchange={(event) => setSwitch('network_evidence', event.currentTarget.checked)}
            disabled={switching}
          />
          <span>Check Threats Against Evidence</span>
        </label>
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.domain_age}
            onchange={(event) => setSwitch('domain_age', event.currentTarget.checked)}
            disabled={switching}
          />
          <span>Check Domain Age</span>
        </label>
      {/if}
    </div>
    <p class="muted help" style="margin: 0 0 6px">
      Checks threats against more than the domain name. Works without the
      ONNX verifier.
    </p>
    {#if notice}<p class="muted" role="status" style="margin: 0 0 6px">{notice}</p>{/if}
    {#if error}<p class="dialog-error" role="alert" style="margin: 0 0 6px">{error}</p>{/if}
    <details class="how" style="margin: 0 0 10px">
      <summary class="muted">What these switches do</summary>
      <ul class="how-list muted">
        <li><strong>Use Threat Feeds:</strong> downloads public lists of known
          malware, phishing and scam domains, and of the most popular sites
          (your traffic is never sent). They help the AI learn and test new
          models. Lists marked <em>Confirms findings only</em> never block or
          train: they only confirm the AI's own findings after the fact, as
          Google Safe Browsing does once its key is set.</li>
        <li><strong>Check Threats Against Evidence:</strong>
          <ul>
            <li>A domain on a threat feed is confirmed and can block.</li>
            <li>A popular site, or a domain {fmt(status.established_clients ?? 3)}+
              devices have used on {fmt(status.established_days ?? 14)}+ days,
              is marked disputed and is never blocked on its name alone.</li>
            <li>A random-looking name first seen today is noted.</li>
          </ul>
        </li>
        <li><strong>Check Domain Age:</strong> looks up when a flagged domain
          was registered. One registered in the last 2 weeks and strongly
          flagged can block; one registered years ago is trusted a little
          more. The registry sees which domain was asked about, not who asked.</li>
        <li>Your exemptions and corrections always win.</li>
      </ul>
    </details>
    {#if status.threat_feed_status?.length}
      <table class="stacked-rows">
        <thead>
          <tr><th>List</th><th>Label</th><th class="num">Names</th><th>Updated</th></tr>
        </thead>
        <tbody>
          {#each status.threat_feed_status as feed (feed.id)}
            <tr>
              <td><span class="stack-label">List</span>{feed.source}</td>
              <td><span class="stack-label">Label</span>{#if feed.confirm_only}<span class="muted">Confirms findings only</span>{:else}{titleCase(feed.label)}{/if}</td>
              <td class="num"><span class="stack-label">Names</span>{feed.entries ? fmt(feed.entries) : '-'}</td>
              <td><span class="stack-label">Updated</span><span class="stack-value">
                {#if feed.updated_at}{formatDateTime(feed.updated_at * 1000)}{:else}<span class="muted">Not yet</span>{/if}
                {#if feed.stale}<span style="color: var(--danger)"> (not updating - check internet access)</span>{:else if feed.error}<span class="muted"> (last attempt failed, retrying)</span>{/if}
                {#if feed.error}<span class="muted" style="font-size: 12px; overflow-wrap: anywhere">{feed.error}</span>{/if}
              </span></td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
    {#if status.never_judged?.length}
      <details class="how" style="margin: 10px 0 0">
        <summary class="muted">Never Judged ({fmt(status.never_judged.length)})</summary>
        <p class="muted help" style="margin: 6px 0">
          The AI never labels or blocks these, or any name under them: this
          server's own names and your domain they sit under, and the sites its
          blocklists, threat feeds and lookups come from. They follow your
          listener, DDR, account and blocklist settings. Use Exempt on a
          domain to add one of your own.
        </p>
        <ul class="never-judged">
          {#each status.never_judged as host (host)}
            <li>{host}</li>
          {/each}
        </ul>
      </details>
    {/if}
    {#if isAdmin}
      <div class="row" style="margin-top: 10px; gap: 10px; align-items: center; flex-wrap: wrap">
        <button class="secondary" onclick={updateFeeds} disabled={feedsBusy || switching || !status.threat_feeds}>
          {feedsBusy ? 'Updating...' : 'Update Now'}
        </button>
        <span class="muted" style="font-size: 12px">
          Feeds refresh every 12 hours by themselves. A failed download is retried after 5 minutes if the site could not be reached, otherwise hourly.
        </span>
      </div>
    {/if}
  </div>
{/if}

<style>
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
  .how summary { cursor: pointer; font-size: 0.85rem; }
  .how-list { margin: 6px 0 0; padding-left: 18px; font-size: 0.85rem; line-height: 1.45; }
  .how-list li { margin: 3px 0; }
  .how-list ul { margin: 3px 0 0; padding-left: 18px; }
  .never-judged {
    margin: 0;
    padding-left: 18px;
    font-size: 0.85rem;
    columns: 2 220px;
    overflow-wrap: anywhere;
  }
</style>
