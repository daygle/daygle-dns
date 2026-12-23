<script>
  import { onDestroy } from "svelte";
  import { latestRequest, canManageAi, relabelled } from "./aiWorkflow.js";
  import AiFeedback from "./AiFeedback.svelte";
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { formatDate } from '../datetime.svelte.js';
  import { percent, stampTime } from '../aiLabels.js';
  import { asShown } from '../shownItems.js';

  // A threshold trial proposes the lowest cutoff that meets the false-positive
  // target on the tuning set, then checks it on a separate validation set.
  // Nothing here changes enforcement until a passed trial's threshold is
  // applied; the model is never touched.
  let threshold = $state(null);
  let seen = null; // the answer it came with, for its version
  // `onchanged` tells the page that what the AI scores with was changed here.
  let { onchanged = () => {} } = $props();
  let trialBusy = $state('');
  let trialNotice = $state(null);
  let trialError = $state(null);
  const inForce = $derived(threshold?.in_force || null);
  let showUnsuccessfulTrials = $state(false);
  let verifiedInput = $state('');
  let verifiedLabel = $state('benign');
  let evidenceBusy = $state(false);
  let evidenceError = $state(null);
  const recentTrials = $derived(threshold?.trials || []);
  const unsuccessfulCount = $derived(recentTrials.filter((trial) => !trial.passed && !trial.in_force).length);
  const hiddenTrialCount = $derived(recentTrials.slice(1).filter((trial) => !trial.passed && !trial.in_force).length);
  const visibleTrials = $derived(showUnsuccessfulTrials
    ? recentTrials
    : recentTrials.filter((trial, index) => index === 0 || trial.passed || trial.in_force));

  // Viewers are read-only; with sign-in off there is no stored user at all.
  const isAdmin = canManageAi(getStoredUser());
  const requests = latestRequest();
  onDestroy(() => requests.close());
  let loadError = $state(null);

  function insufficientEvidence(trial) {
    return trial.report?.tuning?.enough_benign === false || trial.report?.holdout?.enough_benign === false;
  }

  function relabelQuestion(names, threat) {
    const [was, now] = threat ? ['Benign', 'Threat'] : ['Threat', 'Benign'];
    const listed = names.slice(0, 5).join(', ') + (names.length > 5 ? ` and ${fmt(names.length - 5)} more` : '');
    return `${listed} ${names.length === 1 ? 'is' : 'are'} listed as ${was}. Change to ${now}?`;
  }

  // Without an `entry`, adds the domains typed; with one, removes it.
  async function saveEvidence(entry) {
    if (!isAdmin || evidenceBusy || trialBusy) return;
    evidenceBusy = true;
    evidenceError = null;
    try {
      if (entry) {
        await api.aiThresholdRemoveEvidence(entry.domain, asShown('evidence', entry));
      } else {
        const domains = verifiedInput.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
        const threat = verifiedLabel === 'threat';
        const agreed = new Set();
        const saved = await api.aiThresholdAddEvidence(domains, threat, (now) => {
          const others = relabelled(now, domains, threat).filter((name) => !agreed.has(name));
          if (others.length && !confirm(relabelQuestion(others, threat))) return false;
          others.forEach((name) => agreed.add(name));
          return true;
        });
        if (saved) verifiedInput = '';
      }
      await loadThreshold();
    } catch (e) {
      await loadThreshold();
      evidenceError = formatApiError(e);
    } finally {
      evidenceBusy = false;
    }
  }

  export async function loadThreshold() {
    const current = requests.begin();
    loadError = null;
    try {
      const next = await api.aiThreshold();
      if (current()) threshold = seen = next;
    } catch (e) {
      if (!current()) return;
      if (e.status === 404) threshold = null;
      else loadError = formatApiError(e);
    }
  }

  async function runTrial() {
    if (!isAdmin || trialBusy || evidenceBusy) return;
    trialBusy = 'run';
    trialNotice = null;
    trialError = null;
    try {
      const result = await api.aiThresholdTrial();
      trialNotice = result.message
        || `Trial #${result.trial.id} recorded. Nothing was applied.`;
      await loadThreshold();
    } catch (e) {
      await loadThreshold();
      trialError = formatApiError(e);
    } finally {
      trialBusy = '';
    }
  }

  async function applyTrial(trial) {
    if (!isAdmin || trialBusy || evidenceBusy) return;
    if (!confirm(`Set the block threshold to ${percent(trial.candidate)}? The model stays ${trial.model}.`)) return;
    trialBusy = `apply-${trial.id}`;
    trialNotice = null;
    trialError = null;
    try {
      const result = await api.aiThresholdApply(seen, trial.id);
      trialNotice = result.message;
      await loadThreshold();
      onchanged();
    } catch (e) {
      await loadThreshold();
      trialError = formatApiError(e);
    } finally {
      trialBusy = '';
    }
  }

  async function rollbackTrial(trial) {
    if (!isAdmin || trialBusy || evidenceBusy) return;
    if (!confirm(`Undo trial #${trial.id} and restore the previous block threshold? The model stays unchanged.`)) return;
    trialBusy = `rollback-${trial.id}`;
    trialNotice = null;
    trialError = null;
    try {
      const result = await api.aiThresholdRollback(seen, trial.id);
      trialNotice = result.message;
      await loadThreshold();
      onchanged();
    } catch (e) {
      await loadThreshold();
      trialError = formatApiError(e);
    } finally {
      trialBusy = '';
    }
  }

  async function deleteTrial(trial) {
    if (!isAdmin || trialBusy || evidenceBusy) return;
    if (!confirm(`Delete the trial from ${stampTime(trial.created_at, formatDate)}? The threshold and model stay as they are.`)) return;
    trialBusy = `delete-${trial.id}`;
    trialNotice = null;
    trialError = null;
    try {
      await api.aiThresholdDeleteTrial(trial.id);
      trialNotice = 'Trial deleted.';
      await loadThreshold();
    } catch (e) {
      await loadThreshold();
      trialError = formatApiError(e);
    } finally {
      trialBusy = '';
    }
  }

  async function deleteUnsuccessful() {
    if (!isAdmin || trialBusy || evidenceBusy) return;
    if (!confirm(`Delete ${fmt(unsuccessfulCount)} unsuccessful ${unsuccessfulCount === 1 ? 'trial' : 'trials'}? Passed trials and the one in force are kept.`)) return;
    trialBusy = 'delete-unsuccessful';
    trialNotice = null;
    trialError = null;
    try {
      const result = await api.aiThresholdDeleteUnsuccessful(seen);
      trialNotice = `Deleted ${fmt(result.deleted)} unsuccessful ${result.deleted === 1 ? 'trial' : 'trials'}.`;
      await loadThreshold();
    } catch (e) {
      await loadThreshold();
      trialError = formatApiError(e);
    } finally {
      trialBusy = '';
    }
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }

  loadThreshold();
</script>

<AiFeedback error={loadError} />
{#if threshold}
  <div class="card" style="margin-bottom: 14px">
    <div class="spread" style="margin-bottom: 8px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">Threshold Trials</h3>
      {#if isAdmin && threshold.model}
        <button onclick={runTrial} disabled={!!trialBusy || evidenceBusy || threshold.readiness?.ready === false}>
          {trialBusy === 'run' ? 'Tuning...' : 'Run Trial'}
        </button>
      {/if}
    </div>
    <p class="muted help" style="margin: 0 0 10px">
      A trial proposes the lowest threshold that meets the {percent(threshold.fpr_target)}
      false-positive target on the tuning set with 95% confidence, then checks it
      on a separate validation set. Only Apply Threshold changes the active cutoff.
    </p>
    <div class="row" style="gap: 8px; flex-wrap: wrap; align-items: center">
      <span class="muted small">
        Block threshold {percent(threshold.block_threshold)}, model
        <code title={threshold.model || 'built in'}>{threshold.model || 'built in'}</code>
      </span>
      {#if inForce}
        <span class="pill ok tag" title="Applied from a threshold trial; the model was not changed">
          Trial #{inForce.id} In Force
        </span>
      {/if}
    </div>
    {#if threshold.readiness}
      <div class="row" style="gap: 8px; flex-wrap: wrap; margin-top: 8px" aria-live="polite">
        <span class="pill" class:ok={threshold.readiness.ready}>
          {threshold.readiness.ready ? 'Ready to Run' : 'Insufficient Evidence'}
        </span>
        <span class="muted small">
          Benign domains • Tuning {fmt(threshold.readiness.tuning_benign)} of {threshold.readiness.required_tuning_benign === null ? 'unreachable (0% target)' : `${fmt(threshold.readiness.required_tuning_benign ?? threshold.readiness.required_benign)} minimum`}
          • Validation {fmt(threshold.readiness.holdout_benign)} of {fmt(threshold.readiness.required_holdout_benign ?? threshold.readiness.required_benign)} minimum
        </span>
      </div>
    {/if}
    {#if isAdmin && threshold.verified_domains}
      <details style="margin-top: 10px">
        <summary>Verified domains ({fmt(threshold.verified_domains.length)})</summary>
        <p class="muted small">Add independently verified hostnames as trial evidence. These labels do not block, allow, or relabel DNS traffic.</p>
        <form onsubmit={(event) => { event.preventDefault(); saveEvidence(); }}>
          <label for="ai-threshold-domains">Hostnames, one per line</label>
          <textarea id="ai-threshold-domains" rows="3" bind:value={verifiedInput} disabled={evidenceBusy || !!trialBusy} style="display: block; width: min(100%, 440px); margin: 4px 0 8px"></textarea>
          <div class="row" style="gap: 8px; flex-wrap: wrap">
            <select aria-label="Verified label" bind:value={verifiedLabel} disabled={evidenceBusy || !!trialBusy}>
              <option value="benign">Benign</option>
              <option value="threat">Threat</option>
            </select>
            <button type="submit" class="secondary" disabled={evidenceBusy || !verifiedInput.trim()}>Save Verified Domains</button>
          </div>
        </form>
        {#if evidenceError}<p class="dialog-error" role="alert">{evidenceError}</p>{/if}
        {#if threshold.verified_domains.length}
          <div class="table-wrap domain-list">
            <table class="stacked-rows">
              <thead><tr><th>Hostname</th><th>Label</th><th>Actions</th></tr></thead>
              <tbody>
                {#each threshold.verified_domains as entry (entry.domain)}
                  <tr>
                    <td><span class="stack-label">Hostname</span><code>{entry.domain}</code></td>
                    <td><span class="stack-label">Label</span>{entry.threat ? 'Threat' : 'Benign'}</td>
                    <td class="actions-cell"><button type="button" class="secondary" aria-label={`Remove ${entry.domain}`} disabled={evidenceBusy || !!trialBusy} onclick={() => saveEvidence(entry)}>Remove</button></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </details>
    {/if}
    {#if trialNotice}<p class="muted" role="status" style="margin: 8px 0 0">{trialNotice}</p>{/if}
    {#if trialError}<p role="alert" class="dialog-error" style="margin: 8px 0 0">{trialError}</p>{/if}
    {#if hiddenTrialCount || (isAdmin && unsuccessfulCount)}
      <div class="row" style="gap: 10px; flex-wrap: wrap; align-items: center; margin-top: 8px">
        {#if hiddenTrialCount}
          <label class="check">
            <input type="checkbox" bind:checked={showUnsuccessfulTrials} />
            <span>Show older unsuccessful trials ({fmt(hiddenTrialCount)})</span>
          </label>
        {/if}
        {#if isAdmin && unsuccessfulCount}
          <button class="secondary" style="padding: 2px 8px; font-size: 0.75rem" title="Delete every failed or insufficient-evidence trial. Passed trials and the one in force are kept." onclick={deleteUnsuccessful} disabled={!!trialBusy || evidenceBusy}>
            {trialBusy === 'delete-unsuccessful' ? 'Deleting...' : `Delete Unsuccessful Trials (${fmt(unsuccessfulCount)})`}
          </button>
        {/if}
      </div>
    {/if}
    {#if visibleTrials.length}
      <!-- A phone cannot hold six columns side by side, and a sideways scroll
           hid the verdict: below 640px .stacked-rows (app.css) turns each trial
           into a labelled block with every field still shown. -->
      <div class="table-wrap" style="margin-top: 10px">
        <table class="trials stacked-rows">
          <thead>
            <tr>
              <th>When</th>
              <th>Model</th>
              <th class="num">Threshold</th>
              <th class="num" title="The false-positive target the threshold was chosen against">Target</th>
              <th title="Passed: the validation set stayed within the target">Result</th>
              {#if isAdmin}<th class="num">Actions</th>{/if}
            </tr>
          </thead>
          <tbody>
            {#each visibleTrials as t (t.id)}
              <tr>
                <td class="muted nowrap"><span class="stack-label">When</span>{stampTime(t.created_at, formatDate)}</td>
                <td class="muted evidence" title={t.model || 'built in'}><span class="stack-label">Model</span>{t.model || 'built in'}</td>
                <td class="num" title={t.passed ? '' : t.report?.summary || ''}><span class="stack-label">Threshold</span>
                  {percent(t.base_threshold)} → {percent(t.candidate)}
                </td>
                <td class="num"><span class="stack-label">Target</span>{percent(t.fpr_target)}</td>
                <td class="result"><span class="stack-label">Result</span>
                  {#if t.in_force}
                    <span class="pill ok tag">In Force</span>
                  {:else if t.passed}
                    <span class="pill" title="Passed on the validation set; not applied">Passed</span>
                  {:else if insufficientEvidence(t)}
                    <span class="pill" title={t.report?.summary}>Insufficient Evidence</span>
                  {:else}
                    <span class="pill err" title={t.report?.summary || 'Did not meet the target on the validation set'}>Failed</span>
                  {/if}
                  {#if t.restored_threshold != null}
                    <div class="muted" style="font-size: 0.75rem">Undone: back to {percent(t.restored_threshold)}</div>
                  {/if}
                </td>
                {#if isAdmin}
                  <td class="num actions-cell">
                    {#if t.in_force}
                      <button class="secondary" style="padding: 2px 8px; font-size: 0.75rem" title="Put back the threshold this trial replaced; the model is left alone" onclick={() => rollbackTrial(t)} disabled={!!trialBusy || evidenceBusy}>
                        {trialBusy === `rollback-${t.id}` ? 'Undoing...' : 'Undo Threshold'}
                      </button>
                    {:else if t.passed}
                      <button class="secondary" style="padding: 2px 8px; font-size: 0.75rem" title="Use this trial's threshold; the model is left alone" onclick={() => applyTrial(t)} disabled={!!trialBusy || evidenceBusy}>
                        {trialBusy === `apply-${t.id}` ? 'Applying...' : 'Apply Threshold'}
                      </button>
                    {/if}
                    {#if !t.in_force}
                      <button class="secondary" style="padding: 2px 8px; font-size: 0.75rem" title="Delete this trial from the history; the threshold and model are left alone" onclick={() => deleteTrial(t)} disabled={!!trialBusy || evidenceBusy}>
                        {trialBusy === `delete-${t.id}` ? 'Deleting...' : 'Delete'}
                      </button>
                    {/if}
                  </td>
                {/if}
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <p class="muted small" style="margin: 10px 0 0">No trials recorded yet.</p>
    {/if}
  </div>
{/if}

<style>
  /* A long list of domains is capped so it cannot run away as a table. Once
     each entry is a labelled block it is several lines tall, and the same cap
     would show one and a half of them behind an inner scrollbar, so the cap
     only applies while the table is a table. */
  .domain-list { margin-top: 8px; overflow: auto; }
  .domain-list:has(> table:not(.is-stacked)) { max-height: 240px; }
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
  .check { display: flex; align-items: center; gap: 6px; font-size: 0.85rem; }
  .check input { width: auto; }
  .nowrap { white-space: nowrap; }
  /* A verdict pill is one token, never two lines: the Result column narrows
     when the sidebar is open, and "Insufficient Evidence" wrapped inside
     the pill's own border. The table scrolls instead (see .table-wrap). */
  .result .pill { white-space: nowrap; }
  .tag { margin-left: 6px; }
  .evidence { max-width: 200px; font-size: 0.78rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
