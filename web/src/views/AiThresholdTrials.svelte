<script>
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { formatDate } from '../datetime.svelte.js';
  import { percent, stampTime } from '../aiLabels.js';

  // A threshold trial proposes the lowest cutoff that meets the false-positive
  // target on the tuning set, then checks it on a separate validation set.
  // Nothing here changes enforcement until a passed trial's threshold is
  // applied; the model is never touched.
  let threshold = $state(null);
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
  const hiddenTrialCount = $derived(recentTrials.slice(1).filter((trial) => !trial.passed && !trial.in_force).length);
  const visibleTrials = $derived(showUnsuccessfulTrials
    ? recentTrials
    : recentTrials.filter((trial, index) => index === 0 || trial.passed || trial.in_force));

  // Viewers are read-only; with sign-in off there is no stored user at all.
  const isAdmin = getStoredUser()?.role !== 'viewer';

  function insufficientEvidence(trial) {
    return trial.report?.tuning?.enough_benign === false || trial.report?.holdout?.enough_benign === false;
  }

  async function saveEvidence(domain) {
    if (evidenceBusy) return;
    evidenceBusy = true;
    evidenceError = null;
    try {
      if (domain) {
        await api.aiThresholdRemoveEvidence(domain);
      } else {
        const domains = verifiedInput.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
        await api.aiThresholdAddEvidence(domains, verifiedLabel === 'threat');
        verifiedInput = '';
      }
      await loadThreshold();
    } catch (e) {
      evidenceError = formatApiError(e);
    } finally {
      evidenceBusy = false;
    }
  }

  async function loadThreshold() {
    try {
      threshold = await api.aiThreshold();
    } catch {
      // The scanner is off (404): there is no threshold to tune.
      threshold = null;
    }
  }

  async function runTrial() {
    trialBusy = 'run';
    trialNotice = null;
    trialError = null;
    try {
      const result = await api.aiThresholdTrial();
      trialNotice = result.message
        || `Trial #${result.trial.id} recorded. Nothing was applied.`;
      await loadThreshold();
    } catch (e) {
      trialError = formatApiError(e);
    } finally {
      trialBusy = '';
    }
  }

  async function applyTrial(trial) {
    if (!confirm(`Set the block threshold to ${percent(trial.candidate)}? The model stays ${trial.model}.`)) return;
    trialBusy = `apply-${trial.id}`;
    trialNotice = null;
    trialError = null;
    try {
      const result = await api.aiThresholdApply(trial.id);
      trialNotice = result.message;
      await loadThreshold();
    } catch (e) {
      trialError = formatApiError(e);
    } finally {
      trialBusy = '';
    }
  }

  async function rollbackTrial(trial) {
    trialBusy = `rollback-${trial.id}`;
    trialNotice = null;
    trialError = null;
    try {
      const result = await api.aiThresholdRollback(trial.id);
      trialNotice = result.message;
      await loadThreshold();
    } catch (e) {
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
      false-positive target on the tuning set, then checks it on a separate
      validation set. Only Apply Threshold changes the active cutoff.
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
          Benign domains • Tuning {fmt(threshold.readiness.tuning_benign)} of {fmt(threshold.readiness.required_benign)} minimum
          • Validation {fmt(threshold.readiness.holdout_benign)} of {fmt(threshold.readiness.required_benign)} minimum
        </span>
      </div>
    {/if}
    {#if isAdmin && threshold.verified_domains}
      <details style="margin-top: 10px">
        <summary>Verified domains ({fmt(threshold.verified_domains.length)})</summary>
        <p class="muted small">Add independently verified hostnames as trial evidence. These labels do not block, allow, or relabel DNS traffic.</p>
        <form onsubmit={(event) => { event.preventDefault(); saveEvidence(); }}>
          <label for="ai-threshold-domains">Hostnames, one per line</label>
          <textarea id="ai-threshold-domains" rows="3" bind:value={verifiedInput} disabled={evidenceBusy} style="display: block; width: min(100%, 440px); margin: 4px 0 8px"></textarea>
          <div class="row" style="gap: 8px; flex-wrap: wrap">
            <select aria-label="Verified label" bind:value={verifiedLabel} disabled={evidenceBusy}>
              <option value="benign">Benign</option>
              <option value="threat">Threat</option>
            </select>
            <button type="submit" class="secondary" disabled={evidenceBusy || !verifiedInput.trim()}>Save Verified Domains</button>
          </div>
        </form>
        {#if evidenceError}<p class="dialog-error" role="alert">{evidenceError}</p>{/if}
        {#if threshold.verified_domains.length}
          <div class="table-wrap" style="max-height: 240px; overflow: auto; margin-top: 8px">
            <table>
              <thead><tr><th>Hostname</th><th>Label</th><th>Actions</th></tr></thead>
              <tbody>
                {#each threshold.verified_domains as entry (entry.domain)}
                  <tr>
                    <td><code>{entry.domain}</code></td>
                    <td>{entry.threat ? 'Threat' : 'Benign'}</td>
                    <td><button type="button" class="secondary" aria-label={`Remove ${entry.domain}`} disabled={evidenceBusy} onclick={() => saveEvidence(entry.domain)}>Remove</button></td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </details>
    {/if}
    {#if trialNotice}<p class="muted" role="status" style="margin: 8px 0 0">{trialNotice}</p>{/if}
    {#if trialError}<p class="dialog-error" style="margin: 8px 0 0">{trialError}</p>{/if}
    {#if hiddenTrialCount}
      <label class="check" style="margin-top: 8px">
        <input type="checkbox" bind:checked={showUnsuccessfulTrials} />
        <span>Show older unsuccessful trials ({fmt(hiddenTrialCount)})</span>
      </label>
    {/if}
    {#if visibleTrials.length}
      <div class="table-wrap" style="margin-top: 10px">
        <table class="trials">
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
                <td class="muted nowrap" data-label="When">{stampTime(t.created_at, formatDate)}</td>
                <td class="muted evidence" data-label="Model" title={t.model || 'built in'}>{t.model || 'built in'}</td>
                <td class="num" data-label="Threshold" title={t.passed ? '' : t.report?.summary || ''}>
                  {percent(t.base_threshold)} → {percent(t.candidate)}
                </td>
                <td class="num" data-label="Target">{percent(t.fpr_target)}</td>
                <td class="result" data-label="Result">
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
                  <td class="num">
                    {#if t.in_force}
                      <button class="secondary" style="padding: 2px 8px; font-size: 0.75rem" title="Put back the threshold this trial replaced; the model is left alone" onclick={() => rollbackTrial(t)} disabled={!!trialBusy}>
                        {trialBusy === `rollback-${t.id}` ? 'Undoing...' : 'Undo Threshold'}
                      </button>
                    {:else if t.passed}
                      <button class="secondary" style="padding: 2px 8px; font-size: 0.75rem" title="Use this trial's threshold; the model is left alone" onclick={() => applyTrial(t)} disabled={!!trialBusy}>
                        {trialBusy === `apply-${t.id}` ? 'Applying...' : 'Apply Threshold'}
                      </button>
                    {:else}
                      <span class="muted">-</span>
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
  /* A phone cannot hold six columns side by side, and a sideways scroll hid
     the verdict, so each trial becomes a labelled block with every field
     still shown. */
  @media (max-width: 640px) {
    .trials thead { display: none; }
    .trials tr {
      display: block;
      padding: 10px 0;
      border-bottom: 1px solid var(--border);
    }
    .trials tr:last-child { border-bottom: none; }
    .trials td {
      display: flex;
      gap: 12px;
      justify-content: space-between;
      align-items: baseline;
      border: none;
      padding: 2px 0;
    }
    .trials td::before {
      content: attr(data-label);
      color: var(--muted);
      font-size: 0.78rem;
      font-weight: 600;
      flex: 0 0 auto;
    }
    /* The actions cell has no label: its buttons sit on their own line. */
    .trials td:not([data-label]) {
      justify-content: flex-end;
      padding-top: 8px;
    }
    .trials td:not([data-label])::before { content: none; }
    .trials .evidence { max-width: none; white-space: normal; overflow: visible; }
  }
</style>
