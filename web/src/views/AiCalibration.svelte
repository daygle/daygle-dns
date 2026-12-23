<script>
  import { api, formatApiError, getStoredUser } from '../api.js';
  import AiFeedback from './AiFeedback.svelte';
  import { canManageAi } from './aiWorkflow.js';
  const isAdmin = canManageAi(getStoredUser());
  let notice = $state(null);
  // Calibration is an action, not a stored setting: fit a map, apply it, or
  // go back to the uncalibrated score.
  let calibration = $state(null);
  let seen = null; // the answer it came with, for its version
  // `onchanged` tells the page that what the AI scores with was changed here.
  let { onchanged = () => {} } = $props();
  let calibrationBusy = $state(false);
  let calibrationError = $state(null);

  export async function loadCalibration() {
    try {
      calibration = seen = await api.aiCalibration();
    } catch (e) {
      calibrationError = formatApiError(e);
      calibration = null;
    }
  }

  async function fitCalibration() {
    if (!isAdmin || calibrationBusy) return;
    calibrationBusy = true;
    calibrationError = null;
    notice = null;
    try {
      const result = await api.aiCalibrationFit();
      if (result?.fitted === false || result?.accepted === false) {
        calibrationError = result?.reason || 'The fit was not accepted.';
      } else {
        notice = `Calibration ${result.version} was fitted and recorded on ${result.tuning_samples} tuning and ${result.holdout_samples} held-out sample(s). Apply it to put it in force.`;
      }
      await loadCalibration();
    } catch (e) {
      calibrationError = formatApiError(e);
    } finally {
      calibrationBusy = false;
    }
  }

  async function applyCalibration(version) {
    if (!confirm("Apply this calibration map and rescore stored verdicts?")) return;
    if (!isAdmin || calibrationBusy) return;
    calibrationBusy = true;
    calibrationError = null;
    notice = null;
    try {
      await api.aiCalibrationApply(seen, version);
      notice = `Calibration ${version} is in force; the stored verdicts were re-scored.`;
      await loadCalibration();
      onchanged();
    } catch (e) {
      await loadCalibration();
      calibrationError = formatApiError(e);
    } finally {
      calibrationBusy = false;
    }
  }

  async function disableCalibration() {
    if (!confirm("Disable calibration and compare uncalibrated scores instead?")) return;
    if (!isAdmin || calibrationBusy) return;
    calibrationBusy = true;
    calibrationError = null;
    notice = null;
    try {
      await api.aiCalibrationDisable(seen);
      notice = 'Calibration is off; the assessment score is compared directly, as before.';
      await loadCalibration();
      onchanged();
    } catch (e) {
      await loadCalibration();
      calibrationError = formatApiError(e);
    } finally {
      calibrationBusy = false;
    }
  }

  loadCalibration();
</script>

<AiFeedback {notice} />
  <div class="card" style="margin-top: 14px">
    <div class="spread" style="margin-bottom: 8px; gap: 8px; flex-wrap: wrap">
      <h3 style="margin: 0">Calibration</h3>
      {#if isAdmin}
        <div class="row" style="gap: 8px">
          <button onclick={fitCalibration} disabled={calibrationBusy || !calibration || calibration?.detector_active}>Fit a Map</button>
          <button class="secondary" onclick={disableCalibration} disabled={calibrationBusy || !calibration?.calibration_active}>Turn Off</button>
        </div>
      {/if}
    </div>
    <p class="muted small" style="margin: 0 0 10px">
      A map turns the assessment score into a calibrated probability. Fitting
      records one and measures it on a held-out fifth of the labelled evidence;
      nothing changes until a map is applied.
    </p>
    {#if calibration?.detector_active}
      <p class="muted small" style="margin: 0 0 10px">
        Not available while the Binary Threat Detector finds threats: maps are
        fitted to the category model's threat scores, so none is applied.
      </p>
    {/if}
    {#if calibrationError}
      <p role="alert" style="color: var(--danger); margin: 0 0 10px">{calibrationError}</p>
    {/if}
    {#if calibration}
      <table>
        <tbody>
          <tr>
            <td class="muted">In Force</td>
            <td>
              {#if calibration.active}
                <span class="pill ok">Active</span> {calibration.active.version}
                {#if calibration.active.metrics}
                  <span class="muted small">
                    - Brier {calibration.active.metrics.brier.toFixed(4)}, ECE {calibration.active.metrics.ece.toFixed(4)} on {calibration.active.metrics.samples} held-out name(s)
                  </span>
                {/if}
              {:else}
                Identity
                <span class="muted small">- the score is an assessment, not a calibrated probability</span>
              {/if}
            </td>
          </tr>
          <tr><td class="muted">Fitted For</td><td><code class="muted">{calibration.live_model}</code></td></tr>
        </tbody>
      </table>
      {#if calibration.candidates?.length}
        <table class="stacked-rows" style="margin-top: 10px">
          <thead>
            <tr>
              <th>Recorded Map</th>
              <th>Fitted For</th>
              <th class="num">Held-Out</th>
              <th class="num">Brier</th>
              <th class="num">ECE</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {#each calibration.candidates as candidate (candidate.version)}
              <tr>
                <td><span class="stack-label">Recorded Map</span><span class="stack-value">
                  <code>{candidate.version}</code>{#if candidate.active} <span class="pill ok">Active</span>{/if}
                </span></td>
                <td class="muted"><span class="stack-label">Fitted For</span><code class="muted">{candidate.source_model}</code></td>
                <td class="num"><span class="stack-label">Held-Out</span>{candidate.metrics?.samples ?? 0}</td>
                <td class="num"><span class="stack-label">Brier</span>{candidate.metrics ? candidate.metrics.brier.toFixed(4) : '-'}</td>
                <td class="num"><span class="stack-label">ECE</span>{candidate.metrics ? candidate.metrics.ece.toFixed(4) : '-'}</td>
                <td class="actions-cell">
                  {#if isAdmin && !candidate.active && candidate.metrics}
                    <button class="secondary" style="padding: 2px 8px" onclick={() => applyCalibration(candidate.version)} disabled={calibrationBusy}>Apply</button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else}
        <p class="muted">No map has been recorded yet.</p>
      {/if}
      {#if calibration.note}<p class="muted small">{calibration.note}</p>{/if}
    {:else}
      <p class="muted">Calibration status is unavailable.</p>
    {/if}
  </div>
