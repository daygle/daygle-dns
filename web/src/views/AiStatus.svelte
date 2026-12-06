<script>
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { onDestroy } from 'svelte';
  import { formatDateTime } from '../datetime.svelte.js';
  import { backendLabel, duration, percent, titleCase } from '../aiLabels.js';

  // `onOpenThreats()` opens the AI page's Threats tab; null for viewers.
  let { onOpenThreats = null } = $props();

  let status = $state(null);
  // When the scanner is not running: whether Settings has it turned on
  // (it then only needs a restart), or null when unknown.
  let enabledInSettings = $state(null);
  // Enabled filtering groups that override the global mode, split by the
  // override they chose.
  let aiEnforceGroups = $state([]);
  let aiRecordGroups = $state([]);
  const aiOverrides = $derived([
    ...aiEnforceGroups.map((name) => ({ name, label: 'Always Enforce' })),
    ...aiRecordGroups.map((name) => ({ name, label: 'Record Only' })),
  ]);
  let loading = $state(true);
  let error = $state(null);
  let notice = $state(null);

  // Calibration is an action, not a stored setting: fit a map, apply it, or
  // go back to the uncalibrated score.
  let calibration = $state(null);
  let calibrationBusy = $state(false);
  let calibrationError = $state(null);

  // Viewers are read-only; with sign-in off there is no stored user at all.
  const isAdmin = getStoredUser()?.role !== 'viewer';

  let rescanTimer = null;
  onDestroy(() => {
    clearTimeout(rescanTimer);
    clearTimeout(scanTimer);
  });

  // `quiet` refreshes the figures in place (after Scan Now) instead of
  // blanking the page to a loading state.
  let statusRequest = 0;
  async function load(quiet = false) {
    const request = ++statusRequest;
    loading = !quiet;
    error = null;
    try {
      const next = await api.aiStatus();
      if (request !== statusRequest) return;
      status = next;
      loadCalibration();
      api
        .blockingGroups()
        .then((groups) => {
          if (request !== statusRequest) return;
          const enabled = (groups || []).filter((g) => g.enabled);
          aiEnforceGroups = enabled
            .filter((g) => g.ai_mode === 'enforce')
            .map((g) => g.name);
          aiRecordGroups = enabled
            .filter((g) => g.ai_mode === 'train')
            .map((g) => g.name);
        })
        .catch(() => {});
    } catch (e) {
      if (request !== statusRequest) return;
      status = null;
      // 404 means the scanner is off: an empty state, not a failure.
      error = e.status === 404 ? null : formatApiError(e);
      if (e.status === 404) {
        const enabled = await api
          .config()
          .then((c) => !!c.ai?.enabled)
          .catch(() => null);
        if (request === statusRequest) enabledInSettings = enabled;
      }
    } finally {
      if (request === statusRequest) loading = false;
    }
  }

  let scanBusy = $state(false);
  let scanTimer = null;
  async function rescan() {
    notice = null;
    error = null;
    scanBusy = true;
    try {
      await api.aiRescan();
      notice = 'Scan started. The counts below update when it finishes.';
      clearTimeout(rescanTimer);
      rescanTimer = setTimeout(() => load(true), 3000);
    } catch (e) {
      error = formatApiError(e);
    } finally {
      // Debounce repeated clicks; the scan itself runs in the background.
      clearTimeout(scanTimer);
      scanTimer = setTimeout(() => (scanBusy = false), 3000);
    }
  }

  async function loadCalibration() {
    try {
      calibration = await api.aiCalibration();
    } catch {
      calibration = null;
    }
  }

  async function fitCalibration() {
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
    calibrationBusy = true;
    calibrationError = null;
    notice = null;
    try {
      await api.aiCalibrationApply(version);
      notice = `Calibration ${version} is in force; the stored verdicts were re-scored.`;
      await loadCalibration();
      await load(true);
    } catch (e) {
      calibrationError = formatApiError(e);
    } finally {
      calibrationBusy = false;
    }
  }

  async function disableCalibration() {
    calibrationBusy = true;
    calibrationError = null;
    notice = null;
    try {
      await api.aiCalibrationDisable();
      notice = 'Calibration is off; the assessment score is compared directly, as before.';
      await loadCalibration();
      await load(true);
    } catch (e) {
      calibrationError = formatApiError(e);
    } finally {
      calibrationBusy = false;
    }
  }

  function countFor(channel, key) {
    return status?.channel_status_counts?.[channel]?.[key] ?? 0;
  }

  function authorityStage(source) {
    const ceiling = status.authority[`${source}_stage`];
    const effective = status.authority.effective_stages?.[source];
    if (!effective) return `ceiling ${titleCase(ceiling)}`;
    return effective === ceiling
      ? titleCase(effective)
      : `${titleCase(effective)} (ceiling ${titleCase(ceiling)})`;
  }

  // One switch saves at a time: a second click while a save is in flight
  // would race it (and the last response would not necessarily win).
  let switching = $state(false);

  // Save one switch, say what it now does, and put the page back the way
  // the server has it if the save fails.
  async function saveSwitch(body, apply, message) {
    if (switching) return;
    switching = true;
    notice = null;
    error = null;
    try {
      await api.updateSettings(body);
      if (apply) status = { ...status, ...apply };
      notice = message;
      if (!apply) await load(true);
    } catch (e) {
      error = formatApiError(e);
      await load(true);
    } finally {
      switching = false;
    }
  }

  // The switches that are plain `ai` settings, with what each one now does.
  const SWITCHES = {
    fetch_pages: [
      'Page reading is on.',
      'Page reading is off.',
    ],
  };

  function setSwitch(key, value) {
    const [on, off] = SWITCHES[key];
    return saveSwitch({ ai: { [key]: value } }, { [key]: value }, value ? on : off);
  }

  function setPageRule(value) {
    return saveSwitch(
      { ai: { page_rule: value } },
      { page_rule: value },
      value === 'decide'
        ? 'Reading rule: Decide. Pages can raise or lower confidence (sites can fool this).'
        : value === 'corroborate'
          ? 'Reading rule: Corroborate. Pages can only raise confidence.'
          : 'Reading rule: Evidence only. Pages are recorded, nothing else changes.',
    );
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }

  const enforcing = $derived(status?.mode === 'enforce');
  const blockable = $derived(Object.entries(status?.blockable_counts || {}));
  const blockableTotal = $derived(blockable.reduce((sum, [, n]) => sum + n, 0));
  // The heuristic rules score at most 35%, below any allowed threshold (a
  // verifier behind them corroborates, it does not lift them that far).
  // Only the threat channel auto-blocks, so only its pipeline matters: the
  // combined `backend` name starts with the categorizer's.
  const heuristicOnly = $derived(
    !!(status?.threat_backend ?? status?.backend)?.startsWith('heuristic'),
  );
  // Turned off in Settings while running: nothing is classified or blocked.
  const switchedOff = $derived(status?.enabled === false);
  // A threat feed listing corroborates a verdict at blocking confidence, so
  // with feeds downloaded and evidence on, even the heuristic rules can block
  // a listed domain they flagged.
  const feedsCanBlock = $derived(
    !!status?.network_evidence &&
      !!status?.threat_feeds &&
      (status?.threat_feed_status || []).some((f) => f.entries > 0),
  );

  load();
</script>

{#if notice}
  <div class="card" role="status" style="border-color: var(--ok); margin-bottom: 14px">{notice}</div>
{/if}
{#if error}
  <div class="card" role="alert" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{error}</div>
{/if}

{#if loading}
  <div class="card">
    <p class="muted">Loading...</p>
  </div>
{:else if !status}
  <div class="card">
    {#if enabledInSettings}
      <h3 style="margin: 0 0 10px">AI Scanner Starts After a Restart</h3>
      <p class="muted" style="margin: 0">
        The scanner is turned on in the Settings tab but was off when the
        service started. Restart the service to start it.
      </p>
    {:else}
      <h3 style="margin: 0 0 10px">AI Scanner Is Off</h3>
      <p class="muted" style="margin: 0">
        No domains are being classified. Turn the scanner on in the Settings
        tab; it starts after the next restart.
      </p>
    {/if}
  </div>
{:else}
  {#if switchedOff}
    <div class="card warn" style="margin-bottom: 14px">
      <strong>The AI scanner is turned off.</strong>
      It is not classifying domains or blocking any. The classifications and
      threats below are from before; turn it back on in the Settings tab.
    </div>
  {:else if enforcing && heuristicOnly && !feedsCanBlock}
    <div class="card warn" style="margin-bottom: 14px">
      <strong>Nothing can be auto-blocked yet.</strong>
      No trained model is installed, and the built-in rules are never
      confident enough to block. Install a model on the Tuning tab, or turn
      on both Outside Evidence switches.
    </div>
  {:else if enforcing && heuristicOnly}
    <div class="card warn" style="margin-bottom: 14px">
      <strong>Only feed-confirmed threats can be auto-blocked.</strong>
      No trained model is installed, so only threats a feed lists can block.
      Install a model on the Tuning tab to block more.
    </div>
  {/if}

  <div class="grid">
    <div class="card stat" title="Global threat block eligibility before client filtering rules">
      <div class="muted">{enforcing && !switchedOff ? 'Threat Block Eligible' : 'Would Auto-Block'}</div>
      <div class="big">{fmt(enforcing && !switchedOff ? status.snapshot_len : blockableTotal)}</div>
    </div>
    <div class="card stat">
      <div class="muted">Waiting to Classify</div>
      <div>Categories <strong>{fmt(countFor('content', 'pending'))}</strong></div>
      <div>Threats <strong>{fmt(countFor('threat', 'pending'))}</strong></div>
    </div>
    <div class="card stat">
      <div class="muted">Classified</div>
      <div>Categories <strong>{fmt(countFor('content', 'classified'))}</strong></div>
      <div>Threats <strong>{fmt(countFor('threat', 'classified'))}</strong></div>
    </div>
    <div class="card stat" title="No verdict or a score below the corresponding channel’s floor">
      <div class="muted">Skipped (Low or No Signal)</div>
      <div>Categories <strong>{fmt(countFor('content', 'skipped'))}</strong></div>
      <div>Threats <strong>{fmt(countFor('threat', 'skipped'))}</strong></div>
    </div>
  </div>

  <div class="two-col">
    <div class="card">
      <div class="spread" style="margin-bottom: 10px; gap: 8px; flex-wrap: wrap">
        <h3 style="margin: 0">Scanner</h3>
        <div class="row" style="gap: 8px">
          {#if isAdmin}
            <button onclick={rescan} disabled={scanBusy || switchedOff} title={switchedOff ? 'Turn the scanner on first' : 'Run a scan cycle now instead of waiting for the next one'}>Scan Now</button>
          {/if}
        </div>
      </div>
      <table>
        <tbody>
          <tr>
            <td class="muted">Mode</td>
            <td>
              {#if switchedOff}
                <span class="pill">Off</span>
              {:else}
                <span class="pill" class:ok={enforcing}>
                  {enforcing ? 'Enforce (Auto-Block)' : 'Train (Record Only)'}
                </span>
              {/if}
            </td>
          </tr>
          {#if status.content_backend && status.threat_backend && status.content_backend !== status.threat_backend}
            <tr><td class="muted">Categories</td><td>{backendLabel(status.content_backend)}</td></tr>
            <tr><td class="muted">Threats</td><td>{backendLabel(status.threat_backend)}</td></tr>
          {:else}
            <tr><td class="muted">Classifier</td><td>{backendLabel(status.threat_backend || status.backend)}</td></tr>
          {/if}
          <tr><td class="muted">Scans</td><td>Every {duration(status.scan_interval_secs)} · {status.workers} Worker{status.workers === 1 ? '' : 's'}</td></tr>
          <tr><td class="muted">Block Threshold</td><td>{percent(status.block_threshold)} {status.fusion === 'decide' ? 'Threat Score' : 'Confidence'}</td></tr>
          <tr>
            <td class="muted">Signal Fusion</td>
            <td>
              {titleCase(status.fusion || 'monitor')}
              <span class="muted small">
                {status.fusion === 'decide'
                  ? '- the fused score is the assessment the gate compares'
                  : status.fusion === 'off'
                    ? '- observations recorded, nothing fused'
                    : '- fused score recorded beside the verdict, not deciding'}
              </span>
            </td>
          </tr>
          <tr>
            <td class="muted">Calibration</td>
            <td>
              {#if status.calibration_version}
                <span class="pill ok">Active</span> {status.calibration_version}
              {:else}
                Identity
                <span class="muted small">- the score is an assessment, not a calibrated probability</span>
              {/if}
            </td>
          </tr>
          <tr>
            <td class="muted">Enforcement Authority</td>
            <td>
              {#if status.authority && status.authority.enabled}
                Per source
                <span class="muted small">
                  Feed {authorityStage('feed')} · Model {authorityStage('model')}
                </span>
              {:else}
                Off
                <span class="muted small">- the mode above decides what may block</span>
              {/if}
            </td>
          </tr>
          <tr>
            <td class="muted">Labels Treated as Threats</td>
            <td>
              {#each status.active_threat_labels || status.threat_labels || status.auto_block_categories || [] as c (c)}
                <span class="pill">{titleCase(c)}</span>{' '}
              {:else}
                <span class="muted">None</span>
              {/each}
            </td>
          </tr>
          <tr>
            <td class="muted">Applies To</td>
            <td>
              {#each aiOverrides as o (o.name)}
                <span class="pill" style="margin-right: 4px">{o.name}: {o.label}</span>
              {:else}
                All Clients
              {/each}
              <div class="muted small">Change this per group under Clients → Filtering Groups.</div>
            </td>
          </tr>
          <tr>
            <td class="muted">Re-Checked After</td>
            <td>{duration(status.threat_ttl_secs)} (Threats) · {duration(status.category_ttl_secs)} (Classifications)</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <div class="spread" style="margin-bottom: 4px; gap: 8px; flex-wrap: wrap">
        <h3 style="margin: 0">{enforcing && !switchedOff ? 'Threat Block Eligibility' : 'Would Auto-Block'}</h3>
      </div>
      <p class="muted small" style="margin: 0 0 10px">
        Threats eligible for auto-blocking under the scanner rules. Client filtering groups can change the outcome.
      </p>
      {#if blockable.length}
        <table>
          <thead>
            <tr><th>Category</th><th class="num">Domains</th></tr>
          </thead>
          <tbody>
            {#each blockable as [category, n] (category)}
              <tr>
                <td>{titleCase(category)}</td>
                <td class="num">{fmt(n)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else}
        <p class="muted">None.</p>
      {/if}
    </div>
  </div>

  <div class="card" style="margin-top: 14px">
    <div class="spread" style="margin-bottom: 8px; gap: 8px; flex-wrap: wrap">
      <h3 style="margin: 0">Calibration</h3>
      {#if isAdmin}
        <div class="row" style="gap: 8px">
          <button onclick={fitCalibration} disabled={calibrationBusy || calibration?.detector_active}>Fit a Map</button>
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
      <p style="color: var(--danger); margin: 0 0 10px">{calibrationError}</p>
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

  <div class="card" style="margin-top: 14px">
    <div class="spread" style="margin-bottom: 8px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">Page Content</h3>
      {#if isAdmin}
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.fetch_pages}
            onchange={(event) => setSwitch('fetch_pages', event.currentTarget.checked)}
            disabled={switching}
          />
          <span>Read Pages</span>
        </label>
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <span>Reading rule</span>
          <select
            value={status.page_rule || 'corroborate'}
            onchange={(event) => setPageRule(event.currentTarget.value)}
            disabled={switching}
          >
            <option value="evidence">Evidence only</option>
            <option value="corroborate">Corroborate</option>
            <option value="decide">Decide</option>
          </select>
        </label>
      {/if}
    </div>
    <p class="muted help" style="margin: 0 0 6px">
      Reads the home page of each flagged domain and records what it says,
      and categorizes domains the AI is unsure of from their page. On by
      default; turn it off if this server must not contact the sites your
      network visits.
    </p>
    {#if onOpenThreats}
      <p class="muted help" style="margin: 0 0 6px">
        To see what the AI made of one domain, check it under
        <button type="button" class="link" onclick={onOpenThreats}>Check a Domain</button>
        on the Threats tab.
      </p>
    {/if}
    <details class="how" style="margin: 0 0 10px">
      <summary class="muted">How the reading rule works</summary>
      <ul class="how-list muted">
        <li><strong>Evidence only:</strong> records what the page says.
          Nothing else changes.</li>
        <li><strong>Corroborate</strong> (default): a page that looks like a threat
          raises the confidence. It never lowers it.</li>
        <li><strong>Decide:</strong> also lowers the confidence when the page
          looks ordinary. The site writes its own page, so it can fool this.</li>
        <li>Readings below {Math.round((status.page_confidence_floor ?? 0.6) * 100)}%
          confidence are ignored. Up to {fmt(status.page_candidates_per_scan || 0)}
          pages per scan, {fmt(status.page_fetch_timeout_secs || 0)}s each;
          private and local addresses are never fetched.</li>
        <li>Page text is kept to train a page model that learns what threat
          pages look like. It can only strengthen a threat reading, never hide one.</li>
        <li>A domain the AI is unsure how to categorize (below 50%) takes the
          category its page clearly states. Those labels are never trained on,
          and never make or clear a threat.</li>
      </ul>
    </details>
    {#if status.page_model?.last}
      <p class="muted" style="margin: 0; font-size: 0.85rem">
        Page-text model {status.page_model.active ? 'in use' : 'not in use'}:
        trained {formatDateTime(status.page_model.last.trained_at * 1000)} on
        {fmt(status.page_model.last.pages)} pages, {fmt(status.page_model.last.held_out_right)} of
        {fmt(status.page_model.last.held_out)} held-out pages right (phrase list
        {fmt(status.page_model.last.phrase_table_right)}).
      </p>
    {/if}
  </div>

{/if}

<style>
  .grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
  }
  @media (max-width: 900px) {
    .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  /* One column on a phone: two 1.6rem figures side by side wrap their
     captions onto three lines. */
  @media (max-width: 560px) {
    .grid { grid-template-columns: 1fr; }
  }
  .link {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    cursor: pointer;
    font: inherit;
    text-decoration: underline;
  }
  .stat .big { font-size: 1.6rem; font-weight: 700; margin-top: 6px; }
  .two-col {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 12px;
    margin-top: 14px;
  }
  .warn { border-color: var(--warn); }
  .small { font-size: 0.85rem; }
  .how summary { cursor: pointer; font-size: 0.85rem; }
  .how-list { margin: 6px 0 0; padding-left: 18px; font-size: 0.85rem; line-height: 1.45; }
  .how-list li { margin: 3px 0; }
</style>
