<script>
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { formatDateTime } from '../datetime.svelte.js';
  import { detectorCheck, duration, retrainDeclined, sentence, titleCase } from '../aiLabels.js';

  // Retraining, trials and rollbacks: what the AI learns from, and how a new
  // model replaces the current one without breaking anything.
  let status = $state(null);
  let seen = null; // the last answer, for its version: `status` may be ahead of it
  let loading = $state(true);
  let notice = $state(null);
  let error = $state(null);
  let switching = $state(false);
  let retraining = $state(false);
  let rollingBack = $state(false);
  let detectorRetraining = $state(false);
  let detectorRollingBack = $state(false);
  // The classifier itself is a binary name model (not the threat detector
  // running beside a category model): its candidates always run a trial.
  const binaryClassifier = $derived(
    (status?.threat_backend || '').startsWith('fasttext-binary') &&
      !status?.learned_model?.detector?.active,
  );

  const readinessLabels = {
    autonomy_off: 'Autonomy Off',
    retraining_off: 'Automatic Retraining Off',
    validating: 'New Model on Trial',
    paused_after_trial: 'Retraining Paused After a Rejected Trial or Rollback',
    waiting_for_evidence: 'Waiting for Independently Validated Training Evidence',
    build_failed: 'Last Retrain Rejected',
    scheduled: 'Waiting for the Next Scheduled Retrain',
  };

  // Viewers are read-only; with sign-in off there is no stored user at all.
  const isAdmin = getStoredUser()?.role !== 'viewer';

  async function load(quiet = false) {
    if (!quiet) loading = true;
    error = null;
    try {
      status = seen = await api.aiStatus();
    } catch (e) {
      status = null;
      // 404 means the scanner is off: an empty state, not a failure.
      error = e.status === 404 ? null : formatApiError(e);
    } finally {
      loading = false;
    }
  }

  async function saveSwitch(save, apply, message, reload = false) {
    if (switching) return;
    switching = true;
    notice = null;
    error = null;
    // Shown at once: a switch left as it was clicked would not follow when it
    // is put back after a failure.
    const before = status;
    status = { ...status, ...apply };
    try {
      await save();
      notice = message;
      if (reload) await load(true);
    } catch (e) {
      const failed = formatApiError(e);
      status = before;
      await load(true);
      error = failed;
    } finally {
      switching = false;
    }
  }

  const SWITCHES = {
    auto_retrain: [
      'Automatic retraining is on.',
      'Automatic retraining is off. The current model stays as it is.',
    ],
    trial_new_models: [
      'New models are now trialled before they replace the current one.',
      'New models now go live straight away. Use Restore Previous Model if needed.',
    ],
    binary_threat_detector: [
      'The binary threat detector now finds threats. The category model keeps naming sites. Stored verdicts are re-checked a batch per scan.',
      'The category model finds threats again. Stored verdicts are re-checked a batch per scan.',
    ],
    learn_negatives: [
      'Your "not a threat" marks will now train the model. Turn this off if it starts missing threats.',
      'Your "not a threat" marks no longer train the model. They still stop blocks.',
    ],
  };

  function setSwitch(key, value) {
    const [on, off] = SWITCHES[key];
    // The detector switch changes the model that finds threats.
    const reload = key === 'binary_threat_detector';
    return saveSwitch(() => api.changeAiSwitch(key, value), { [key]: value }, value ? on : off, reload);
  }

  function setVerifier(value) {
    // The verifier's file and the threat channel change on the server, so
    // the page reloads what it reports instead of guessing.
    return saveSwitch(
      () => api.changeAiSwitch('verifier_enabled', value),
      { verifier_enabled: value },
      value
        ? 'The verifier now double-checks every threat.'
        : 'The verifier is off.',
      true,
    );
  }

  // `[updates]` is replaced as a unit by the API, so the whole section is
  // sent back, as it is now, with the one field changed.
  function setAutoRefreshModels(value) {
    return saveSwitch(
      () => api.changeSettings(({ updates }) => ({ updates: { ...updates, auto_refresh_models: value } })),
      { auto_refresh_models: value },
      value
        ? 'New shipped models will install automatically.'
        : 'Shipped models now update only when you choose.',
    );
  }

  async function rollbackModel() {
    rollingBack = true;
    error = null;
    notice = null;
    try {
      const result = await api.aiRollback(seen);
      notice = result?.message || 'The previous model is in use again.';
      await load(true);
    } catch (e) {
      await load(true);
      error = formatApiError(e);
    } finally {
      rollingBack = false;
    }
  }

  async function retrain() {
    retraining = true;
    error = null;
    notice = null;
    try {
      const result = await api.aiRetrain();
      notice = `Retrained from ${fmt(result.examples)} examples. The new model is in use now.`;
      await load(true);
    } catch (e) {
      notice = retrainDeclined(e, 'model');
      if (!notice) error = formatApiError(e);
    } finally {
      retraining = false;
    }
  }

  async function retrainDetector() {
    detectorRetraining = true;
    error = null;
    notice = null;
    try {
      const result = await api.aiDetectorRetrain();
      notice = result?.message || 'The threat detector retrained.';
      await load(true);
    } catch (e) {
      notice = retrainDeclined(e, 'threat detector');
      if (!notice) error = formatApiError(e);
    } finally {
      detectorRetraining = false;
    }
  }

  async function rollbackDetector() {
    detectorRollingBack = true;
    error = null;
    notice = null;
    try {
      const result = await api.aiDetectorRollback(seen);
      notice = result?.message || 'The previous threat detector is back.';
      await load(true);
    } catch (e) {
      await load(true);
      error = formatApiError(e);
    } finally {
      detectorRollingBack = false;
    }
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }

  load();
</script>

{#if status}
  <div class="card" style="margin-bottom: 14px">
    <div class="spread" style="margin-bottom: 8px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">Model Maintenance</h3>
      {#if isAdmin}
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.auto_retrain}
            onchange={(event) => setSwitch('auto_retrain', event.currentTarget.checked)}
            disabled={switching}
          />
          <span>Retrain Automatically</span>
        </label>
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.learn_negatives}
            onchange={(event) => setSwitch('learn_negatives', event.currentTarget.checked)}
            disabled={switching}
          />
          <span>Learn "Not a Threat"</span>
        </label>
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.trial_new_models || binaryClassifier}
            onchange={(event) => setSwitch('trial_new_models', event.currentTarget.checked)}
            disabled={switching || binaryClassifier}
          />
          <span>{binaryClassifier
            ? 'Binary candidates always run a trial'
            : 'Trial New Models First'}</span>
        </label>
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem" title="A separate threat-or-not model finds threats, while the category model keeps naming sites">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.binary_threat_detector}
            onchange={(event) => setSwitch('binary_threat_detector', event.currentTarget.checked)}
            disabled={switching}
          />
          <span>Enable Binary Threat Detection</span>
        </label>
        {#if status.verifier_supported === false}
          <label class="row muted" style="gap: 6px; align-items: center; font-size: 0.85rem" title="This build has no ONNX support. The threat feeds and evidence checks stand in for it.">
            <input type="checkbox" style="width: auto" checked={false} disabled />
            <span>Second Opinion (Verifier) - not in this build</span>
          </label>
        {:else if status.verifier_installed || status.verifier_enabled}
          <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem" title="A second AI model double-checks every threat">
            <input
              type="checkbox"
              style="width: auto"
              checked={!!status.verifier_enabled}
              onchange={(event) => setVerifier(event.currentTarget.checked)}
              disabled={switching}
            />
            <span>Second Opinion (Verifier)</span>
            {#if status.verifier_enabled && status.verifier_running === false}
              <span class="pill" title="Configured, but the threat channel is not running it: check the server log for why the model did not load">Not Running</span>
            {/if}
          </label>
        {/if}
        <label class="row" style="gap: 6px; align-items: center; font-size: 0.85rem">
          <input
            type="checkbox"
            style="width: auto"
            checked={!!status.auto_refresh_models}
            onchange={(event) => setAutoRefreshModels(event.currentTarget.checked)}
            disabled={switching}
          />
          <span>Install New Shipped Models</span>
        </label>
      {/if}
    </div>
    <p class="muted help" style="margin: 0 0 6px">
      The AI retrains itself on a schedule. A new model replaces the current
      one only if it proves at least as good.
    </p>
    {#if notice}<p class="muted" role="status" style="margin: 0 0 6px">{notice}</p>{/if}
    {#if error}<p class="dialog-error" role="alert" style="margin: 0 0 6px">{error}</p>{/if}
    <details class="how" style="margin: 0 0 10px">
      <summary class="muted">How retraining stays safe</summary>
      <ul class="how-list muted">
        <li><strong>Learns from:</strong> your corrections, and its own verdicts
          only when something independent (such as a threat feed) agrees.
          Threat-feed lists themselves are matched directly, not learned.</li>
        <li><strong>Tested first:</strong> a new model must still catch held-out
          threats and must not flag domains your network uses every day.</li>
        <li><strong>Trial New Models First:</strong> the new model shadows the
          current one for a while and is only switched in if it did as well.
          A failed model changes nothing and raises an alert.</li>
        <li><strong>Watched after going live:</strong> for 3 days, a new model
          that starts blocking far more, or gets 3 "not a threat" marks, is
          rolled back automatically and you are alerted.</li>
        <li><strong>Learn "Not a Threat":</strong> your "not a threat" marks also
          train the model. Turn off if it starts missing threats.</li>
        <li><strong>Enable Binary Threat Detection</strong> runs a separate threat-or-not
          model while the category model keeps naming sites. Set Allow Binary Threat Blocking
          on the Threats tab to control blocking separately. The detector
          catches more new threats that no feed lists yet, and flags a few more
          ordinary sites. It retrains on its own, and a new version goes live
          only if it catches no fewer unseen feed names and flags no more of
          your network's sites and popular sites.</li>
        <li><strong>Install New Shipped Models:</strong> updated models from new
          releases install automatically, after the same checks.</li>
        <li><strong>Retrain Now</strong> skips the trial and goes live at once;
          <strong>Restore Previous Model</strong> undoes it.</li>
      </ul>
    </details>
    {#if status.autonomy_readiness}
      {@const readiness = status.autonomy_readiness}
      <section aria-label="Learning and enforcement progress" style="margin: 12px 0">
        <p><strong>{readinessLabels[readiness.state] || 'Learning Status Unavailable'}</strong></p>
        {#if ['waiting_for_evidence', 'build_failed'].includes(readiness.state) && readiness.last_attempt?.detail}
          <p class="muted">{sentence(readiness.last_attempt.detail)}</p>
        {/if}
        {#if readiness.state === 'paused_after_trial' && status.learned_model?.trial?.last_outcome}
          <p class="muted">{sentence(status.learned_model.trial.last_outcome)}</p>
        {/if}
        {#if readiness.enforcement_holds.global_record_only}
          <p class="muted">The default AI mode is Train. Filtering group overrides can change that mode.</p>
        {/if}
        {#if readiness.enforcement_holds.binary_starter}
          <p class="muted">{status.learned_model?.detector?.active
            ? 'Starter detector findings are recorded but never block. That changes once a retrained detector passes its checks.'
            : 'Starter name findings stay in monitor mode until a candidate passes validation.'}</p>
        {/if}
        {#if status.monitor_page_discovery && readiness.enforcement_holds.page_policy}
          <p class="muted">Page findings are held below enforcement by the current page settings.</p>
        {/if}
        {#if readiness.accuracy}
          <p class="muted" style="margin: 6px 0">
            {#if readiness.accuracy.estimate != null}
              Accuracy over the last {fmt(readiness.accuracy.window_days)} days:
              {Math.round(readiness.accuracy.estimate * 100)}% of {fmt(readiness.accuracy.confirmed + readiness.accuracy.contradicted)}
              checked findings were later confirmed independently (a threat feed, a registry takedown or Google Safe Browsing) (95% range
              {Math.round(readiness.accuracy.low * 100)}%–{Math.round(readiness.accuracy.high * 100)}%);
              {fmt(readiness.accuracy.open)} cannot be checked yet.
            {:else}
              None of the AI's own findings could be checked against independent evidence yet
              ({fmt(readiness.accuracy.open)} waiting).
            {/if}
            {#if readiness.accuracy.held}
              Checking is paused: {readiness.accuracy.held.replace(/\.$/, '')}.
            {/if}
          </p>
        {/if}
        {#if readiness.live_shadow}
          {@const shadow = readiness.live_shadow}
          <details style="margin: 6px 0">
            <summary>Live Shadow Policy · {fmt(shadow.additional_blocks)} additional block matches</summary>
            <p class="muted">
              {fmt(shadow.queries)} queries reached the AI policy.
              The proposed policy matched {fmt(shadow.threat_matches)} threat decisions
              and {fmt(shadow.category_matches)} category decisions.
              These are query counts, including repeat requests.
            </p>
            <p class="muted">Model threat observed {shadow.model_observed ? 'yes' : 'no'} · Page threat observed {shadow.page_observed ? 'yes' : 'no'}</p>
          </details>
        {/if}
        {#if readiness.category_validation}
          {@const validation = readiness.category_validation}
          <details style="margin: 6px 0">
            <summary>Category Validation{validation.waiting ? ' · Waiting for evidence' : ''}</summary>
            {#if !validation.waiting}
              <p class="muted">
                Informational labels {validation.informational.passed ? 'passed' : 'below the validation target'}.
                {fmt(validation.informational.errors)} errors across {fmt(validation.informational.decisions)}
                decisions from {fmt(validation.validation_roots)} validation domains.
              </p>
              <ul style="padding-left: 18px; margin: 4px 0">
                {#each Object.entries(validation.filtering) as [label, result] (label)}
                  <li>{titleCase(label)} · {result.passed ? 'Filtering eligible' : 'Filtering held'} · {fmt(result.errors)} of {fmt(result.decisions)} decisions incorrect</li>
                {/each}
              </ul>
            {/if}
          </details>
        {/if}
        {#each [
          { title: 'Skipped Threat Audit', audit: readiness.skipped_threat_audit },
          { title: 'Disputed Threat Audit', audit: readiness.disputed_threat_audit },
          { title: 'Allowed Recursive Traffic Audit', audit: readiness.allowed_traffic_audit },
        ] as { title, audit } (title)}
          {#if audit}
          <details style="margin: 6px 0">
            <summary>{title} · {fmt(audit.matched)} feed matches</summary>
            <p class="muted">
              Over {fmt(audit.window_days)} days, {fmt(audit.sampled)} sampled names had
              {fmt(audit.matched)} threat-list matches and {fmt(audit.unresolved)} unresolved results.
              Up to {fmt(audit.daily_limit)} names are sampled per UTC day.
              Checks begin the next day. A missing listing leaves a name unresolved.
            </p>
            {#if audit.held}
              <p class="muted">Checking is paused while {audit.held.replace(/\.$/, '')}.</p>
            {/if}
            {#if audit.recent_matches.length}
              <ul style="padding-left: 18px; margin: 4px 0">
                {#each audit.recent_matches as match (match.domain + ':' + match.sampled_at)}
                  <li>
                    <span style="overflow-wrap: anywhere">{match.domain}</span>
                    <div class="muted">{match.evidence} · {formatDateTime(match.matched_at * 1000)}</div>
                    {#if match.scoring_version}
                      <div class="muted" style="overflow-wrap: anywhere">Scoring version {match.scoring_version}</div>
                    {/if}
                  </li>
                {/each}
              </ul>
            {/if}
          </details>
          {/if}
        {/each}
        {#if readiness.hacked_subdomains?.findings?.length}
          <div style="margin: 6px 0">
            <strong>Possible Hacked Subdomains</strong>
            <span class="muted">(Monitor only: recorded, never blocked.)</span>
            <ul style="padding-left: 18px; margin: 4px 0">
              {#each readiness.hacked_subdomains.findings as finding (finding.domain)}
                <li>
                  <span style="overflow-wrap: anywhere">{finding.domain}</span>
                  {#if finding.listed_by_feed}<span class="pill tag">Listed by a Threat Feed</span>{/if}
                  <div class="muted">{finding.evidence} · {formatDateTime(finding.inspected_at * 1000)}</div>
                </li>
              {/each}
            </ul>
          </div>
        {/if}
        {#if readiness.authority?.length}
          <ul style="padding-left: 18px">
            {#each readiness.authority as decision (decision.source)}
              <li>
                <strong>{titleCase(decision.source)} · {titleCase(decision.effective)}</strong>
                <span class="muted">(Configured {readiness.advancement ? 'Ceiling' : 'Stage'}: {titleCase(decision.configured)})</span>
                <div class="muted">{sentence(decision.reason)}</div>
                {#if decision.next_review_target != null}
                  <div class="muted">
                    Current scoring version: {fmt(decision.confirmed_reviews + decision.corrected_reviews)}
                    of {fmt(decision.next_review_target)} reviews toward the next stage.
                  </div>
                {/if}
                {#if decision.source === 'model' && (decision.confirmed_outcomes || decision.contradicted_outcomes)}
                  <div class="muted">
                    Checked against independent evidence (last 90 days): {fmt(decision.confirmed_outcomes)} confirmed
                    independently, {fmt(decision.contradicted_outcomes)} contradicted.
                  </div>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
      </section>
    {/if}
    {@render maintained('Classifier', status.learned_model)}
    {@render detector(status.learned_model?.detector)}
    {#if isAdmin}
      <p class="muted" style="font-size: 0.8rem; margin: 6px 0 0">
        Scheduled retrains run at most every {duration(status.retrain_interval_secs)} when automatic retraining is on.
      </p>
    {/if}
  </div>
{/if}

{#snippet maintained(title, m)}
  {#if m}
    <div style="border-top: 1px solid var(--border); padding-top: 8px; margin-top: 8px">
      <p style="margin: 0 0 6px; font-size: 0.9rem"><strong>{title}</strong>
        {#if m.active}
          <span class="pill ok">Retrained Model Live</span>
        {:else}
          <span class="pill">Configured Model Live</span>
        {/if}
        {#if m.trial?.ends_at}
          <span class="pill">Candidate on Trial until {formatDateTime(m.trial.ends_at * 1000)}</span>
        {/if}
        {#if m.watch?.until}
          <span class="pill" title="This model went live on its own. If it blocks far more than before, or you mark 3 of its new detections 'not a threat', the previous model comes back automatically.">Watched until {formatDateTime(m.watch.until * 1000)}</span>
        {/if}
      </p>
      {#if m.present}
        <p class="muted" style="margin: 0 0 6px; font-size: 0.85rem">
          <code>{m.path}</code>
          {#if m.last?.trained_at}
            - retrained {formatDateTime(Date.parse(m.last.trained_at))}
          {/if}
          {#if m.last}
            from {fmt(m.last.examples)} examples across {fmt(m.last.labels)} labels
            {#if m.last.unconfirmed}({fmt(m.last.unconfirmed)} unconfirmed verdicts left out){/if}
          {/if}
        </p>
      {/if}
      {#if m.trial?.retry_after && m.trial.retry_after * 1000 > Date.now()}
        <p class="muted" style="margin: 0 0 6px; font-size: 0.85rem">
          Retraining paused after a rejected candidate; it resumes {formatDateTime(m.trial.retry_after * 1000)}.
        </p>
      {/if}
      {#if m.trial?.history?.length}
        <details style="margin: 0 0 6px; font-size: 0.85rem">
          <summary class="muted">Trial history ({m.trial.history.length})</summary>
          <ul style="margin: 4px 0 0 18px; padding: 0">
            {#each m.trial.history as entry (entry.at + entry.outcome)}
              <li><span class="muted">{formatDateTime(entry.at * 1000)}</span> - {sentence(entry.outcome)}</li>
            {/each}
          </ul>
        </details>
      {/if}
      {#if isAdmin}
        <div class="row" style="gap: 8px; flex-wrap: wrap">
          <button class="secondary" onclick={retrain} disabled={retraining}>
            {retraining ? 'Retraining...' : 'Retrain Now'}
          </button>
          {#if m.previous}
            <button class="secondary" onclick={rollbackModel} disabled={rollingBack} title="Restore the model the last retrain or promotion replaced">
              {rollingBack ? 'Restoring...' : 'Restore Previous Model'}
            </button>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
{/snippet}

{#snippet detector(d)}
  {#if d && (d.enabled || d.present)}
    <div style="border-top: 1px solid var(--border); padding-top: 8px; margin-top: 8px">
      <p style="margin: 0 0 6px; font-size: 0.9rem"><strong>Binary Threat Detector</strong>
        {#if !d.active}
          <span class="pill">Off</span>
        {:else if d.present}
          <span class="pill ok">Retrained Detector Live</span>
        {:else}
          <span class="pill" title="Starter findings are recorded but never block">Starter Detector Live</span>
        {/if}
      </p>
      {#if d.last}
        <p class="muted" style="margin: 0 0 6px; font-size: 0.85rem">
          <code>{d.path}</code>
          - retrained {formatDateTime(d.last.at * 1000)} from
          {fmt(d.last.stats?.threats)} confirmed threats and {fmt(d.last.stats?.ordinary)} ordinary names
        </p>
        {#if d.last.checks?.length}
          <details style="margin: 0 0 6px; font-size: 0.85rem">
            <summary class="muted">Checks it passed before going live ({d.last.checks.length})</summary>
            <ul style="margin: 4px 0 0 18px; padding: 0">
              {#each d.last.checks as check (check)}
                <li>{detectorCheck(check)}</li>
              {/each}
            </ul>
          </details>
        {/if}
      {:else}
        <p class="muted" style="margin: 0 0 6px; font-size: 0.85rem">
          Not retrained yet. It needs threats your network confirmed independently,
          such as threat feed listings and page readings.
        </p>
      {/if}
      {#if isAdmin}
        <div class="row" style="gap: 8px; flex-wrap: wrap">
          <button class="secondary" onclick={retrainDetector} disabled={detectorRetraining}>
            {detectorRetraining ? 'Retraining...' : 'Retrain Detector Now'}
          </button>
          {#if d.previous}
            <button class="secondary" onclick={rollbackDetector} disabled={detectorRollingBack} title="Restore the detector the last retrain replaced">
              {detectorRollingBack ? 'Restoring...' : 'Restore Previous Detector'}
            </button>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
{/snippet}

<style>
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
  .how summary { cursor: pointer; font-size: 0.85rem; }
  .how-list { margin: 6px 0 0; padding-left: 18px; font-size: 0.85rem; line-height: 1.45; }
  .how-list li { margin: 3px 0; }
</style>
