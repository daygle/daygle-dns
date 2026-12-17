<script>
  import { onDestroy } from 'svelte';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { formatDateTime } from '../datetime.svelte.js';
  import { formatBytes, isRunning, titleCase } from '../aiLabels.js';

  // The model files the AI uses, and the update run that replaces them (which
  // restarts the service briefly, so the page follows it by polling).
  let models = $state(null);
  let modelsError = $state(null);
  let modelRun = $state(null); // active/finished model update run
  let modelBusy = $state(false);
  let notice = $state(null);
  let error = $state(null);
  let pollTimer = null;
  // Stops a poll that was in flight when the page closed from scheduling
  // another one (and polling forever in the background).
  let destroyed = false;

  // Viewers are read-only; with sign-in off there is no stored user at all.
  const isAdmin = getStoredUser()?.role !== 'viewer';

  async function loadModels() {
    if (destroyed) return;
    modelsError = null;
    try {
      const next = await api.aiModelStatus();
      if (destroyed) return;
      models = next;
      modelRun = next?.state?.phase ? next.state : null;
      // Follow an active run so the button state reflects the server.
      if (isRunning(modelRun?.phase)) {
        scheduleModelPoll();
      }
    } catch (e) {
      if (destroyed) return;
      models = null;
      modelsError = formatApiError(e);
    }
  }

  // `POLL_ATTEMPTS` bounds a failing poll: the service restarts during
  // apply, and the update service allows that restart up to 90 seconds, so
  // the page keeps retrying for about two minutes before giving up (and
  // stops polling for good instead of polling for as long as it stays open).
  const POLL_EVERY_MS = 2000;
  const POLL_ATTEMPTS = 60;
  function scheduleModelPoll(attempt = 0) {
    clearTimeout(pollTimer);
    if (destroyed) return;
    pollTimer = setTimeout(async () => {
      try {
        const run = (await api.updateStatus())?.state;
        if (destroyed) return;
        modelRun = run?.phase ? run : null;
        if (isRunning(modelRun?.phase)) {
          scheduleModelPoll();
        } else if (modelRun?.phase) {
          // Terminal: refresh once without recursively polling the old run.
          notice = modelRun.message;
          await loadModels();
        } else {
          // An update may finish while the service restarts and clears state.
          await loadModels();
        }
      } catch {
        if (destroyed) return;
        if (attempt < POLL_ATTEMPTS) {
          scheduleModelPoll(attempt + 1);
        } else {
          modelRun = null;
          error = 'Lost track of the model update: the server is not answering. Reload the page to see the result.';
        }
      }
    }, POLL_EVERY_MS);
  }

  async function updateModels() {
    modelBusy = true;
    error = null;
    notice = null;
    try {
      await api.aiUpdateModels();
      modelRun = { phase: 'preparing', message: 'Preparing AI model update...' };
      notice = 'AI model update started - see progress below.';
      scheduleModelPoll();
    } catch (e) {
      error = formatApiError(e);
    } finally {
      modelBusy = false;
    }
  }

  onDestroy(() => {
    destroyed = true;
    clearTimeout(pollTimer);
  });

  loadModels();
</script>

<div class="card" style="margin-bottom: 14px">
  <h3 style="margin: 0 0 10px">AI Models</h3>
  <p class="muted help" style="margin: 0 0 10px">
    The model files the AI uses. Updating downloads the latest release and
    checks it. If any file changed it restarts the service (a brief DNS
    pause), and a failed update is rolled back automatically; if none did,
    it only records the new release.
  </p>
  {#if notice}<p class="muted" role="status" style="margin: 0 0 10px">{notice}</p>{/if}
  {#if error}<p class="dialog-error" role="alert" style="margin: 0 0 10px">{error}</p>{/if}
  {#if models?.bundle}
    <p class="muted" style="margin: 0 0 10px">
      Models bundle <code>v{models.bundle.version}</code>{#if models.bundle.installed_at}, installed {formatDateTime(models.bundle.installed_at)}{/if}
    </p>
    {#if models.current_with && models.current_with !== models.bundle.version}
      <p class="muted small" style="margin: -4px 0 10px">
        Up to date: the latest release (v{models.current_with}) ships these
        same model files, so there was nothing new to install.
      </p>
    {/if}
  {:else if models?.models_dir}
    <p class="muted" style="margin: 0 0 10px">
      These files carry no recorded release (they were installed before
      versions were tracked); the next models update records it.
    </p>
  {/if}
  {#if modelsError}
    <p role="alert" style="color: var(--danger)">{modelsError}</p>
  {:else if models}
    <table class="stacked-rows">
      <thead>
        <tr><th>File</th><th class="num">Size</th><th>SHA-256</th></tr>
      </thead>
      <tbody>
        {#each models.files as f (f.file)}
          <tr>
            <td><span class="stack-label">File</span><code>{f.file}</code></td>
            <td class="num"><span class="stack-label">Size</span>{f.present ? formatBytes(f.size) : 'Missing'}</td>
            <td><span class="stack-label">SHA-256</span><code class="muted">{f.sha256 ? f.sha256.slice(0, 16) + '...' : '-'}</code></td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  {#if modelRun && isRunning(modelRun.phase)}
    <div style="margin-top: 10px">
      <span class="pill">{titleCase(modelRun.phase)}</span>
      <span class="muted">{modelRun.message} This page resumes after the service restart.</span>
    </div>
  {:else if isAdmin}
    <div class="row" style="margin-top: 12px">
      <button onclick={updateModels} disabled={modelBusy || !models?.models_dir}>
        Update AI Models
      </button>
      {#if !models?.models_dir}
        <span class="muted">No model directory found (models update unavailable)</span>
      {/if}
    </div>
  {/if}
</div>

<style>
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
</style>
