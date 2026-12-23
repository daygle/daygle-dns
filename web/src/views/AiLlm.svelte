<script>
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { onDestroy, onMount } from 'svelte';
  import { formatDateTime } from '../datetime.svelte.js';
  import { formatBytes, isRunning, percent, titleCase } from '../aiLabels.js';
  import { changedFields, conflictOf, withChanges } from '../savedForms.js';

  // The language-model reader (a local Ollama server): connection, models
  // and the Ollama server itself.
  let llm = $state(null);
  let seen = null; // the answer it came with, for its version
  let error = $state(null);
  let notice = $state(null);
  let busy = $state(false);
  let managing = $state(false);
  let testing = $state(false);
  let testResult = $state(null);
  let form = $state(null);
  let loaded = $state(null); // the settings the form was filled in from
  let downloadName = $state('');
  let pollTimer = null;
  let destroyed = false;
  let loadVersion = 0;
  const changed = $derived(form && loaded ? changedFields(settings(loaded), settings(form)) : {});
  const dirty = $derived(Object.keys(changed).length > 0);
  export function allowNavigation() {
    return !busy && (!dirty || confirm('Discard unsaved Ollama settings?'));
  }

  const isAdmin = getStoredUser()?.role !== 'viewer';

  const pulling = $derived(!!llm?.pull && !llm.pull.done);
  const testRunning = $derived(!!llm?.test?.running);
  const operation = $derived(llm?.service?.operation || null);
  // The shared update state also reports server updates: only show it here
  // when it is about Ollama.
  const ollamaOp = $derived(
    operation?.kind === 'ollama' ? operation : null,
  );
  const serviceRunning = $derived(!!ollamaOp && isRunning(ollamaOp.phase));
  const otherUpdateRunning = $derived(
    !!operation && isRunning(operation.phase) && !ollamaOp,
  );
  // Models are listed, downloaded and deleted on the *saved* address, so an
  // address typed into the form but not saved yet would manage a different
  // server from the one this card shows.
  const urlPending = $derived(!!form && normUrl(form.url) !== normUrl(llm?.url));

  function normUrl(url) {
    return (url || '').trim().replace(/\/+$/, '');
  }

  function formOf(data) {
    return {
      enabled: !!data.enabled,
      url: data.url ?? '',
      model: data.model ?? '',
      perScan: data.candidates_per_scan,
      timeout: data.timeout_secs,
      release: data.release_after_scan !== false,
    };
  }

  // The form as the settings API takes it.
  function settings(form) {
    return {
      llm_enabled: form.enabled,
      llm_url: normUrl(form.url),
      llm_model: form.model.trim(),
      llm_candidates_per_scan: Number(form.perScan),
      llm_timeout_secs: Number(form.timeout),
      llm_release_after_scan: form.release,
    };
  }

  // The model is one on that server: they are saved together.
  const SERVER = ['llm_url', 'llm_model'];
  const conflictWith = (saved) => conflictOf(settings(saved), settings(loaded), settings(form), SERVER);

  // `keepForm` keeps what was changed in the form; the rest of it follows
  // the settings. One that was also changed elsewhere is left for saving to
  // point out.
  async function load(keepForm = false) {
    clearTimeout(pollTimer);
    const version = ++loadVersion;
    try {
      const data = await api.aiLlm();
      if (destroyed || version !== loadVersion) return;
      llm = seen = data;
      const saved = formOf(data);
      if (!keepForm || !form) {
        form = { ...saved };
        loaded = saved;
      } else if (!conflictWith(saved)) {
        form = withChanges(saved, loaded, form);
        loaded = saved;
      }
      error = null;
    } catch (e) {
      if (destroyed || version !== loadVersion) return;
      error = formatApiError(e);
    }
    schedule();
  }

  function schedule() {
    clearTimeout(pollTimer);
    if (destroyed) return;
    if (pulling || serviceRunning || otherUpdateRunning || testRunning) {
      pollTimer = setTimeout(() => load(true), 2000);
    }
  }

  // What the server would refuse, said here first. An empty or half-typed
  // box reads as 0, which the server quietly clamps to its minimum: the page
  // would report "saved" for a value nobody chose.
  function problem() {
    if (!/^https?:\/\//i.test(form.url.trim())) {
      return 'The Ollama address must start with http:// or https://.';
    }
    if (!form.model.trim()) return 'Choose or type a model name.';
    const perScan = Number(form.perScan);
    if (!Number.isInteger(perScan) || perScan < 1 || perScan > 32) {
      return 'Pages Per Scan must be a whole number between 1 and 32.';
    }
    const timeout = Number(form.timeout);
    if (!Number.isInteger(timeout) || timeout < 5 || timeout > 600) {
      return 'Answer Time Limit must be between 5 and 600 seconds.';
    }
    return null;
  }

  async function save() {
    if (busy) return;
    notice = null;
    error = problem();
    if (error) return;
    busy = true;
    try {
      await api.changeSettings(async () => {
        const saved = formOf(await api.aiLlm());
        const conflict = conflictWith(saved);
        const next = withChanges(saved, loaded, form);
        const ofServer = SERVER.some((k) => k in changed);
        if (ofServer) Object.assign(next, { url: form.url, model: form.model });
        form = next;
        loaded = saved;
        if (conflict) throw conflict;
        const { llm_url, llm_model } = settings(form);
        return { ai: { ...changed, ...(ofServer ? { llm_url, llm_model } : {}) } };
      });
      notice = 'Language model settings saved.';
      await load();
    } catch (e) {
      error = formatApiError(e);
    } finally {
      busy = false;
    }
  }

  // The question runs on the server; the page checks back for the answer.
  async function test() {
    if (testing || testRunning) return;
    testing = true;
    testResult = null;
    try {
      await api.aiLlmTest({ url: form.url.trim(), model: form.model.trim() });
      await load(true);
    } catch (e) {
      testResult = { ok: false, error: formatApiError(e) };
    } finally {
      testing = false;
    }
  }
  const shownTest = $derived(testResult || (llm?.test && !llm.test.running ? llm.test : null));

  async function pull(model) {
    if (managing || pulling || urlPending) return;
    const name = (model || '').trim();
    if (!name) return;
    notice = null;
    error = null;
    managing = true;
    try {
      await api.aiLlmPull(seen, name);
      notice = `Downloading ${name}...`;
      downloadName = '';
      await load(true);
    } catch (e) {
      await load(true);
      error = formatApiError(e);
    } finally {
      managing = false;
    }
  }

  async function remove(model) {
    if (managing || pulling || urlPending) return;
    if (!confirm(`Delete the model ${model} from the Ollama server?`)) return;
    notice = null;
    error = null;
    managing = true;
    try {
      await api.aiLlmDelete(seen, model);
      notice = `Deleted ${model}.`;
      await load(true);
    } catch (e) {
      await load(true);
      error = formatApiError(e);
    } finally {
      managing = false;
    }
  }

  async function useModel(model) {
    if (busy || managing || pulling || urlPending) return;
    busy = true;
    notice = null;
    error = null;
    try {
      await api.changeSettings(async () => {
        const now = await api.aiLlm();
        // The models listed here are the ones on the server at that address.
        if (normUrl(now.url) !== normUrl(llm.url)) {
          throw new Error('The Ollama address was changed elsewhere in the meantime. '
            + 'The models below are now the ones on that server: choose one of them.');
        }
        if (now.model !== llm.model && now.model !== model) {
          throw new Error(`The language model was changed to ${now.model} elsewhere in the meantime. `
            + `Press Use again to use ${model} instead.`);
        }
        return { ai: { llm_model: model } };
      });
      form.model = model;
      notice = 'Language model selected.';
      await load(true);
    } catch (e) {
      const failed = formatApiError(e);
      await load(true);
      error = failed;
    } finally {
      busy = false;
    }
  }

  const SERVICE_CONFIRM = {
    install:
      'Install Ollama on this server? It downloads several hundred MB plus about 1 GB for the recommended model, and needs about 3.5 GB of memory in total. It runs at low priority and only listens on this machine.',
    update: 'Update Ollama to the newest version? Your models are kept.',
    remove: 'Remove Ollama and every model it downloaded from this server?',
  };

  async function service(action) {
    if (managing || serviceRunning || otherUpdateRunning || urlPending) return;
    if (!confirm(SERVICE_CONFIRM[action])) return;
    notice = null;
    error = null;
    managing = true;
    try {
      await api.aiLlmService(seen, action);
      await load(true);
    } catch (e) {
      await load(true);
      error = formatApiError(e);
    } finally {
      managing = false;
    }
  }

  onDestroy(() => {
    destroyed = true;
    clearTimeout(pollTimer);
  });

  onMount(() => {
    load();
  });
</script>

{#if error && !llm}
  <div class="card"><p role="alert" style="color: var(--danger); margin: 0">{error}</p><button class="secondary" onclick={() => load()}>Retry</button></div>
{:else if !llm || !form}
  <div class="card"><p class="muted" role="status" style="margin: 0">Loading...</p></div>
{:else}
  {#if notice}<div class="card notice" role="status">{notice}</div>{/if}
  {#if error}<div class="card" role="alert" style="color: var(--danger)">{error}</div>{/if}

  <div class="card">
    <div class="spread" style="margin-bottom: 8px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">Language Model Reader</h3>
      {#if llm.reachable}
        <span class="pill ok">Connected to Ollama {llm.version}</span>
      {:else}
        <span class="pill bad">Ollama Not Reachable</span>
      {/if}
    </div>
    <p class="muted help" style="margin: 0 0 6px">
      A local language model reads the pages the AI has already fetched, for
      the domains it is least sure of: it can confirm a suspected threat or
      name an unsure domain's category. It never clears a threat, and its
      labels are never used for training.
    </p>
    <details class="how" style="margin: 0 0 10px">
      <summary class="muted">How it works</summary>
      <ul class="how-list muted">
        <li>Only pages already read by the page reader are used: the model never
          contacts a site. Turn on Read Pages on the Scanner tab.</li>
        <li>A threat below the block threshold that the model also reads as a
          threat is raised, to blocking when both are confident (not with the
          Evidence-only reading rule).</li>
        <li>A domain categorized below 50% takes the category the model names,
          when the model is surer than the name was.</li>
        <li>Each answer takes seconds on a CPU, so only a few pages are read
          per scan, threats first.</li>
        <li>The page is written by the site, so the model is told to ignore
          instructions in it, and it can only strengthen a threat.</li>
      </ul>
    </details>
    {#if !llm.reachable && llm.error}
      <p class="muted small" style="overflow-wrap: anywhere">{llm.error}</p>
    {/if}
    <div class="form-grid">
      <label class="check">
        <input type="checkbox" bind:checked={form.enabled} disabled={!isAdmin || busy} />
        <span>Use the Language Model</span>
      </label>
      <label><span>Ollama Address</span><input bind:value={form.url} disabled={!isAdmin || busy} placeholder="http://127.0.0.1:11434" /></label>
      <label>
        <span>Model</span>
        <input bind:value={form.model} list="llm-installed" disabled={!isAdmin || busy} placeholder="qwen2.5:1.5b" />
        <datalist id="llm-installed">
          {#each llm.models || [] as m (m.name)}<option value={m.name}></option>{/each}
        </datalist>
      </label>
      <label><span>Pages Per Scan</span><input type="number" min="1" max="32" bind:value={form.perScan} disabled={!isAdmin || busy} /></label>
      <label><span>Answer Time Limit (Seconds)</span><input type="number" min="5" max="600" bind:value={form.timeout} disabled={!isAdmin || busy} /></label>
      <label class="check">
        <input type="checkbox" bind:checked={form.release} disabled={!isAdmin || busy} />
        <span>Release the Model After Each Scan</span>
      </label>
    </div>
    <p class="muted small" style="margin: 8px 0 0">
      {form.release
        ? 'Ollama unloads the model once each scan has read its pages, so it holds no memory between scans. Each scan with pages to read loads it again, which takes a few seconds.'
        : 'The model stays loaded between scans. Scans run often enough that it never unloads, so it holds its memory all the time.'}
    </p>
    {#if llm.test_timeout_secs && llm.test_timeout_secs > llm.timeout_secs}
      <p class="muted small" style="margin: 8px 0 0">
        A test gets {llm.test_timeout_secs}s, not {llm.timeout_secs}s: it is
        usually the model's first answer, which also loads the model into
        memory. Scan reads keep the limit above.
      </p>
    {/if}
    {#if llm.reachable && !llm.model_present}
      <p class="small" style="color: var(--warn)">
        The model {llm.model} is not on this Ollama server yet. Download it below.
      </p>
    {/if}
    {#if isAdmin}
      <div class="row" style="margin-top: 10px; gap: 10px; flex-wrap: wrap">
        <button onclick={() => save()} disabled={busy || !dirty}>{busy ? 'Saving...' : 'Save'}</button>
        <button class="secondary" onclick={test} disabled={testing || testRunning || busy}>{testing || testRunning ? 'Testing...' : 'Test'}</button>
        {#if urlPending}<span class="muted small">Test checks the address in this form, even before you save it. Model management uses the saved address.</span>{/if}
        {#if testing || testRunning}
          <span class="muted small">The first answer can take a few minutes while the model loads.</span>
        {/if}
      </div>
    {/if}
    {#if shownTest}
      <p class="small" role={shownTest.ok ? 'status' : 'alert'} style="margin: 10px 0 0">
        {#if shownTest.ok}
          {shownTest.model ? `${shownTest.model} answered` : 'Answered'} in {(shownTest.seconds || 0).toFixed(1)}s: a sample careers page reads as
          <strong>{shownTest.category ? titleCase(shownTest.category) : 'no listed category'}</strong>
          ({percent(shownTest.confidence)}){shownTest.reason ? `, "${shownTest.reason}"` : ''}.
          {#if shownTest.seconds > 30}<span class="muted"> That is slow: a smaller model will read more pages per scan.</span>{/if}
        {:else}
          <span style="color: var(--danger)">Test failed: {shownTest.error}</span>
        {/if}
      </p>
    {/if}
  </div>

  <div class="card" style="margin-top: 14px">
    <h3 style="margin: 0 0 10px">Models</h3>
    {#if !llm.reachable}
      <p class="muted" style="margin: 0">Connect to an Ollama server to manage its models.</p>
    {:else}
      {#if urlPending}
        <p class="muted small" style="margin: 0 0 10px">
          These models belong to the saved address (<code>{llm.url}</code>).
          Save the address above or restore the saved address to manage models.
        </p>
      {/if}
      {#if llm.models?.length}
        <div class="table-wrap">
          <table class="stacked-rows">
            <thead>
              <tr>
                <th>Model</th><th>Size</th><th>Details</th><th>Updated</th>
                {#if isAdmin}<th class="num">Actions</th>{/if}
              </tr>
            </thead>
          <tbody>
            {#each llm.models as m (m.name)}
              <tr>
                <td><span class="stack-label">Model</span><span class="stack-value">
                  <code>{m.name}</code>
                  {#if m.name === llm.model}<span class="pill ok">In Use</span>{/if}
                </span></td>
                <td><span class="stack-label">Size</span>{formatBytes(m.size)}</td>
                <td class="muted"><span class="stack-label">Details</span>{[m.parameter_size, m.quantization].filter(Boolean).join(', ') || '-'}</td>
                <td class="muted"><span class="stack-label">Updated</span>{m.modified_at ? formatDateTime(m.modified_at) : '-'}</td>
                {#if isAdmin}
                  <td class="actions actions-cell">
                    {#if m.name !== llm.model}
                      <button class="secondary small-btn" onclick={() => useModel(m.name)} disabled={busy || managing || pulling || urlPending} aria-label={`Use ${m.name}`}>Use</button>
                    {/if}
                    <button class="secondary small-btn" onclick={() => pull(m.name)} disabled={managing || pulling || urlPending} aria-label={`Update ${m.name}`} title="Download what changed since this model was fetched">Update</button>
                    <button class="secondary small-btn" onclick={() => remove(m.name)} disabled={managing || pulling || urlPending} aria-label={`Delete ${m.name}`}>Delete</button>
                  </td>
                {/if}
              </tr>
            {/each}
          </tbody>
          </table>
        </div>
      {:else}
        <p class="muted" style="margin: 0 0 10px">No models downloaded yet.</p>
      {/if}

      {#if llm.pull}
        <div style="margin-top: 12px">
          {#if !llm.pull.done}
            <div class="small">Downloading <code>{llm.pull.model}</code>: {llm.pull.status}</div>
            {#if llm.pull.total}
              <progress
                max={llm.pull.total}
                value={llm.pull.completed}
                aria-label={`Download progress for ${llm.pull.model}`}
              ></progress>
              <span class="muted small">
                {formatBytes(llm.pull.completed)} of {formatBytes(llm.pull.total)}
                ({Math.round((llm.pull.completed / llm.pull.total) * 100)}%)
              </span>
            {/if}
          {:else if llm.pull.error}
            <div class="small" style="color: var(--danger)">Download of {llm.pull.model} failed: {llm.pull.error}</div>
          {:else}
            <div class="small">Downloaded {llm.pull.model}.</div>
          {/if}
        </div>
      {/if}

      {#if isAdmin}
        <div class="row" style="margin-top: 12px; gap: 10px; flex-wrap: wrap; align-items: flex-end">
          <label style="flex: 1; min-width: min(100%, 220px)">
            <span class="small">Download a Model</span>
            <input bind:value={downloadName} list="llm-suggested" placeholder="qwen2.5:1.5b" />
            <datalist id="llm-suggested">
              {#each llm.suggested_models || [] as s (s.name)}<option value={s.name}>{s.note}</option>{/each}
            </datalist>
          </label>
          <button onclick={() => pull(downloadName)} disabled={managing || pulling || urlPending || !downloadName.trim()}>Download</button>
        </div>
        <details class="how" style="margin-top: 8px">
          <summary class="muted">Which model?</summary>
          <ul class="how-list muted">
            {#each llm.suggested_models || [] as s (s.name)}
              <li><code>{s.name}</code>: {s.note}</li>
            {/each}
            <li>Any model from the Ollama library works; smaller ones answer faster on a CPU.</li>
          </ul>
        </details>
      {/if}
    {/if}
  </div>

  <div class="card" style="margin-top: 14px">
    <h3 style="margin: 0 0 10px">Ollama Server</h3>
    <table>
      <tbody>
        <tr>
          <td>Installed Version</td>
          <td>{llm.version || (llm.service.installed ? 'Installed, Not Answering' : 'Not Installed')}</td>
        </tr>
        <tr>
          <td>Newest Version</td>
          <td>
            {llm.latest_version || 'Unknown'}
            {#if llm.update_available}<span class="pill warn-pill">Update Available</span>{/if}
          </td>
        </tr>
      </tbody>
    </table>
    {#if ollamaOp}
      <div style="margin-top: 10px">
        <span class="pill">{titleCase(ollamaOp.phase)}</span>
        <span class="muted">{ollamaOp.message}</span>
      </div>
    {/if}
    {#if !llm.service.local}
      <p class="muted small" style="margin: 10px 0 0">
        This Ollama runs on another machine. Install, update and remove it there.
      </p>
    {:else if !llm.service.manageable}
      <p class="muted small" style="margin: 10px 0 0">
        This server cannot install software from the console (no update
        service). Install Ollama by re-running the Daygle DNS installer with
        <code>DAYGLE_DNS_OLLAMA=1</code>, or with Ollama's own installer.
      </p>
    {:else if isAdmin}
      <div class="row" style="margin-top: 12px; gap: 10px; flex-wrap: wrap">
        {#if !llm.service.installed && !llm.reachable}
          <button onclick={() => service('install')} disabled={managing || urlPending || serviceRunning || otherUpdateRunning}>Install Ollama</button>
        {:else}
          <button onclick={() => service('update')} disabled={managing || urlPending || serviceRunning || otherUpdateRunning}>
            {llm.update_available ? `Update to ${llm.latest_version}` : 'Reinstall / Update'}
          </button>
          <button class="secondary" onclick={() => service('remove')} disabled={managing || urlPending || serviceRunning || otherUpdateRunning}>Remove Ollama</button>
        {/if}
        {#if urlPending}<span class="muted small">Save or restore the Ollama address before managing the service.</span>{/if}
        {#if otherUpdateRunning}<span class="muted small">A server update is running; wait for it to finish.</span>{/if}
      </div>
      <p class="muted small" style="margin: 8px 0 0">
        Installed with Ollama's official installer through the server's update
        service. Ollama listens only on this machine and runs below the DNS
        server's priority.
      </p>
    {/if}
  </div>
{/if}

<style>
  .form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 220px), 1fr));
    gap: 12px;
    align-items: end;
  }
  label:not(.check) { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; }
  label span { color: var(--muted); }
  label.check { display: flex; flex-direction: row; align-items: center; gap: 8px; padding-bottom: 8px; }
  label.check span { color: var(--text); }
  .small { font-size: 0.85rem; }
  .how summary { cursor: pointer; font-size: 0.85rem; }
  .how-list { margin: 6px 0 0; padding-left: 18px; font-size: 0.85rem; line-height: 1.45; }
  .how-list li { margin: 3px 0; }
  .actions { text-align: right; }
  .small-btn { padding: 2px 8px; margin-left: 4px; }
  .pill.ok { color: var(--ok, inherit); }
  .pill.bad { color: var(--danger); }
  .warn-pill { margin-left: 6px; color: var(--warn); }
  progress { width: 100%; max-width: 420px; height: 10px; vertical-align: middle; }
  .notice { margin-bottom: 14px; color: var(--ok); }
</style>
