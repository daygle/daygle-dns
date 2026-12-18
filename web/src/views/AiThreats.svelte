<script>
  import { onDestroy, tick } from 'svelte';
  import { latestRequest, canManageAi, activeThreatLabels, binaryPreference, binaryLabel, correctFinding, explainEligibility, latestExactQuery } from './aiWorkflow.js';
  import { blockSourceLabel } from '../blockSources.js';
  import AiFeedback from './AiFeedback.svelte';
  import IconButton from '../IconButton.svelte';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { csvQuery, exportFilename, isFiltered, saveText } from '../download.js';
  import { formatDate, formatDateTime } from '../datetime.svelte.js';
  import { backendLabel, evidenceItems, foundBy, pageRuleLabel, percent, stampTime, threatVerdict, titleCase } from '../aiLabels.js';
  import ColumnPicker from '../ColumnPicker.svelte';
  import { isHidden } from '../columns.svelte.js';
  import AiExemptionDialog from './AiExemptionDialog.svelte';
  import AiCorrectionDialog from './AiCorrectionDialog.svelte';
  import AiExemptions from './AiExemptions.svelte';

  let { onShowQueries = null, canEdit = true } = $props();
  let explainStatus = $state(null);
  let recentQuery = $state(null);
  let queryError = $state(false);
  let explainField = $state();
  let categoriesReady = $state(false);
  let correctionError = $state(null);
  export function allowNavigation() {
    if (savingLabels || changingFinding) return false;
    return !(disabled ? labelsTextDirty : labelsDirty) || confirm('Discard unsaved threat labels?');
  }

  const COLUMNS = [
    { key: 'domain', label: 'Domain', locked: true },
    { key: 'category', label: 'Category' },
    { key: 'found-by', label: 'Found By' },
    { key: 'state', label: 'State' },
    { key: 'decision', label: 'Decision' },
    { key: 'confidence', label: 'Confidence' },
    { key: 'score', label: 'Threat Score' },
    { key: 'signals', label: 'Signals' },
    { key: 'reason', label: 'Why' },
    { key: 'seen', label: 'Seen' },
    { key: 'detected', label: 'Detected' },
    { key: 'classified', label: 'Classified' },
    { key: 're-check', label: 'Re-Check' },
  ];
  const show = (key) => !isHidden('ai-threats', key);
  // The scored inputs under a Signal in the Signals column and in the
  // explain panel. Each is scored on its own; none of them blocks.
  const SIGNAL_LABELS = {
    model: 'Model',
    feed: 'Feed',
    popular: 'Popular',
    established: 'Established',
    age: 'Age',
    name: 'Name',
  };
  const signalLabel = (key) => SIGNAL_LABELS[key] || key;

  const PER_PAGE = 50;
  const SEVERITY_FILTERS = [
    { value: '', label: 'All Severities' },
    { value: 'threat', label: 'Threat' },
    { value: 'disputed', label: 'Disputed' },
  ];
  const EXEMPTION_FILTERS = [
    { value: '', label: 'All Threats' },
    { value: 'exempt', label: 'Exempt' },
    { value: 'not_exempt', label: 'Not Exempt' },
  ];

  let rows = $state([]);
  let total = $state(0);
  let page = $state(1); // 1-based; mirrors the server's clamped parameter
  let search = $state('');
  let categoryFilter = $state('');
  let categories = $state([]);
  // The labels treated as threats (edited here) and the labels the loaded
  // model can emit, for the "not in the loaded model" hint.
  let threatLabels = $state([]);
  // The list as last saved, and how many stored verdicts each label carries:
  // together they say what a save would delete before it happens.
  let savedLabels = $state([]);
  // The families forced off, kept across saves: a label unticked here joins
  // them, and a family removed in an earlier visit stays off.
  let binary = $state(null);
  let removalLabels = $state([]);
  let threatCounts = $state({});
  let modelLabels = $state([]);
  let savingLabels = $state(false);
  let labelsNotice = $state(null);
  let labelsError = $state(null);
  // Text fallback: with the scanner off there is no model to list labels
  // from, but the saved list can still be edited for when it is turned on.
  let labelsText = $state('');
  const labelsDirty = $derived([...threatLabels].sort().join('\u0000') !== [...savedLabels].sort().join('\u0000'));
  const labelsTextDirty = $derived(labelsText.split(',').map((label) => label.trim().toLowerCase()).filter(Boolean).sort().join('\u0000') !== [...savedLabels].sort().join('\u0000'));
  let changingFinding = $state(false);
  // "Not a threat" corrections, and the explain-this-domain panel.
  let correctionDomain = $state(null);
  let explainInput = $state('');
  let explainResult = $state(null);
  let explainError = $state(null);
  let explaining = $state(false);
  let exporting = $state('');
  let severityFilter = $state('');
  let exemptionFilter = $state('');
  let loading = $state(true);
  let error = $state(null);
  let notice = $state(null);
  let exemptionDomain = $state(null);
  let disabled = $state(false); // true when the scanner is off (404)

  // Viewers are read-only (the server refuses their exemption changes);
  // with sign-in off there is no stored user at all.
  const isAdmin = $derived(canEdit && canManageAi(getStoredUser()));

  // The labels that count as threats: the built-in families minus the
  // removals, plus the listed labels. The status endpoint reports that set;
  // fall back to computing it when only the list and removals are known.
  async function loadCategories() {
    categoriesReady = false;
    try {
      const status = await api.aiStatus();
      modelLabels = [...new Set(status?.backend_categories || [])].sort();
      binary = binaryPreference(status);
      threatLabels = activeThreatLabels(status).filter(l => l.toLowerCase() !== binaryLabel);
      if (binary.allowed) threatLabels.push(binaryLabel);
      removalLabels = [...(status?.auto_block_removals || [])].map((l) => l.toLowerCase());
      savedLabels = [...threatLabels];
      threatCounts = status?.threat_counts || {};
      labelsText = threatLabels.join(', ');
      categories = modelLabels;
      categoriesReady = true;
    } catch (e) {
      if (e.status !== 404) { labelsError = formatApiError(e); return; }
      binary = null;
      modelLabels = [];
      categories = [];
      threatCounts = {};
      // 404: the scanner is off. The saved list still lives in the config.
      try {
        const config = await api.config();
        threatLabels = activeThreatLabels(config?.ai);
        removalLabels = [...(config?.ai?.auto_block_removals || [])].map((l) => l.toLowerCase());
        savedLabels = [...threatLabels];
        labelsText = threatLabels.join(', ');
        categoriesReady = true;
      } catch {
        threatLabels = [];
        savedLabels = [];
        categoriesReady = false;
        labelsError = 'Could not load the saved threat labels. Reload before making changes.';
      }
    }
  }

  // The labels unticked since the list was loaded. Saving deletes their stored
  // threat verdicts, so the count is shown before Save Labels is used.
  const removedLabels = $derived(
    savedLabels.filter((label) => !threatLabels.includes(label)),
  );
  const removedVerdicts = $derived(
    removedLabels.map((label) => ({
      label,
      verdicts: Number(threatCounts[label.toLowerCase()] || 0),
    })),
  );
  const removedVerdictTotal = $derived(
    removedVerdicts.reduce((sum, item) => sum + item.verdicts, 0),
  );
  const removedVerdictDetail = $derived(
    removedVerdicts
      .filter((item) => item.verdicts > 0)
      .map((item) => `${titleCase(item.label)} (${fmt(item.verdicts)})`)
      .join(', '),
  );

  // The model's labels plus any already chosen that it no longer lists, so a
  // label set under another model can still be seen and unticked.
  const labelChoices = $derived([...new Set([...modelLabels, ...savedLabels, ...threatLabels])].filter(l => l.toLowerCase() !== binaryLabel).sort());

  function toggleThreatLabel(label) {
    threatLabels = threatLabels.includes(label)
      ? threatLabels.filter((l) => l !== label)
      : [...threatLabels, label];
  }

  async function saveThreatLabels(list = threatLabels) {
    if (!isAdmin || !categoriesReady || savingLabels) return;
    const dropped = savedLabels.filter((label) => !list.some((selected) => selected.toLowerCase() === label.toLowerCase()));
    const droppedCount = dropped.reduce((total, label) => total + Number(threatCounts[label.toLowerCase()] || 0), 0);
    if (droppedCount > 0 && !confirm(`Saving these labels permanently removes ${fmt(droppedCount)} stored threat verdicts. Continue?`)) return;
    savingLabels = true;
    labelsNotice = null;
    labelsError = null;
    try {
      // Unticking is expressed as a removal as well as by dropping the label
      // from the list: a built-in family the list still named (or one the
      // defaults name) stays off because a removal wins.
      const next = binary?.allowed && !binary.listed
        ? list.filter(l => l !== binaryLabel)
        : [...list];
      const lowered = list.map((l) => l.toLowerCase());
      const withdrawn = savedLabels
        .map((l) => l.toLowerCase())
        .filter((label) => !lowered.includes(label));
      const removals = [...new Set([...removalLabels, ...withdrawn])].filter(
        (label) => !lowered.includes(label),
      );
      await api.updateSettings({
        ai: { auto_block_categories: next, auto_block_removals: removals },
      });
      labelsNotice = disabled ? 'Threat labels saved for the next scanner start.' : 'Threat labels saved and applied live.';
      await Promise.all([loadCategories(), load()]);
    } catch (e) {
      labelsError = formatApiError(e);
    } finally {
      savingLabels = false;
    }
  }

  function qs() {
    const params = new URLSearchParams();
    if (search.trim()) params.set('q', search.trim());
    if (categoryFilter.trim()) params.set('category', categoryFilter.trim());
    if (severityFilter) params.set('severity', severityFilter);
    if (exemptionFilter) params.set('exemption', exemptionFilter);
    params.set('page', String(page));
    params.set('per_page', String(PER_PAGE));
    return params.toString();
  }

  // Only the newest request may update the table: a slow response for an
  // old filter must not overwrite the one for the filter now shown.
  const requests = latestRequest();
  onDestroy(() => requests.close());

  async function load() {
    const current = requests.begin();
    loading = rows.length === 0;
    error = null;
    try {
      const data = await api.aiThreats(qs());
      if (!current()) return;
      rows = data.entries || [];
      total = data.total || 0;
      disabled = false;
      page = data.page || page;
      // Past the end (verdicts expired or were exempted since the page
      // was opened): show the last page instead of an empty one.
      if (!rows.length && total > 0 && page > pages()) {
        page = pages();
        return load();
      }
    } catch (e) {
      if (!current()) return;
      rows = [];
      total = 0;
      // 404 means the scanner is off: an empty state, not a failure.
      if (e.status === 404) {
        disabled = true;
      } else {
        error = formatApiError(e);
      }
    } finally {
      if (current()) loading = false;
    }
  }

  function goPage(next) {
    page = Math.max(1, page + next);
    load();
  }

  function setExempt(domain, exempt) {
    if (exempt) {
      exemptionDomain = domain;
      return;
    }
    applyExemption(domain, false, '');
  }

  async function applyExemption(domain, exempt, reason) {
    if (!isAdmin || changingFinding) return;
    changingFinding = true;
    exemptionDomain = null;
    notice = null;
    error = null;
    try {
      await api.aiOverride(domain, exempt ? 'allow' : 'clear', reason);
      notice = exempt
        ? `${domain} and its subdomains are now exempt from AI blocking.`
        : `${domain} is no longer exempt.`;
      await load();
    } catch (e) {
      error = formatApiError(e);
    } finally { changingFinding = false; }
  }

  // Every finding the filters match, monitored and disputed included, with
  // the reason and signals: the list as shown, for review.
  async function exportFindings() {
    exporting = 'findings';
    error = null;
    notice = null;
    try {
      const query = qs();
      const text = await api.aiThreatsCsv(csvQuery(query));
      const filename = exportFilename('threat-findings', 'csv');
      saveText(text, 'text/csv;charset=utf-8', filename);
      notice = isFiltered(query)
        ? `Saved ${filename}: every threat finding that matches your filters.`
        : `Saved ${filename}: every threat finding, including monitored and disputed ones.`;
    } catch (e) {
      error = formatApiError(e);
    } finally {
      exporting = '';
    }
  }

  async function exportThreats(format) {
    exporting = format;
    error = null;
    notice = null;
    try {
      const text = await api.aiThreatsExport(format);
      const list = format === 'list';
      const filename = exportFilename('block-list', list ? 'txt' : 'csv');
      saveText(text, list ? 'text/plain;charset=utf-8' : 'text/csv;charset=utf-8', filename);
      notice = list
        ? `Saved ${filename}: the domains the AI blocks, one per line, for another blocker.`
        : `Saved ${filename}: the domains the AI blocks, with category, confidence and re-check date.`;
    } catch (e) {
      error = formatApiError(e);
    } finally {
      exporting = '';
    }
  }

  async function exportCorrections() {
    // Shares `exporting` with the threat exports: a second click while the
    // first download is being built would produce two files.
    exporting = 'corrections';
    notice = null;
    error = null;
    try {
      const text = await api.aiCorrections('csv');
      const filename = exportFilename('my-corrections', 'csv');
      saveText(text, 'text/csv;charset=utf-8', filename);
      notice = `Saved ${filename}: your exemptions, "not a threat" marks and relabels.`;
    } catch (e) {
      error = formatApiError(e);
    } finally {
      exporting = '';
    }
  }

  async function runExplain() {
    const domain = explainInput.trim();
    if (!domain || explaining) return;
    explaining = true;
    explainError = null;
    explainResult = null;
    explainStatus = null;
    recentQuery = null;
    queryError = false;
    try {
      const [result, status] = await Promise.all([api.aiExplain(domain), api.aiStatus().catch(() => null)]);
      explainResult = result;
      explainStatus = status;
      // Historical query outcomes are separate from current eligibility.
      // Search results are newest first, but may include substring matches.
      try {
        const qs = new URLSearchParams({ qname: result.domain, page: '1', per_page: '50' });
        const logs = await api.queryLogs(qs.toString());
        recentQuery = latestExactQuery(logs.entries, result.domain);
      } catch {
        queryError = true;
      }
    } catch (e) {
      explainError = formatApiError(e);
    } finally {
      explaining = false;
    }
  }

  async function applyCorrection(domain, reason, category) {
    if (changingFinding) return;
    if (!isAdmin) return;
    changingFinding = true;
    correctionError = null;
    notice = null;
    error = null;
    try {
      const result = await correctFinding(api.aiOverride, domain, reason, category);
      if (result.partial) {
        await load();
        correctionError = `${domain} was marked not a threat, but the category change failed: ${formatApiError(result.error)}`;
        return;
      }
      notice = `${domain} is marked not a threat${category ? ` and relabelled as ${titleCase(category)}` : ''}. This threat detection no longer auto-blocks.`;
      await load();
    } catch (e) {
      error = formatApiError(e);
    } finally {
      correctionDomain = null;
      changingFinding = false;
    }
  }

  // Drop the operator's label: the AI's own verdict decides again.
  async function clearLabel(domain) {
    if (!isAdmin || changingFinding) return;
    if (!confirm('Restore AI decision-making for this domain? It may become block eligible.')) return;
    changingFinding = true;
    notice = null;
    error = null;
    try {
      await api.aiOverride(domain, 'clear_category');
      notice = `${domain} no longer carries your label; the AI decides again.`;
      await load();
    } catch (e) {
      error = formatApiError(e);
    } finally { changingFinding = false; }
  }

  async function restoreThreat(domain) {
    if (!isAdmin || changingFinding) return;
    if (!confirm('Restore AI decision-making for this domain? It may become block eligible.')) return;
    changingFinding = true;
    notice = null;
    error = null;
    try {
      await api.aiOverride(domain, 'clear');
      notice = `${domain} is treated as a threat again.`;
      await load();
    } catch (e) {
      error = formatApiError(e);
    } finally { changingFinding = false; }
  }

  function pages() {
    return Math.max(1, Math.ceil(total / PER_PAGE));
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }

  // Reload on mount and whenever the search box changes (back to page 1,
  // since the filter changed the list). Typing waits for a pause.
  let searchTimer;
  let firstLoad = true;
  loadCategories();

  $effect(() => {
    search;
    categoryFilter;
    severityFilter;
    exemptionFilter;
    clearTimeout(searchTimer);
    // The first load runs at once; only later changes wait for a pause.
    searchTimer = setTimeout(() => {
      page = 1;
      load();
    }, firstLoad ? 0 : 250);
    firstLoad = false;
    return () => clearTimeout(searchTimer);
  });
</script>

{#if correctionError}<AiFeedback error={correctionError} />{/if}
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
{:else if disabled}
  <div class="card">
    <h3 style="margin: 0 0 10px">AI Scanner Is Off</h3>
    <p class="muted" style="margin: 0">
      There are no threats. Turn the scanner on in the Settings tab; it
      starts after the next restart.
    </p>
  </div>

  {#if isAdmin}
    <div class="card" style="margin-top: 14px">
      <h3 style="margin: 0 0 8px">Labels Treated as Threats</h3>
      <p class="muted help" style="margin: 0 0 8px">
        The scanner is off, so type the labels instead, separated by commas.
        They apply when it runs again.
      </p>
      <div class="row" style="gap: 8px; flex-wrap: wrap">
        <input bind:value={labelsText} disabled={savingLabels || !categoriesReady} aria-label="Threat labels, comma separated" placeholder="malware, phishing, scam" style="flex: 1; min-width: min(100%, 200px)" />
        <button onclick={() => saveThreatLabels(labelsText.split(',').map((l) => l.trim().toLowerCase()).filter(Boolean))} disabled={savingLabels || !categoriesReady || !labelsTextDirty}>
          {savingLabels ? 'Saving...' : 'Save Labels'}
        </button>
      </div>
      {#if labelsNotice}<p class="muted" role="status" style="color: var(--ok); margin: 8px 0 0">{labelsNotice}</p>{/if}
      {#if labelsError}<p role="alert" class="dialog-error" style="margin: 8px 0 0">{labelsError}</p>{/if}
    </div>
  {/if}
{:else}
  <div class="card" style="margin-bottom: 14px">
    <div class="spread" style="margin-bottom: 8px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">Labels Treated as Threats</h3>
      {#if isAdmin}
        <button onclick={() => saveThreatLabels()} disabled={savingLabels || !categoriesReady || !labelsDirty}>
          {savingLabels ? 'Saving...' : 'Save Labels'}
        </button>
      {/if}
    </div>
    <p class="muted help" style="margin: 0 0 10px">
      Malware, phishing and scam are selected by default. In Enforce mode, selected
      labels can block when confidence and enforcement requirements are met.
      Other DNS policies still apply.
    </p>
    {#if binary}
      <label class="check" class:muted={!binary.active}>
        <input type="checkbox" checked={threatLabels.includes(binaryLabel)}
          disabled={!binary.active || !isAdmin || savingLabels || !categoriesReady}
          onchange={() => toggleThreatLabel(binaryLabel)} aria-describedby="binary-help" />
        <span>Allow Binary Threat Blocking</span>
      </label>
      <p class="muted help" id="binary-help" style="margin: 4px 0 10px">
        {#if !binary.active}
          No binary model is running. Your preference will apply when one is active.
        {:else if binary.starter}
          The starter model cannot block. Your preference applies when a trained binary model is active.
        {:else}
          Binary findings are eligible by default. Unticking this leaves detection running.
        {/if}
        {#if binary.active && binary.restricted}
          <strong>Enforcement authority currently prevents model-only findings from blocking.</strong>
        {/if}
      </p>
    {/if}
    {#if labelsNotice}<p class="muted" style="color: var(--ok); margin: 0 0 8px">{labelsNotice}</p>{/if}
    {#if labelsError}<p class="dialog-error">{labelsError}</p>{/if}
    {#if removedLabels.length}
      {#if removedVerdictTotal > 0}
        <p class="warn" role="alert">
          Saving deletes {fmt(removedVerdictTotal)} stored threat
          verdict{removedVerdictTotal === 1 ? '' : 's'}: {removedVerdictDetail}.
          They do not come back if you tick the label again.
        </p>
      {:else}
        <p class="muted small" style="margin: 0 0 8px">
          Saving removes {removedLabels.map((label) => titleCase(label)).join(', ')};
          no stored threat verdicts carry
          {removedLabels.length === 1 ? 'that label' : 'those labels'}, so nothing is deleted.
        </p>
      {/if}
    {/if}
    {#if labelChoices.length}
      <div class="labels">
        {#each labelChoices as label (label)}
          <label class="check">
            <input
              type="checkbox"
              checked={threatLabels.includes(label)}
              onchange={() => toggleThreatLabel(label)}
              disabled={!isAdmin || savingLabels || !categoriesReady}
            />
            <span>{titleCase(label)}{#if !modelLabels.includes(label)}<span class="muted"> (not in the loaded model)</span>{/if}</span>
          </label>
        {/each}
      </div>

    {/if}
  </div>


  <div class="card" style="margin-bottom: 14px">
    <h3 style="margin: 0 0 8px">Check a Domain</h3>
    <p class="muted help" style="margin: 0 0 10px">
      Inspect the stored verdict, evidence, enforcement eligibility and actual query history.
    </p>
    <div class="row" style="gap: 8px; flex-wrap: wrap">
      <input
        bind:value={explainInput}
        bind:this={explainField}
        aria-label="Domain to explain"
        disabled={explaining}
        placeholder="news.example.com"
        spellcheck="false"
        style="flex: 1; min-width: min(100%, 220px)"
        onkeydown={(event) => event.key === 'Enter' && runExplain()}
      />
      <button onclick={runExplain} disabled={explaining || !explainInput.trim()}>
        {explaining ? 'Checking...' : 'Explain'}
      </button>
    </div>
    {#if explainError}<p role="alert" class="dialog-error" style="margin: 8px 0 0">{explainError}</p>{/if}
    {#if explainResult}
      <div class="explain" aria-live="polite">
        <div class="row" style="gap: 8px; flex-wrap: wrap">
          <code>{explainResult.domain}</code>
          <span class="pill" class:err={explainResult.blocked === true}>{explainEligibility(explainResult)}</span>
          {#if explainResult.mode}<span class="muted small">{titleCase(explainResult.mode)} mode</span>{/if}
        </div>
        <dl class="decision-grid">
          <div><dt>Stored detection</dt><dd>{explainResult.threat ? titleCase(explainResult.threat.category) : 'No direct threat verdict'}{#if explainResult.threat?.severity === 'disputed'} (Disputed){/if}</dd></div>
          <div><dt>Model threat score</dt><dd>{explainResult.threat?.threat_score != null ? percent(explainResult.threat.threat_score) : 'Not available'}{#if explainResult.threat?.backend}<div class="muted small">{backendLabel(explainResult.threat.backend)}</div>{/if}</dd></div>
          <div><dt>Verdict confidence</dt><dd>{explainResult.threat?.confidence != null ? percent(explainResult.threat.confidence) : 'Not available'}</dd></div>
          <div><dt>Enforcement gate</dt><dd>{explainResult.threat && explainResult.block_threshold != null
            ? `${percent(explainResult.gate_score ?? explainResult.threat.confidence)} / ${percent(explainResult.block_threshold)} threshold`
            : 'Not available'}{#if explainResult.threat?.over_threshold != null} {' · '}{explainResult.threat.over_threshold ? 'Threshold met' : 'Below threshold'}{/if}</dd></div>
          <div><dt>Current source authority (server-wide)</dt><dd>{#if explainStatus?.authority?.enabled}
            Feed: {titleCase(explainStatus.authority.effective_stages?.feed || 'unknown')} · Model: {titleCase(explainStatus.authority.effective_stages?.model || 'unknown')}
          {:else if explainStatus?.authority?.enabled === false}Source grading off{:else}Not available{/if}</dd></div>
          {#if explainResult.category_blocking_groups?.length}<div><dt>Category filtering groups</dt><dd>{explainResult.category_blocking_groups.join(', ')}</dd></div>{/if}
          <div><dt>Actual DNS outcome (latest matching query)</dt><dd>
            {#if recentQuery}
              <strong>{titleCase(recentQuery.outcome)}</strong>{#if recentQuery.rcode} · {recentQuery.rcode}{/if}
              {#if recentQuery.outcome === 'blocked' && recentQuery.block?.source}<div class="muted small">Blocked by {blockSourceLabel(recentQuery.block.source)}</div>{/if}
              <div class="muted small">{formatDateTime(recentQuery.ts)} · {recentQuery.client}</div>
            {:else if explaining}Checking query history…
            {:else if queryError}Query history unavailable.
            {:else}No exact match in the 50 most recent search results.
            {/if}
            <div class="muted small">Historical and client-specific, not a prediction of the next query.</div>
            {#if onShowQueries}<button class="link" onclick={() => onShowQueries(explainResult.domain)}>View Query Log</button>{/if}</dd></div>
        </dl>
        <h4>Server reasons and evidence</h4>
        <p class="muted small">These reasons describe global policy and stored findings, not a particular client query.</p>
        <ul>
          {#each (explainResult.reasons || []) as reason, i (i)}
            <li>{reason}</li>
          {/each}
        </ul>
        <p class="muted small" style="margin: 0">
          {#if explainResult.threat}
            {#if explainResult.threat.evidence}
              <span class="evidence-line">Evidence: {explainResult.threat.evidence}.</span>
            {/if}
            {#if explainResult.page_reading}
              The page read as <strong>{titleCase(explainResult.page_reading.category)}</strong>
              at {percent(explainResult.page_reading.confidence)}{#if explainResult.page_reading.cues?.length}
                ({explainResult.page_reading.cues.slice(0, 3).join(', ')}){/if}.
            {/if}
            {#if explainResult.page_adjustment}
              The <strong>{pageRuleLabel(explainResult.page_adjustment.rule)}</strong> page rule
              {#if explainResult.page_adjustment.confidence < explainResult.page_adjustment.prior_confidence}
                capped it from {percent(explainResult.page_adjustment.prior_confidence)}
                to {percent(explainResult.page_adjustment.confidence)}
              {:else}
                raised it from {percent(explainResult.page_adjustment.prior_confidence)}
                to {percent(explainResult.page_adjustment.confidence)}
              {/if}
              when the page behind it was read.
            {/if}
          {:else}
            No threat verdict yet.
          {/if}
          {#if explainResult.category}
            Category {titleCase(explainResult.category.category)} at {percent(explainResult.category.confidence)}.
          {/if}
          {#if explainResult.sighting}
            Looked up on {fmt(explainResult.sighting.days)} day{explainResult.sighting.days === 1 ? '' : 's'}
            by {fmt(explainResult.sighting.clients)}{explainResult.sighting.clients >= 16 ? '+' : ''} client{explainResult.sighting.clients === 1 ? '' : 's'}{#if explainResult.sighting.established}{' '}(established on this network){/if}.
          {/if}
          {#if explainResult.threat_feed}
            Listed by {explainResult.threat_feed.source} as {titleCase(explainResult.threat_feed.label)}.
          {/if}
        </p>
        {#if explainResult.signals?.length}
          <dl class="signals small">
            {#each explainResult.signals as s (s.signal)}
              <dt>
                <span class="pill tag" class:ok={s.direction === 'benign'} class:err={s.direction === 'threat'} title={s.direction}>{signalLabel(s.signal)}</span>
                {#if s.value != null}<span class="muted">{percent(s.value)}</span>{/if}
              </dt>
              <dd class="muted">{s.detail}</dd>
            {/each}
          </dl>
          <p class="muted small" style="margin: 0">
            These inputs are scored on their own. The gate can compare confidence or the fused/calibrated score. Authority, overrides and client filtering also affect enforcement.
          </p>
        {/if}
      </div>
    {/if}
  </div>

  <div class="card detected-threats">
    <div class="spread" style="margin-bottom: 10px; gap: 10px; flex-wrap: wrap">
      <h3 id="detected-threats-heading" style="margin: 0">Detected Threats ({fmt(total)})</h3>
      <div class="row" style="gap: 8px; flex-wrap: wrap">
        <input type="search" placeholder="Search Domains" aria-label="Search domains" bind:value={search} style="min-width: min(100%, 200px)" />
        <select bind:value={categoryFilter} aria-label="Filter by category" style="min-width: 150px">
          <option value="">All Categories</option>
          {#each categories as category (category)}
            <option value={category}>{titleCase(category)}</option>
          {/each}
        </select>
        <select bind:value={severityFilter} aria-label="Filter by severity" style="min-width: 145px">
          {#each SEVERITY_FILTERS as f (f.label)}
            <option value={f.value}>{f.label}</option>
          {/each}
        </select>
        <select bind:value={exemptionFilter} aria-label="Filter by exemption" style="min-width: 145px">
          {#each EXEMPTION_FILTERS as f (f.label)}
            <option value={f.value}>{f.label}</option>
          {/each}
        </select>
        <button class="secondary" title="For review: every threat finding that matches your filters, including monitored and disputed ones, with why it was flagged and its signals (CSV)" onclick={exportFindings} disabled={!!exporting}>
          {exporting === 'findings' ? 'Exporting...' : 'Export All Findings'}
        </button>
        <button class="secondary" title="Only the domains the AI blocks (confident, undisputed, not exempt), with category, confidence and re-check date (CSV). Ignores the filters." onclick={() => exportThreats('csv')} disabled={!!exporting}>
          {exporting === 'csv' ? 'Exporting...' : 'Export Block List (CSV)'}
        </button>
        <button class="secondary" title="The same block list as plain domains, one per line, to load into another blocker (TXT). Ignores the filters." onclick={() => exportThreats('list')} disabled={!!exporting}>
          {exporting === 'list' ? 'Exporting...' : 'Export Block List (TXT)'}
        </button>
        <button class="secondary" title="Your own exemptions, &quot;not a threat&quot; marks and relabels, e.g. for retraining a model offline (CSV)" onclick={exportCorrections} disabled={!!exporting}>
          {exporting === 'corrections' ? 'Exporting...' : 'Export My Corrections'}
        </button>
        <button class="secondary" onclick={load}>Reload</button>
        <ColumnPicker table="ai-threats" columns={COLUMNS} />
      </div>
    </div>
    <p class="muted small">Block eligibility is shown across the server. Client filtering groups and allow rules determine the DNS outcome.</p>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex (Make horizontal scrolling available to keyboard users.) -->
    <div class="table-wrap detected-threats-scroll" role="region" aria-labelledby="detected-threats-heading" tabindex="0">
    <table class="detected-threats-table stacked-rows">
      <thead>
        <tr>
          <th>Domain</th>
          {#if show('category')}<th>Category</th>{/if}
          {#if show('found-by')}<th title="Which model found the threat: the binary threat detector or the category model">Found By</th>{/if}
          {#if show('state')}<th>State</th>{/if}
          {#if show('decision')}<th title="Global threat eligibility before client filtering rules">Decision</th>{/if}
          {#if show('confidence')}<th class="num">Confidence</th>{/if}
          {#if show('score')}<th class="num" title="The model's threat score before evidence and the block threshold">Threat Score</th>{/if}
          {#if show('signals')}<th title="Each input scored on its own, for inspection only: none of them decides">Signals</th>{/if}
          {#if show('reason')}<th title="Why the domain was judged a threat, and the evidence the scanner weighed (hover an item for its full text)">Why</th>{/if}
          {#if show('seen')}<th class="num" title="In how many scans the domain showed up in your DNS traffic">Seen</th>{/if}
          {#if show('detected')}<th title="When the domain was first found a threat (kept across re-checks)">Detected</th>{/if}
          {#if show('classified')}<th title="When the domain was last classified: its latest scan or re-check">Classified</th>{/if}
          {#if show('re-check')}<th title="When the threat expires: it is checked again if the domain is still being queried, and dropped otherwise">Re-Check</th>{/if}
          {#if isAdmin}<th class="num">Actions</th>{/if}
        </tr>
      </thead>
      <tbody>
        {#each rows as r (r.domain)}
          <tr>
            <td class="threat-domain"><span class="stack-label">Domain</span>
              <button class="link domain-link" onclick={async () => { explainInput = r.domain; await tick(); explainField?.focus(); explainField?.scrollIntoView({ block: 'center' }); runExplain(); }} disabled={explaining}><code>{r.domain}</code></button>
            </td>
            {#if show('category')}
            <td><span class="stack-label">Category</span>
              {#if r.category_override}
                <span title={r.category ? `Your label; the AI detected ${titleCase(r.category)}` : 'Your label'}>{titleCase(r.category_override)}</span>
                <span class="pill ok tag" title="You labelled this domain a threat: it counts as one whatever the AI scored">Set By You</span>
                {#if r.category && r.category !== r.category_override}<div class="muted" style="font-size: 0.75rem">Detected: {titleCase(r.category)}</div>{/if}
              {:else if r.category}
                {titleCase(r.category)}
                {#if r.classification && r.classification !== r.category}
                  <div class="muted" style="font-size: 0.75rem" title="What the categorization pass called the domain; the threat score is what made it a threat">Classified: {titleCase(r.classification)}</div>
                {/if}
              {:else}<span class="muted">-</span>{/if}
            </td>
            {/if}
            {#if show('found-by')}
            <td title={r.backend ? backendLabel(r.backend) : ''}><span class="stack-label">Found By</span>{foundBy(r.backend)}</td>
            {/if}
            {#if show('state')}
            <td><span class="stack-label">State</span>
              {#if r.not_threat}
                <span class="pill ok tag" title="You marked this domain as not a threat: the detection is kept for audit but never blocks">Mislabelled</span>
              {:else if r.severity === 'disputed'}
                <span class="pill" title="Disputed by the verifier or by this network's own evidence (see Evidence): the domain is never auto-blocked">Disputed</span>
              {:else if r.blocked}
                <span class="pill err" title="Matches the threat block snapshot before client filtering rules">Threat Block Eligible</span>
              {:else if r.category_blocked}
                <span class="pill err" title="An enabled filtering group blocks the assigned category">Category Block Eligible</span>
              {:else if r.overridden}
                <span class="pill ok tag" title="Exempt: the operator's allow override vetoed blocking for this domain">Exempt</span>
              {:else}
                <span class="pill" title="No matching global threat or category block eligibility">No Eligible Block</span>
              {/if}
            </td>
            {/if}
            {#if show('decision')}
            <td><span class="stack-label">Decision</span>
              {#if r.decision === 'block'}
                <span class="pill err" title="Matches the threat block snapshot before client filtering rules">Block Eligible</span>
              {:else if r.decision === 'override'}
                <span class="pill ok tag" title="Your decision wins: exempt, or marked not a threat">Override</span>
              {:else if r.decision === 'monitor'}
                <span class="pill" title="Detected and reported, but the enforcement rules do not block it">Monitor</span>
              {:else}
                <span class="pill" title="Not blocked">Allow</span>
              {/if}
            </td>
            {/if}
            {#if show('confidence')}
              <td class="num"><span class="stack-label">Confidence</span>{percent(r.confidence)}</td>
            {/if}
            {#if show('score')}
              <td class="num" title={r.threat_score == null ? 'Not scored: this backend reports no per-label probability' : 'The model\'s own threat score'}><span class="stack-label">Threat Score</span>
                {r.threat_score == null ? 'N/A' : percent(r.threat_score)}
              </td>
            {/if}
            {#if show('signals')}
              <td class="signals-cell"><span class="stack-label">Signals</span>
                {#each r.signals || [] as s (s.signal)}
                  <span class="pill tag" class:ok={s.direction === 'benign'} class:err={s.direction === 'threat'} title={`${signalLabel(s.signal)} (${s.direction}): ${s.detail}`}>
                    {signalLabel(s.signal)}
                  </span>
                {:else}
                  <span class="muted">-</span>
                {/each}
              </td>
            {/if}
            {#if show('reason')}
              <td class="why"><span class="stack-label">Why</span>
                <div class="why-verdict" title={r.reason}>{threatVerdict(r)}</div>
                {#if evidenceItems(r.evidence).length}
                  <ul class="why-evidence">
                    {#each evidenceItems(r.evidence) as item, i (i)}
                      <li title={item.full}>{item.short}</li>
                    {/each}
                  </ul>
                {/if}
              </td>
            {/if}
            {#if show('seen')}<td class="num"><span class="stack-label">Seen</span>{fmt(r.observations)}</td>{/if}
            {#if show('detected')}<td class="muted nowrap" title={stampTime(r.first_detected_at, formatDateTime)}><span class="stack-label">Detected</span>{stampTime(r.first_detected_at, formatDate)}</td>{/if}
            {#if show('classified')}<td class="muted nowrap" title={stampTime(r.classified_at, formatDateTime)}><span class="stack-label">Classified</span>{stampTime(r.classified_at, formatDate)}</td>{/if}
            {#if show('re-check')}<td class="muted nowrap"><span class="stack-label">Re-Check</span>{stampTime(r.expires_at, formatDate)}</td>{/if}
            {#if isAdmin}
              <td class="num actions-cell">
                {#if r.not_threat}
                  <button class="secondary" style="padding: 2px 8px; font-size: 0.75rem" title="Restore: treat this detection as a threat again" disabled={changingFinding} onclick={() => restoreThreat(r.domain)}>Restore</button>
                {:else}
                  {#if r.overridden}
                    <IconButton disabled={changingFinding} icon="disallow" label="Unexempt: let the AI block this domain again" onclick={() => setExempt(r.domain, false)} />
                  {:else}
                    <IconButton disabled={changingFinding} icon="allow" label="Exempt: never let the AI block this domain or its subdomains" onclick={() => setExempt(r.domain, true)} />
                  {/if}
                  {#if r.category_override}
                    <IconButton disabled={changingFinding} icon="undo" label="Remove your label: let the AI decide again" onclick={() => clearLabel(r.domain)} />
                  {:else}
                    <IconButton disabled={changingFinding} icon="tag" label="Mislabelled: not a threat, record a correction that stops this detection blocking" title="Not a threat: record a correction that stops this detection blocking" onclick={() => (correctionDomain = r.domain)} />
                  {/if}
                {/if}
              </td>
            {/if}
          </tr>
        {/each}
      </tbody>
    </table>
    </div>
    {#if !rows.length}
      <p class="muted">
        {#if search.trim() || categoryFilter.trim() || severityFilter || exemptionFilter}
          No threats match these filters.
        {:else}
          No threats found yet. Ordinary sites never appear here.
        {/if}
      </p>
    {/if}
  </div>

  {#if total > PER_PAGE}
    <div class="row" style="margin-top: 12px">
      <button class="secondary" onclick={() => goPage(-1)} disabled={page <= 1}>← Prev</button>
      <span class="muted">Page {page} of {pages()}</span>
      <button class="secondary" onclick={() => goPage(1)} disabled={page >= pages()}>Next →</button>
    </div>
  {/if}
{/if}

{#if !loading}
  <div style="margin-top: 14px">
    <AiExemptions />
  </div>
{/if}

{#if exemptionDomain}
  <AiExemptionDialog
    domain={exemptionDomain}
    onCancel={() => (exemptionDomain = null)}
    onConfirm={(reason) => applyExemption(exemptionDomain, true, reason)}
  />
{/if}

{#if correctionDomain}
  <AiCorrectionDialog
    domain={correctionDomain}
    busy={changingFinding}
    categories={categories.filter((c) => !savedLabels.some((l) => l.toLowerCase() === c.toLowerCase()))}
    onCancel={() => (correctionDomain = null)}
    onConfirm={(reason, category) => applyCorrection(correctionDomain, reason, category)}
  />
{/if}

<style>
  .decision-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr)); gap: 10px; margin: 12px 0; }
  .decision-grid > div { min-width: 0; padding: 10px; background: var(--panel-2); border-radius: 6px; }
  .decision-grid dt { color: var(--muted); font-size: .8rem; }
  .decision-grid dd { margin: 4px 0 0; overflow-wrap: anywhere; }
  .domain-link { max-width: 100%; text-align: left; overflow-wrap: anywhere; white-space: normal; }
  .explain { margin-top: 12px; }
  .explain ul { margin: 8px 0; padding-left: 18px; font-size: 0.85rem; }
  .explain li { margin: 2px 0; }
  .explain .small { font-size: 0.78rem; }
  .why { min-inline-size: 11rem; max-inline-size: 18rem; font-size: 0.8rem; }
  .why-verdict { font-weight: 500; }
  .why-evidence { margin: 4px 0 0; padding-left: 1.1em; color: var(--muted); }
  .why-evidence li { margin: 1px 0; }
  .evidence-line { display: block; margin: 2px 0; word-break: break-word; }
  .warn { color: var(--danger); font-size: 0.85rem; margin: 0 0 8px; }
  /* The label-editor and Check a Domain errors use this class too; without a
     rule here they rendered in the normal text colour, not as errors. */
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
  .labels { display: flex; flex-wrap: wrap; gap: 6px 18px; }
  .check { display: flex; align-items: center; gap: 6px; font-size: 0.85rem; }
  .check input { width: auto; }
  .nowrap { white-space: nowrap; }
  .tag { margin-left: 6px; }
  /* Wide enough for two or three chips a line: left to the table's own
     layout the column collapsed and every chip took a row of its own. */
  .detected-threats, .detected-threats-scroll { min-inline-size: 0; max-inline-size: 100%; }
  .detected-threats-table { inline-size: 100%; }
  .detected-threats-table th, .detected-threats-table td { padding-inline: 7px; }
  .detected-threats-table th { white-space: normal; }
  .detected-threats-table td { overflow-wrap: anywhere; }
  .threat-domain { min-inline-size: 7rem; max-inline-size: 16rem; }
  .threat-domain code { white-space: normal; overflow-wrap: anywhere; }
  .signals-cell { min-width: 7rem; max-width: 14rem; }
  .signals-cell .tag { margin: 1px 3px 1px 0; }
  dl.signals { display: grid; grid-template-columns: max-content 1fr; gap: 3px 10px; align-items: baseline; margin: 6px 0 8px; }
  dl.signals dt, dl.signals dd { margin: 0; }
  /* A card too narrow for the table gets one labelled block per threat
     (.stacked-rows in app.css) instead of twelve columns to scroll through. The
     domain and the Why column take a full line, so nothing has to break
     mid-word. */
  :global(.detected-threats-table.is-stacked) td.threat-domain,
  :global(.detected-threats-table.is-stacked) td.why { display: block; }
  :global(.detected-threats-table.is-stacked) td.threat-domain > .stack-label,
  :global(.detected-threats-table.is-stacked) td.why > .stack-label { display: block; margin-bottom: 2px; }
  /* The floors and caps that kept the scrolled columns readable are moot. */
  :global(.detected-threats-table.is-stacked) td.threat-domain { min-inline-size: 0; max-inline-size: none; }
  :global(.detected-threats-table.is-stacked) td.why { min-inline-size: 0; max-inline-size: none; }
  :global(.detected-threats-table.is-stacked) .signals-cell { min-width: 0; max-width: none; }
  /* The chips need the whole line: sharing it with the label squeezed their
     text into two letters a line. */
  :global(.detected-threats-table.is-stacked) td.signals-cell { display: block; }
  :global(.detected-threats-table.is-stacked) td.signals-cell > .stack-label { display: block; margin-bottom: 2px; }
  :global(.detected-threats-table.is-stacked) .signals-cell .tag { white-space: nowrap; }
</style>
