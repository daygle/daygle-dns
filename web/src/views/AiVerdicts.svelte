<script>
  import { onDestroy } from "svelte";
  import { latestRequest, activeThreatLabels, canManageAi } from "./aiWorkflow.js";
  import IconButton from '../IconButton.svelte';
  import { markAsShown } from '../shownItems.js';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { csvQuery, exportFilename, isFiltered, saveText } from '../download.js';
  import { formatDate, formatDateTime } from '../datetime.svelte.js';
  import { backendLabel, evidenceItems, percent, stampTime, STATUS_LABELS, titleCase } from '../aiLabels.js';
  import ColumnPicker from '../ColumnPicker.svelte';
  import { isHidden } from '../columns.svelte.js';
  import AiExemptionDialog from './AiExemptionDialog.svelte';

  const COLUMNS = [
    { key: 'domain', label: 'Domain', locked: true },
    { key: 'category', label: 'Category' },
    { key: 'status', label: 'Status' },
    { key: 'confidence', label: 'Confidence' },
    { key: 'seen', label: 'Seen' },
    { key: 'evidence', label: 'Evidence' },
    { key: 'classified', label: 'Classified' },
    { key: 're-check', label: 'Re-Check' },
  ];
  const show = (key) => !isHidden('ai-verdicts', key);

  const PER_PAGE = 50;
  const STATUS_FILTERS = [
    { value: '', label: 'All Statuses' },
    { value: 'classified', label: 'Classified' },
    { value: 'pending', label: 'Waiting' },
    { value: 'skipped', label: 'Skipped' },
  ];
  const EXEMPTION_FILTERS = [
    { value: '', label: 'All Domains' },
    { value: 'exempt', label: 'Exempt' },
    { value: 'not_exempt', label: 'Not Exempt' },
  ];

  const LABEL_FILTERS = [
    { value: '', label: 'All Labels' },
    { value: 'set', label: 'Set By You' },
    { value: 'scanner', label: "Scanner's Label" },
    { value: 'page_disputed', label: 'Page Disagrees' },
    { value: 'unconfirmed', label: 'Awaiting Confirmation' },
  ];

  let rows = $state([]);
  let total = $state(0);
  let page = $state(1); // 1-based; mirrors the server's clamped parameter
  let statusFilter = $state('');
  let categoryFilter = $state('');
  let categories = $state([]);
  // The labels ticked as threats: relabelling a domain with one makes it a
  // threat.
  let threatLabels = $state([]);
  let exemptionFilter = $state('');
  let labelFilter = $state('');
  let search = $state('');
  let loading = $state(true);
  let error = $state(null);
  let notice = $state(null);
  let exemptionDomain = $state(null);
  let disabled = $state(false); // true when the scanner is off (404)
  let exporting = $state(false);

  // Viewers are read-only (the server refuses their exemption changes);
  // with sign-in off there is no stored user at all.
  const isAdmin = canManageAi(getStoredUser());

  async function loadCategories() {
    try {
      const status = await api.aiStatus();
      categories = [...new Set(status?.backend_categories || [])].sort();
      // The effective set: the built-in families minus the operator's
      // removals, plus the labels they added.
      threatLabels = activeThreatLabels(status).map((l) =>
        l.toLowerCase(),
      );
    } catch {
      categories = [];
      threatLabels = [];
    }
  }

  function qs() {
    const params = new URLSearchParams();
    if (statusFilter) params.set('status', statusFilter);
    if (categoryFilter.trim()) params.set('category', categoryFilter.trim());
    if (exemptionFilter) params.set('exemption', exemptionFilter);
    if (labelFilter) params.set('label', labelFilter);
    if (search.trim()) params.set('q', search.trim());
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
      const data = await api.aiVerdicts(qs());
      if (!current()) return;
      rows = data.entries || [];
      total = data.total || 0;
      disabled = false;
      page = data.page || page;
      // Past the end (verdicts were dropped or exempted since the page was
      // opened): show the last page instead of an empty one.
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

  // Relabel a domain: the operator's category wins over the model's and is
  // what filtering groups match when they block a category.
  // `select` is the dropdown: it is one-way bound, so a change that is not
  // applied (nothing to clear, or the request failed) is put back on screen.
  // Domains with a relabel in flight: their dropdown is disabled until the
  // save and reload finish, so two changes to one row cannot overlap (a
  // failed earlier save would otherwise roll back a later one that won).
  let savingCategory = $state(new Set());

  async function setCategory(row, category, select) {
    if (savingCategory.has(row.domain)) return;
    const shown = row.category || '';
    const revert = () => {
      if (select) select.value = shown;
    };
    if (category === shown) return;
    if (!category && !row.category_overridden) {
      // "-" on the scanner's own label: there is no relabel to clear.
      revert();
      return;
    }
    notice = null;
    error = null;
    savingCategory = new Set(savingCategory).add(row.domain);
    try {
      if (category) {
        await api.aiOverride(row.domain, 'category', { category, check: markAsShown(row) });
        notice = threatLabels.includes(category.toLowerCase())
          ? `${row.domain} is now labelled ${titleCase(category)}, a threat: it appears on the Threats tab and blocks in Enforce mode.`
          : `${row.domain} is now categorized as ${titleCase(category)}. If the AI had flagged it as a threat, that no longer blocks.`;
      } else {
        await api.aiOverride(row.domain, 'clear_category', { check: markAsShown(row) });
        notice = `${row.domain} uses the scanner's category again.`;
      }
      await load();
    } catch (e) {
      revert();
      await load();
      error = formatApiError(e);
    } finally {
      const next = new Set(savingCategory);
      next.delete(row.domain);
      savingCategory = next;
    }
  }

  // The dropdown's choices for one row: the backend's labels plus the row's
  // own, which a model swap may have dropped from the list (without it the
  // dropdown silently showed another category).
  function rowCategories(row) {
    return row.category && !categories.includes(row.category)
      ? [...categories, row.category].sort()
      : categories;
  }

  function setExempt(domain, exempt) {
    if (exempt) {
      exemptionDomain = domain;
      return;
    }
    applyExemption(domain, false, '');
  }

  async function applyExemption(domain, exempt, reason) {
    exemptionDomain = null;
    notice = null;
    error = null;
    try {
      await api.aiOverride(domain, exempt ? 'allow' : 'clear', { reason, check: markAsShown(rows.find((r) => r.domain === domain)) });
      notice = exempt
        ? `${domain} and its subdomains are now exempt from AI blocking.`
        : `${domain} is no longer exempt.`;
      await load();
    } catch (e) {
      await load();
      error = formatApiError(e);
    }
  }

  // Every classification the filters match, unpaged, for review offline.
  async function exportCsv() {
    exporting = true;
    error = null;
    notice = null;
    try {
      const query = qs();
      const text = await api.aiVerdictsCsv(csvQuery(query));
      const filename = exportFilename('classifications', 'csv');
      saveText(text, 'text/csv;charset=utf-8', filename);
      notice = isFiltered(query)
        ? `Saved ${filename}: every classification that matches your filters.`
        : `Saved ${filename}: every classification.`;
    } catch (e) {
      error = formatApiError(e);
    } finally {
      exporting = false;
    }
  }

  function pages() {
    return Math.max(1, Math.ceil(total / PER_PAGE));
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }

  // Reload on mount and whenever a filter changes (back to page 1, since the
  // filter changed the list). Typing in the search box waits for a pause.
  let searchTimer;
  let firstLoad = true;
  loadCategories();

  $effect(() => {
    statusFilter;
    categoryFilter;
    exemptionFilter;
    labelFilter;
    search;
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
      There are no classifications. Turn the scanner on in the Settings tab; it
      starts after the next restart.
    </p>
  </div>
{:else}
  <div class="card">
    <div class="spread" style="margin-bottom: 10px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">Classifications ({fmt(total)})</h3>
      <div class="row" style="gap: 8px; flex-wrap: wrap">
        <input type="search" placeholder="Search Domains" aria-label="Search domains" bind:value={search} style="min-width: min(100%, 200px)" />
        <select bind:value={categoryFilter} aria-label="Filter by category" style="min-width: 150px">
          <option value="">All Categories</option>
          {#each categories as category (category)}
            <option value={category}>{titleCase(category)}</option>
          {/each}
        </select>
        <select bind:value={statusFilter} aria-label="Filter by status" style="min-width: 150px">
          {#each STATUS_FILTERS as f (f.label)}
            <option value={f.value}>{f.label}</option>
          {/each}
        </select>
        <select bind:value={exemptionFilter} aria-label="Filter by exemption" style="min-width: 150px">
          {#each EXEMPTION_FILTERS as f (f.label)}
            <option value={f.value}>{f.label}</option>
          {/each}
        </select>
        <select bind:value={labelFilter} aria-label="Filter by who set the category" style="min-width: 150px">
          {#each LABEL_FILTERS as f (f.label)}
            <option value={f.value}>{f.label}</option>
          {/each}
        </select>
        <button class="secondary" title="For review: every classification that matches your filters, with its evidence (CSV)" onclick={exportCsv} disabled={exporting}>
          {exporting ? 'Exporting...' : 'Export All Classifications'}
        </button>
        <button class="secondary" onclick={load}>Reload</button>
        <ColumnPicker table="ai-verdicts" columns={COLUMNS} />
      </div>
    </div>
    <p class="muted" style="margin: 0 0 10px">
      Your label is final on both tabs: a threat label makes the domain a
      threat, any other label stops the AI blocking it as one.
    </p>
    <div class="table-wrap">
    <table class="verdicts stacked-rows">
      <thead>
        <tr>
          <th>Domain</th>
          {#if show('category')}<th>Category</th>{/if}
          {#if show('status')}<th>Status</th>{/if}
          {#if show('confidence')}<th class="num">Confidence</th>{/if}
          {#if show('seen')}<th class="num" title="In how many scans the domain showed up in your DNS traffic">Seen</th>{/if}
          {#if show('evidence')}<th>Evidence</th>{/if}
          {#if show('classified')}<th title="When the domain was last classified: its latest scan or re-check">Classified</th>{/if}
          {#if show('re-check')}<th title="When the classification expires: it is checked again if the domain is still being queried, and dropped otherwise">Re-Check</th>{/if}
          {#if isAdmin}<th class="num">Actions</th>{/if}
        </tr>
      </thead>
      <tbody>
        {#each rows as r (r.domain)}
          <tr>
            <td class="domain-cell"><span class="stack-label">Domain</span>
              <code>{r.domain}</code>{#if r.overridden}<span class="pill ok tag" title="Never auto-blocked by the AI">Exempt</span>{/if}
            </td>
            {#if show('category')}
            <td><span class="stack-label">Category</span>
              {#if isAdmin && categories.length}
                <div class="category-cell">
                  <select
                    class="category-select"
                    value={r.category || ''}
                    disabled={savingCategory.has(r.domain)}
                    aria-label={`Category for ${r.domain}`}
                    title={r.category_overridden ? "Your label overrides the scanner's" : "The scanner's label"}
                    onchange={(e) => setCategory(r, e.currentTarget.value, e.currentTarget)}
                  >
                    <!-- Only a relabelled row has something to clear: choosing
                         this on a row the scanner labelled did nothing. -->
                    <option value="" disabled={!r.category_overridden}>{r.category_overridden ? "Scanner's Label" : '-'}</option>
                    {#each rowCategories(r) as category (category)}
                      <option value={category}>{titleCase(category)}{threatLabels.includes(category.toLowerCase()) ? ' (Threat)' : ''}</option>
                    {/each}
                  </select>
                  {#if r.category_overridden}
                    <span class="pill ok tag" title="You set this category; the scanner keeps classifying the domain">Set By You</span>
                    <IconButton icon="undo" label="Reset: use the scanner's category again" disabled={savingCategory.has(r.domain)} onclick={() => setCategory(r, '', null)} />
                  {/if}
                </div>
              {:else if r.category}
                {titleCase(r.category)}
              {:else}<span class="muted">-</span>{/if}
            </td>
            {/if}
            {#if show('status')}
            <td><span class="stack-label">Status</span>
              <span
                class="pill"
                class:ok={r.status === 'classified'}
                title={r.status === 'pending' ? 'Classified on the next scan' : `${stampTime(r.classified_at, formatDateTime)} by ${backendLabel(r.backend)}`}
              >{STATUS_LABELS[r.status] || titleCase(r.status)}</span>
            </td>
            {/if}
            {#if show('confidence')}
              <td class="num"><span class="stack-label">Confidence</span>
                {r.status === 'pending' || !r.category ? '-' : percent(r.confidence)}
              </td>
            {/if}
            {#if show('seen')}<td class="num"><span class="stack-label">Seen</span>{fmt(r.observations)}</td>{/if}
            {#if show('evidence')}
              <td class="muted evidence"><span class="stack-label">Evidence</span>
                {#if evidenceItems(r.evidence).length}
                  <ul class="evidence-list">
                    {#each evidenceItems(r.evidence) as item, i (i)}<li title={item.full}>{item.short}</li>{/each}
                  </ul>
                {:else}-{/if}
              </td>
            {/if}
            {#if show('classified')}<td class="muted nowrap" title={stampTime(r.classified_at, formatDateTime)}><span class="stack-label">Classified</span>{stampTime(r.classified_at, formatDate)}</td>{/if}
            {#if show('re-check')}<td class="muted nowrap"><span class="stack-label">Re-Check</span>{stampTime(r.expires_at, formatDate)}</td>{/if}
            {#if isAdmin}
              <td class="num actions-cell">
                {#if r.overridden}
                  <IconButton icon="disallow" label="Unexempt: let the AI block this domain again" onclick={() => setExempt(r.domain, false)} />
                {:else}
                  <IconButton icon="allow" label="Exempt: never let the AI block this domain or its subdomains" onclick={() => setExempt(r.domain, true)} />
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
        {#if search.trim() || categoryFilter.trim() || statusFilter || exemptionFilter || labelFilter}
          No classifications match these filters.
        {:else}
          No classifications yet. They appear as your network looks up domains.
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

{#if exemptionDomain}
  <AiExemptionDialog
    domain={exemptionDomain}
    onCancel={() => (exemptionDomain = null)}
    onConfirm={(reason) => applyExemption(exemptionDomain, true, reason)}
  />
{/if}

<style>
  .nowrap { white-space: nowrap; }
  .tag { margin-left: 6px; }
  /* The dropdown, the relabel pill and the reset icon wrap instead of sharing
     one line: the Category column then needs only the width of the dropdown,
     which is what kept the whole table scrolling sideways on a desktop. */
  .category-cell { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
  .category-cell .tag { margin-left: 0; white-space: nowrap; flex: none; }
  .category-select { min-width: 132px; }
  /* This column is prose that is truncated anyway (the full text is the cell's
     title), while the Domain column holds an identifier that has to be read,
     so its share of the width follows the window: 160px when the table is
     tight around 1254px, widening to the old 200px once there is room. */
  .evidence {
    min-inline-size: 10rem;
    max-width: clamp(180px, calc(18vw - 28px), 260px);
    font-size: 0.78rem;
  }
  /* One short line per note; the whole note shows on hover. */
  .evidence-list { margin: 0; padding-left: 1.1em; }
  .evidence-list li { margin: 1px 0; }
  /* Dotted domain segments offer no break opportunity, so one long name could
     force the whole table to scroll. This cell alone may break inside a
     segment, and the floor stops that permission from collapsing the column
     to a sliver at narrower widths. */
  .verdicts td.domain-cell {
    min-inline-size: 9rem;
    overflow-wrap: anywhere;
  }
  /* The block layout itself is .stacked-rows (app.css), shared with the trial
     table. Only what this table needs on top of it lives here: prose and domain
     names get their own line instead of being right-aligned in a row. */
  :global(.verdicts.is-stacked) td.domain-cell,
  :global(.verdicts.is-stacked) td.evidence { display: block; }
  :global(.verdicts.is-stacked) td.domain-cell > .stack-label,
  :global(.verdicts.is-stacked) td.evidence > .stack-label { display: block; margin-bottom: 2px; }
  :global(.verdicts.is-stacked) .category-cell { justify-content: flex-end; }
  :global(.verdicts.is-stacked) .category-select { min-width: 0; max-width: 100%; }
</style>
