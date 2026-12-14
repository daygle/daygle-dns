<script>
  // On an HA backup: the AI results copied from the primary (docs/HA.md),
  // read-only and labelled with where they came from. The backup's own
  // scanner, if it runs at all, is shown by the rest of the page.
  import { api, formatApiError } from '../api.js';
  import { formatDateTime } from '../datetime.svelte.js';
  import { titleCase } from '../aiLabels.js';
  import { ha, primaryName } from '../ha.svelte.js';

  const KINDS = [
    { value: 'threat', label: 'Blocked Threats' },
    { value: 'label', label: 'Category Labels' },
    { value: 'exempt', label: 'Not a Threat' },
  ];
  const LIMIT = 100;

  let kind = $state('threat');
  let search = $state('');
  let items = $state([]);
  let total = $state(0);
  let origin = $state('');
  let loading = $state(true);
  let error = $state('');

  const source = $derived(origin || primaryName(ha.status));

  let seq = 0;
  async function load() {
    const mine = ++seq;
    loading = true;
    try {
      const params = new URLSearchParams({ kind, q: search.trim(), limit: String(LIMIT) });
      const res = await api.haSyncedAi(params.toString());
      if (mine !== seq) return;
      items = res.items || [];
      total = res.total || 0;
      origin = res.origin || '';
      error = '';
    } catch (e) {
      if (mine === seq) error = formatApiError(e);
    } finally {
      if (mine === seq) loading = false;
    }
  }

  $effect(() => {
    kind;
    search;
    const t = setTimeout(load, 200);
    return () => clearTimeout(t);
  });
</script>

<div class="card" style="margin-bottom: 14px">
  <h3 style="margin: 0 0 6px">From {source}'s AI</h3>
  <p class="muted" style="margin-top: 0">
    Results copied from {source} with the rest of its settings. This backup
    applies them even with its own scanner off; correct them on {source}.
  </p>
  <div class="toolbar" style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px">
    <select bind:value={kind} aria-label="Kind of synced result">
      {#each KINDS as k (k.value)}<option value={k.value}>{k.label}</option>{/each}
    </select>
    <input type="search" placeholder="Search domains" aria-label="Search synced domains" bind:value={search} />
  </div>
  {#if error}
    <p role="alert" style="color: var(--danger); margin-bottom: 0">{error}</p>
  {:else if loading && items.length === 0}
    <p class="muted" style="margin-bottom: 0">Loading...</p>
  {:else if items.length === 0}
    <p class="muted" style="margin-bottom: 0">
      {search.trim() ? 'No synced results match this search.' : `Nothing of this kind has been copied from ${source}.`}
    </p>
  {:else}
    <div class="table-wrap">
      <table class="stacked-rows">
        <thead>
          <tr>
            <th>Domain</th>
            {#if kind !== 'exempt'}<th>Category</th><th>Until</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each items as row (row.domain)}
            <tr>
              <td><span class="stack-label">Domain</span><code>{row.domain}</code>{#if row.exact_host} <span class="muted">(this name only)</span>{/if}</td>
              {#if kind !== 'exempt'}
                <td><span class="stack-label">Category</span>{titleCase(row.category)}</td>
                <td class="muted nowrap"><span class="stack-label">Until</span>{row.expires_at ? formatDateTime(row.expires_at * 1000) : "-"}</td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if total > items.length}
      <p class="muted" style="margin-bottom: 0">Showing {items.length} of {total}; search to narrow the list.</p>
    {/if}
  {/if}
</div>

<style>
  .nowrap { white-space: nowrap; }
</style>
