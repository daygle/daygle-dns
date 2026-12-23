<script>
  import { onDestroy } from "svelte";
  import { latestRequest, canManageAi } from "./aiWorkflow.js";
  import IconButton from '../IconButton.svelte';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { formatDateTime } from '../datetime.svelte.js';
  import { stampTime } from '../aiLabels.js';
  import { markAsShown } from '../shownItems.js';

  let rows = $state([]);
  let removing = $state(false);
  let loading = $state(true);
  let error = $state(null);
  let notice = $state(null);
  let search = $state('');
  let reasonFilter = $state('');
  const requests = latestRequest();
  onDestroy(() => requests.close());
  let disabled = $state(false); // true when the scanner is off (404)

  const isAdmin = canManageAi(getStoredUser());
  const filtered = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const reasonQuery = reasonFilter.trim().toLowerCase();
    return rows.filter((r) => {
      const matchesSearch = !q || r.domain.toLowerCase().includes(q) || (r.reason || '').toLowerCase().includes(q);
      const hasReason = !!(r.reason || '').trim();
      const matchesReason = !reasonQuery || (reasonQuery === 'provided' ? hasReason : !hasReason);
      return matchesSearch && matchesReason;
    });
  });

  async function load() {
    const current = requests.begin();
    loading = true;
    error = null;
    try {
      const response = await api.aiOverrides();
      if (!current()) return;
      rows = response?.overrides || [];
      disabled = false;
    } catch (e) {
      if (!current()) return;
      rows = [];
      // 404 means the scanner is off: an empty state, not a failure.
      disabled = e.status === 404;
      if (!disabled) error = formatApiError(e);
    } finally {
      if (current()) loading = false;
    }
  }

  async function removeExemption(row) {
    const { domain } = row;
    if (removing) return;
    if (!confirm(`Remove the exemption for ${domain}? The AI may block it again.`)) return;
    notice = null;
    error = null;
    removing = true;
    try {
      await api.aiOverride(domain, 'clear', { check: markAsShown(row) });
      notice = `${domain} is no longer exempt.`;
      await load();
    } catch (e) {
      await load();
      error = formatApiError(e);
    } finally {
      removing = false;
    }
  }

  load();
</script>

{#if notice}
  <div class="card" role="status" style="border-color: var(--ok); margin-bottom: 14px">{notice}</div>
{/if}
{#if error}
  <div class="card" role="alert" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{error}</div>
{/if}

<div class="card">
  <div class="spread" style="margin-bottom: 10px; gap: 10px; flex-wrap: wrap">
    <h3 style="margin: 0">Exempt Domains ({filtered.length})</h3>
    <div class="row" style="gap: 8px; flex-wrap: wrap">
      <input type="search" placeholder="Search Domains or Reasons" aria-label="Search domains or reasons" bind:value={search} style="min-width: min(100%, 200px)" />
      <select bind:value={reasonFilter} aria-label="Filter by reason">
        <option value="">All Reasons</option>
        <option value="provided">Reason Provided</option>
        <option value="empty">No Reason</option>
      </select>
      <button class="secondary" onclick={load} disabled={loading}>Reload</button>
    </div>
  </div>
  <p class="muted" style="margin: 0 0 12px">
    The AI never blocks these domains or their subdomains.
  </p>
  {#if loading}
    <p class="muted">Loading...</p>
  {:else if disabled}
    <p class="muted" style="margin-bottom: 0">
      The AI scanner is off, so there are no exemptions to show. Turn it on in
      the Settings tab; it starts after the next restart.
    </p>
  {:else if rows.length === 0}
    <p class="muted" style="margin-bottom: 0">No domains are exempt from AI blocking.</p>
  {:else if filtered.length === 0}
    <p class="muted" style="margin-bottom: 0">No exempt domains match these filters.</p>
  {:else}
    <div class="table-wrap">
      <table class="stacked-rows">
        <thead>
          <tr>
            <th>Domain</th>
            <th>Reason</th>
            <th>Added</th>
            {#if isAdmin}<th class="num">Actions</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each filtered as row (row.domain)}
            <tr>
              <td><span class="stack-label">Domain</span><code>{row.domain}</code></td>
              <td><span class="stack-label">Reason</span>{#if row.reason}{row.reason}{:else}<span class="muted">Not provided</span>{/if}</td>
              <td class="muted nowrap"><span class="stack-label">Added</span>{stampTime(row.created_at, formatDateTime)}</td>
              {#if isAdmin}
                <td class="num actions-cell">
                  <IconButton icon="disallow" label={`Remove AI exemption for ${row.domain}`} disabled={removing} onclick={() => removeExemption(row)} />
                </td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

<style>
  .nowrap { white-space: nowrap; }
</style>
