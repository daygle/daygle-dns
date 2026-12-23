<script>
  import IconButton from '../IconButton.svelte';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { domainKey as norm, newDomains } from '../savedLists.js';

  // One of the two lists: kind is 'allow' (policy.allowlist) or 'block'
  // (policy.blocklist). Each change is saved and applied at once.
  let { kind } = $props();

  const KINDS = {
    allow: {
      key: 'allowlist',
      other: 'blocklist',
      title: 'Custom Allow',
      otherTitle: 'Custom Block',
      help: 'Never blocked by Blocklists, Custom Block or the AI.',
      placeholder: 'updates.example.com',
    },
    block: {
      key: 'blocklist',
      other: 'allowlist',
      title: 'Custom Block',
      otherTitle: 'Custom Allow',
      help: 'Blocked for every client, whatever Blocklists say. A domain on Custom Allow is still allowed.',
      placeholder: 'ads.example.com',
    },
  };
  const k = $derived(KINDS[kind]);

  // Viewers are read-only (the server refuses their changes).
  const isAdmin = getStoredUser()?.role !== 'viewer';

  let entries = $state([]);
  let otherEntries = $state([]);
  let loaded = $state(false);
  let busy = $state(false);
  let error = $state(null);
  let notice = $state(null);
  let search = $state('');
  let adding = $state('');
  let bulk = $state(null); // text of the Bulk Add box while it is open

  const otherSet = $derived(new Set(otherEntries.map(norm)));
  const shown = $derived.by(() => {
    const q = search.trim().toLowerCase();
    const list = q ? entries.filter((d) => d.toLowerCase().includes(q)) : entries;
    return [...list].sort((a, b) => a.replace(/^\*\./, '').localeCompare(b.replace(/^\*\./, '')));
  });

  async function load() {
    error = null;
    try {
      const config = await api.config();
      entries = config?.policy?.[k.key] || [];
      otherEntries = config?.policy?.[k.other] || [];
      loaded = true;
    } catch (e) {
      error = formatApiError(e);
    }
  }

  // Domains from typed or pasted text: split on new lines, commas and
  // spaces, with hosts-file addresses and comments dropped.
  function parse(text) {
    return (text || '')
      .split('\n')
      .map((line) => line.replace(/#.*/, ''))
      .flatMap((line) => line.split(/[\s,]+/))
      .map((s) => s.trim())
      .filter((s) => s && !/^(\d+\.){3}\d+$/.test(s) && !/^[0-9a-f]*:[0-9a-f:.]*$/i.test(s));
  }

  // Apply `change` to the list as saved now and save the result. It returns
  // the new list and what to say.
  async function save(change) {
    busy = true;
    error = null;
    notice = null;
    const { key } = k;
    try {
      let message;
      await api.changeSettings((config) => {
        const changed = change(config.policy?.[key] || []);
        message = changed.message;
        return { policy: { [key]: changed.list } };
      });
      notice = message;
      await load();
      return true;
    } catch (e) {
      error = formatApiError(e);
      return false;
    } finally {
      busy = false;
    }
  }

  const bulkCount = $derived(bulk === null ? 0 : newDomains(entries, parse(bulk)).length);

  function add(text) {
    return save((saved) => {
      const added = newDomains(saved, parse(text));
      if (added.length === 0) {
        throw new Error('Nothing new to add: every domain given is already on the list.');
      }
      return {
        list: [...saved, ...added],
        message: added.length === 1 ? `${added[0]} was added.` : `${added.length} domains were added.`,
      };
    });
  }

  async function addOne(e) {
    e.preventDefault();
    if (await add(adding)) adding = '';
  }

  async function addBulk() {
    if (await add(bulk)) bulk = null;
  }

  function remove(domain) {
    save((saved) => ({
      list: saved.filter((d) => norm(d) !== norm(domain)),
      message: `${domain} was removed.`,
    }));
  }

  $effect(() => {
    kind;
    search = '';
    bulk = null;
    notice = null;
    load();
  });
</script>

{#if notice}
  <div class="card" style="border-color: var(--ok); margin-bottom: 14px">{notice}</div>
{/if}
{#if error}
  <div class="card" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{error}</div>
{/if}

<div class="card">
  <div class="spread" style="margin-bottom: 10px; gap: 10px; flex-wrap: wrap">
    <h3 style="margin: 0">{k.title} ({entries.length})</h3>
    <div class="row" style="gap: 8px; flex-wrap: wrap">
      <input class="search" bind:value={search} placeholder="Search domains" aria-label="Search domains" />
      {#if isAdmin}
        <form class="row" style="gap: 6px" onsubmit={addOne}>
          <input bind:value={adding} placeholder={k.placeholder} aria-label="Domain to add" disabled={busy} />
          <button type="submit" disabled={busy || !adding.trim()}>Add</button>
        </form>
        <button class="secondary" onclick={() => (bulk = bulk === null ? '' : null)} disabled={busy}>Bulk Add</button>
      {/if}
    </div>
  </div>

  {#if bulk !== null}
    <div class="bulk">
      <textarea rows="8" bind:value={bulk} placeholder={'One domain per line (a hosts file or a comma separated list also works)\nexample.com\n*.example.net'} aria-label="Domains to add"></textarea>
      <div class="row" style="gap: 6px; margin-top: 8px">
        <button onclick={addBulk} disabled={busy || bulkCount === 0}>Add {bulkCount || ''} {bulkCount === 1 ? 'Domain' : 'Domains'}</button>
        <button class="secondary" onclick={() => (bulk = null)} disabled={busy}>Cancel</button>
      </div>
    </div>
  {/if}

  {#if !loaded}
    {#if !error}<p class="muted">Loading...</p>{/if}
  {:else if entries.length === 0}
    <p class="muted">No domains yet.</p>
  {:else if shown.length === 0}
    <p class="muted">No domains match the search.</p>
  {:else}
    <div class="table-wrap" style="max-height: 70vh; overflow-y: auto">
      <table class="stacked-rows">
        <thead>
          <tr>
            <th>Domain</th>
            <th>Matches</th>
            {#if isAdmin}<th class="num">Actions</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each shown as domain (domain)}
            <tr>
              <td><span class="stack-label">Domain</span><span class="stack-value">
                <code>{domain}</code>
                {#if otherSet.has(norm(domain))}
                  <span class="pill" title="Custom Allow takes precedence, so this domain is allowed">Also on {k.otherTitle}</span>
                {/if}
              </span></td>
              <td class="muted"><span class="stack-label">Matches</span>
                {#if domain.startsWith('*.')}
                  Every subdomain of {domain.slice(2)}
                {:else}
                  This name only
                {/if}
              </td>
              {#if isAdmin}
                <td class="num actions-cell">
                  <IconButton icon="delete" variant="danger" label="Remove {domain}" onclick={() => remove(domain)} disabled={busy} />
                </td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  <p class="muted help">
    {k.help} <code>example.com</code> matches that name only, and
    <code>*.example.com</code> matches every subdomain of it (but not
    <code>example.com</code> itself), so add both to cover a whole domain.
    Changes apply immediately.
  </p>
</div>

<style>
  .search { min-width: 200px; }
  form input { min-width: 200px; }
  .bulk { margin-bottom: 12px; }
  .bulk textarea { width: 100%; padding: 8px; }
  code { word-break: break-all; }
</style>
