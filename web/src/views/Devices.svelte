<script>
  import IconButton from '../IconButton.svelte';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { formatDateTime } from '../datetime.svelte.js';
  import { loadDeviceNames } from '../devices.svelte.js';
  import ColumnPicker from '../ColumnPicker.svelte';
  import { isHidden } from '../columns.svelte.js';
  import { latestRequest } from './aiWorkflow.js';

  const COLUMNS = [
    { key: 'address', label: 'Address', locked: true },
    { key: 'mac', label: 'MAC Address' },
    { key: 'name', label: 'Name' },
    { key: 'queries', label: 'Queries' },
    { key: 'blocked', label: 'Blocked' },
    { key: 'last-seen', label: 'Last Seen' },
  ];
  const show = (key) => !isHidden('devices', key);

  // Viewers are read-only (the server refuses their changes).
  const isAdmin = getStoredUser()?.role !== 'viewer';

  const PERIODS = [
    [24, 'Seen in the Last 24 Hours'],
    [24 * 7, 'Seen in the Last 7 Days'],
    [24 * 30, 'Seen in the Last 30 Days'],
  ];
  const SOURCES = { manual: 'Named Here', dhcp: 'DHCP', reverse_dns: 'Reverse DNS' };

  let hours = $state(24 * 7);
  let devices = $state([]);
  let logEnabled = $state(true);
  let loaded = $state(false);
  let error = $state(null);
  let notice = $state(null);
  let search = $state('');
  let editing = $state(null); // { address, mac, value, base }
  let saving = $state(false);

  const shown = $derived.by(() => {
    const q = search.trim().toLowerCase();
    if (!q) return devices;
    return devices.filter((d) => [d.name, d.address, d.mac].some((v) => v && v.toLowerCase().includes(q)));
  });

  // A slow answer for the period chosen before must not replace this one.
  const requests = latestRequest();

  async function load() {
    const current = requests.begin();
    error = null;
    try {
      const data = await api.devices(hours);
      if (!current()) return;
      devices = data.devices || [];
      logEnabled = data.query_log_enabled !== false;
      loaded = true;
    } catch (e) {
      if (current()) error = formatApiError(e);
    }
  }

  function startEdit(d) {
    notice = null;
    error = null;
    editing = { address: d.address, mac: d.mac, value: d.manual_name || d.name, base: d.manual_name };
  }

  function clearName(d) {
    startEdit(d);
    editing.value = '';
    saveName('');
  }

  async function saveName(name) {
    saving = true;
    error = null;
    try {
      await api.changeDeviceName(editing.address, editing.mac, (now) => {
        const changed = now !== editing.base && now !== name.trim();
        editing.base = now; // `base` is the name given by hand as last seen here
        if (!changed) return name.trim();
        throw new Error(`The name of ${editing.address} was ${now ? `changed to "${now}"` : 'cleared'} elsewhere. `
          + 'Yours is not saved yet: save again to keep yours, or cancel to leave it.');
      });
      notice = name.trim()
        ? `${editing.address} is now called "${name.trim()}".`
        : `The name of ${editing.address} was cleared.`;
      editing = null;
      await load();
      loadDeviceNames(true);
    } catch (e) {
      const message = formatApiError(e);
      await load(); // for when it is opened again
      error = message;
    } finally {
      saving = false;
    }
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }

  $effect(() => {
    hours;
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
    <h3 style="margin: 0">Devices ({devices.length})</h3>
    <div class="row" style="gap: 8px; flex-wrap: wrap">
      <input class="search" bind:value={search} placeholder="Search names and addresses" aria-label="Search devices" />
      <select bind:value={hours} aria-label="Period">
        {#each PERIODS as [value, label] (value)}<option value={value}>{label}</option>{/each}
      </select>
      <button class="secondary" onclick={load}>Reload</button>
      <ColumnPicker table="devices" columns={COLUMNS} />
    </div>
  </div>
  {#if !loaded}
    {#if !error}<p class="muted">Loading...</p>{/if}
  {:else if devices.length === 0}
    <p class="muted">No devices seen in this period.</p>
  {:else}
    <div class="table-wrap">
      <table class="stacked-rows">
        <thead>
          <tr>
            <th>Address</th>
            {#if show('mac')}<th>MAC Address</th>{/if}
            {#if show('name') || editing}<th>Name</th>{/if}
            {#if show('queries')}<th class="num">Queries</th>{/if}
            {#if show('blocked')}<th class="num">Blocked</th>{/if}
            {#if show('last-seen')}<th>Last Seen</th>{/if}
            {#if isAdmin}<th class="num">Actions</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each shown as d (d.address)}
            <tr>
              <td><span class="stack-label">Address</span><code>{d.address}</code></td>
              {#if show('mac')}<td><code class="muted"><span class="stack-label">MAC Address</span>{d.mac || '-'}</code></td>{/if}
              {#if show('name') || editing}
              <td><span class="stack-label">Name</span><span class="stack-value">
                {#if editing?.address === d.address}
                  <form class="row" style="gap: 6px" onsubmit={(e) => { e.preventDefault(); saveName(editing.value); }}>
                    <input bind:value={editing.value} maxlength="63" placeholder="Kids-iPad" aria-label="Device name" />
                    <button type="submit" disabled={saving}>Save</button>
                    <button type="button" class="secondary" onclick={() => (editing = null)} disabled={saving}>Cancel</button>
                  </form>
                {:else if d.name}
                  <strong>{d.name}</strong>
                  <span class="pill" title={d.source === 'manual' && d.mac ? 'Kept for this MAC address, so it follows the device to a new address' : ''}>{SOURCES[d.source] || d.source}</span>
                {:else}
                  <span class="muted">-</span>
                {/if}
                </span></td>
              {/if}
              {#if show('queries')}<td class="num"><span class="stack-label">Queries</span>{fmt(d.queries)}</td>{/if}
              {#if show('blocked')}<td class="num"><span class="stack-label">Blocked</span>{fmt(d.blocked)}</td>{/if}
              {#if show('last-seen')}<td class="muted nowrap"><span class="stack-label">Last Seen</span>{d.last_seen ? formatDateTime(d.last_seen) : '-'}</td>{/if}
              {#if isAdmin}
                <td class="num actions-cell">
                  {#if editing?.address !== d.address}
                    <div class="row" style="gap: 6px; justify-content: flex-end">
                      <IconButton icon="edit" label={d.manual_name ? 'Rename' : 'Name this device'} onclick={() => startEdit(d)} />
                      {#if d.manual_name}
                        <IconButton icon="undo" label="Clear the name: go back to the name from DHCP or reverse DNS" onclick={() => clearName(d)} />
                      {/if}
                    </div>
                  {/if}
                </td>
              {/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  {#if !logEnabled}
    <p class="muted help">
      The query log database is off (Settings → Logging), so only devices
      with a DHCP lease or a name are listed.
    </p>
  {/if}
  <p class="muted help">
    Devices are shown by name in the logs, reports and dashboard. A name
    given here wins; otherwise the name comes from the device's DHCP lease
    (DHCP page) or from reverse DNS (a PTR record in a hosted reverse zone,
    or from your router through a conditional forwarder). A name given to a
    device with a DHCP lease is kept for its MAC address, so it follows the
    device when its address changes. In the Query Log, a device name can be
    typed in the client filter.
  </p>
</div>

<style>
  .search { min-width: 220px; }
  .nowrap { white-space: nowrap; }
  form input { min-width: 160px; }
  code { word-break: break-all; }
</style>
