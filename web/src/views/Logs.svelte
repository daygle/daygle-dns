<script>
  import { onDestroy, onMount } from 'svelte';
  import { api, CONSOLE_HEADERS, formatApiError, getStoredUser } from '../api.js';
  import PageHeader from '../PageHeader.svelte';
  import { icons, actionIcons } from '../icons.svelte.js';
  import { formatDateTime, displayZoneName, zonedInputToIso } from '../datetime.svelte.js';
  import ClientLabel from '../ClientLabel.svelte';
  import { addressFor, deviceName, loadDeviceNames } from '../devices.svelte.js';
  import ColumnPicker from '../ColumnPicker.svelte';
  import { isHidden } from '../columns.svelte.js';
  import WhyBlocked from '../WhyBlocked.svelte';
  import { BLOCK_SOURCES, blockSourceLabel } from '../blockSources.js';

  // A device to open the Query Log filtered to (set by the Reports page).
  let { initialClient = null } = $props();

  // The query log's columns (Columns menu); Domain is always shown.
  const QUERY_COLUMNS = [
    { key: 'time', label: 'Time' },
    { key: 'device', label: 'Device' },
    { key: 'ip', label: 'IP Address' },
    { key: 'domain', label: 'Domain', locked: true },
    { key: 'type', label: 'Type' },
    { key: 'protocol', label: 'Protocol' },
    { key: 'result', label: 'Result' },
    { key: 'rcode', label: 'Response Code' },
    { key: 'reason', label: 'Blocked By' },
    { key: 'took', label: 'Took' },
  ];
  const showQ = (key) => !isHidden('query-log', key);

  const AUDIT_COLUMNS = [
    { key: 'time', label: 'Time' },
    { key: 'user', label: 'User' },
    { key: 'action', label: 'Action', locked: true },
    { key: 'result', label: 'Result' },
    { key: 'from', label: 'From' },
  ];
  const showA = (key) => !isHidden('audit-log', key);

  // Device names for the Device column.
  onMount(() => {
    loadDeviceNames();
  });

  // The searchable per-query history, the in-memory server log, and (for
  // admins) the audit log of changes. Query Log opens first: it is what the
  // Logs page is used for day to day.
  const isAdmin = getStoredUser()?.role !== 'viewer';
  const TABS = [
    {
      id: 'queries',
      label: 'Query Log',
      tagline:
        'Every query the server answered, newest first. Filter by client, domain, type or result, export the matches as CSV, or follow new queries live. Click a client or domain to filter by it.',
    },
    {
      id: 'server',
      label: 'Server Log',
      tagline:
        "The server's own messages: startup, zone transfers, blocklist refreshes, settings changes and errors. Kept in memory, so it starts empty after a restart.",
    },
    {
      id: 'audit',
      label: 'Audit Log',
      tagline:
        'Who changed what and when: every change made in the console or through the API, and every sign-in, with the result. Kept for a year.',
      admin: true,
    },
  ].filter((t) => !t.admin || isAdmin);
  let tab = $state('queries');
  const current = $derived(TABS.find((t) => t.id === tab));

  function openTab(id) {
    tab = id;
    if (id === 'queries') runQuery(1);
    else {
      stopLive();
      if (id === 'audit') loadAudit();
      else if (id === 'server') refresh();
    }
  }

  // ---- Audit log ----
  let audit = $state([]);
  let auditMore = $state(false);
  let auditError = $state(null);
  let auditUser = $state('');
  let auditSearch = $state('');
  const AUDIT_PAGE = 100;
  const VIA = {
    session: 'Console',
    password: 'Password',
    api_token: 'API Token',
    static_token: 'Config Token',
    open: 'No Sign-In',
  };

  async function loadAudit(more = false) {
    auditError = null;
    try {
      const page = await api.auditLog({
        before_id: more && audit.length ? audit[audit.length - 1].id : undefined,
        user: auditUser.trim(),
        q: auditSearch.trim(),
        limit: AUDIT_PAGE,
      });
      audit = more ? [...audit, ...page] : page;
      auditMore = page.length === AUDIT_PAGE;
    } catch (e) {
      auditError = formatApiError(e);
    }
  }

  // ---- Server log ----
  let logs = $state([]);
  let error = $state(null);
  let logLevel = $state('');
  let logSearch = $state('');
  let logComponent = $state('');
  // Friendly names for the components that write to the server log; any
  // other is shown with its first letter capitalised.
  const COMPONENTS = {
    tls: 'DoT (DNS over TLS)',
    https: 'DoH (DNS over HTTPS)',
    quic: 'DoQ (DNS over QUIC)',
    dhcp: 'DHCP',
    ai: 'AI',
    api: 'Console and API',
    acme: 'Certificates (ACME)',
    'block-page': 'Block Page',
    authoritative: 'Zones',
    transfer: 'Zone Transfers',
    reload: 'Configuration Reload',
  };
  function componentLabel(component) {
    return COMPONENTS[component] || component.charAt(0).toUpperCase() + component.slice(1).replace(/[-_]/g, ' ');
  }
  // The components present in the log, by name.
  const logComponents = $derived(
    [...new Set(logs.map((e) => e.component))].sort((a, b) => componentLabel(a).localeCompare(componentLabel(b))),
  );
  const LEVELS = [
    ['error', 'Errors'],
    ['warn', 'Warnings and Errors'],
    ['info', 'Information and Above'],
  ];
  const RANK = { debug: 0, info: 1, warn: 2, error: 3 };
  // Newest first, like the query log.
  const shownLogs = $derived(
    logs
      .filter((e) => !logLevel || (RANK[e.level] ?? 0) >= RANK[logLevel])
      .filter((e) => !logComponent || e.component === logComponent)
      .filter((e) => {
        const q = logSearch.trim().toLowerCase();
        return (
          !q ||
          e.message.toLowerCase().includes(q) ||
          e.component.toLowerCase().includes(q) ||
          componentLabel(e.component).toLowerCase().includes(q)
        );
      })
      .slice()
      .reverse(),
  );

  async function refresh() {
    error = null;
    try {
      logs = await api.logs(500);
    } catch (e) {
      error = formatApiError(e);
    }
  }

  // ---- Query log ----
  const QTYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'PTR', 'SRV', 'CAA', 'HTTPS', 'SVCB', 'DS', 'DNSKEY', 'ANY'];
  const PROTOCOLS = [
    ['udp', 'UDP'],
    ['tcp', 'TCP'],
    ['tls', 'DNS over TLS'],
    ['https', 'DNS over HTTPS'],
    ['h3', 'DNS over HTTPS (HTTP/3)'],
    ['quic', 'DNS over QUIC'],
  ];
  const PROTOCOL_SHORT = { udp: 'UDP', tcp: 'TCP', tls: 'DoT', https: 'DoH', h3: 'DoH3', quic: 'DoQ' };
  const OUTCOMES = [
    ['authoritative', 'Authoritative'],
    ['recursive', 'Recursive'],
    ['split_horizon', 'Split Horizon'],
    ['blocked', 'Blocked'],
    ['rate_limited', 'Rate Limited'],
    ['error', 'Error'],
  ];
  const RCODES = ['NOERROR', 'NXDOMAIN', 'SERVFAIL', 'REFUSED', 'FORMERR', 'NOTIMP'];

  // Filter form model. `qname` supports `*` wildcards and substring match.
  let fClient = $state('');
  // A DNS account (Clients -> DNS Accounts), by name.
  let fAccount = $state('');
  let fQname = $state('');
  let fQtype = $state('');
  let fProtocol = $state('');
  let fOutcome = $state('');
  let fRcode = $state('');
  let fBlockSource = $state('');
  // The query log row whose "why blocked" info was opened, or null.
  let why = $state(null);
  let fFrom = $state('');
  let fTo = $state('');
  let perPage = $state(50);
  let page = $state(1);

  let qEntries = $state([]);
  let qTotal = $state(0);
  let qError = $state(null);
  let qNotice = $state(null);
  let qLoading = $state(false);
  let qLoaded = $state(false);
  // Bumped per request so a slower, older answer (live update every few
  // seconds, or a page you clicked past) cannot overwrite a newer one.
  let qRequest = 0;
  let live = $state(false);
  let liveTimer = null;

  const filtersActive = $derived(
    !!(fClient.trim() || fAccount.trim() || fQname.trim() || fQtype || fProtocol || fOutcome || fRcode || fBlockSource || fFrom || fTo),
  );

  function buildQuery(overrides = {}) {
    const params = new URLSearchParams();
    const put = (key, value) => { if (String(value).trim() !== '') params.set(key, String(value).trim()); };
    // A device name (Clients -> Devices) stands for its address.
    put('client', addressFor(fClient));
    put('account', fAccount);
    put('qname', fQname);
    put('qtype', fQtype);
    put('protocol', fProtocol);
    put('outcome', fOutcome);
    put('rcode', fRcode);
    put('block_source', fBlockSource);
    // The pickers show the display time zone; the API wants UTC.
    put('from', zonedInputToIso(fFrom));
    put('to', zonedInputToIso(fTo));
    for (const [key, value] of Object.entries(overrides)) put(key, value);
    return params.toString();
  }

  async function runQuery(newPage = 1) {
    const request = ++qRequest;
    page = newPage;
    qLoading = true;
    qError = null;
    try {
      const data = await api.queryLogs(buildQuery({ page, per_page: perPage }));
      if (request !== qRequest) return;
      qEntries = data.entries || [];
      qTotal = data.total || 0;
    } catch (e) {
      if (request !== qRequest) return;
      qError = formatApiError(e);
    } finally {
      if (request === qRequest) {
        qLoading = false;
        qLoaded = true;
      }
    }
  }

  // Selects apply as soon as they change; text and time fields on Enter or
  // Search.
  function apply() {
    qNotice = null;
    runQuery(1);
  }

  function resetFilters() {
    fClient = fAccount = fQname = fQtype = fProtocol = fOutcome = fRcode = fBlockSource = fFrom = fTo = '';
    apply();
  }

  function filterBy(field, value) {
    if (field === 'client') fClient = value;
    else fQname = value;
    apply();
  }

  function totalPages() {
    return Math.max(1, Math.ceil(qTotal / perPage));
  }

  function exportCsv() {
    const qs = buildQuery({ format: 'csv' });
    fetch(`/api/querylogs?${qs}`, { headers: CONSOLE_HEADERS, credentials: 'same-origin' })
      .then(async (res) => {
        if (!res.ok) {
          let detail = res.statusText;
          try { detail = (await res.json()).error || detail; } catch (_) { /* not JSON */ }
          throw new Error(detail);
        }
        return res.blob();
      })
      .then((blob) => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'query-logs.csv';
        a.click();
        // Revoking synchronously can cancel the download in some browsers.
        setTimeout(() => URL.revokeObjectURL(url), 0);
      })
      .catch((e) => { qError = formatApiError(e); });
  }

  async function clearLog() {
    if (!window.confirm('Delete every recorded query? This cannot be undone.')) return;
    qNotice = null;
    try {
      const res = await api.clearQueryLogs();
      qNotice = `Query log cleared (${Number(res?.deleted || 0).toLocaleString()} entries deleted).`;
      runQuery(1);
    } catch (e) {
      qError = formatApiError(e);
    }
  }

  function stopLive() {
    live = false;
    if (liveTimer) { clearInterval(liveTimer); liveTimer = null; }
  }

  // Live update follows the newest queries, so it shows the first page.
  function toggleLive() {
    if (live) { stopLive(); return; }
    live = true;
    runQuery(1);
    liveTimer = setInterval(() => runQuery(1), 3000);
  }

  // Full-word, title-case severity names for the Level column.
  function levelLabel(level) {
    switch (level) {
      case 'debug': return 'Debug';
      case 'info': return 'Information';
      case 'warn': return 'Warning';
      case 'error': return 'Error';
      default: return level;
    }
  }

  function outcomeClass(outcome) {
    if (outcome === 'blocked') return 'err';
    if (outcome === 'error' || outcome === 'rate_limited') return 'warn';
    return 'ok';
  }

  function outcomeLabel(outcome) {
    return outcome.replaceAll('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString();
  }

  // Stop live polling when the view is left; the interval would otherwise
  // keep querying (and stack up) after navigating away.
  onDestroy(stopLive);

  // Load the first page once. (Re-running whenever the list came back empty
  // would poll the server in a loop while the log is empty, and an effect
  // would re-run on every keystroke in the filter fields it reads.)
  // A device passed in by another page (Reports) opens filtered to it.
  onMount(() => (initialClient ? filterBy('client', initialClient) : runQuery(1)));
</script>

<PageHeader icon={icons.logs} title="Logs" tagline={current.tagline} />

<div class="tabs">
  {#each TABS as t (t.id)}
    <button class="tab" class:active={tab === t.id} onclick={() => openTab(t.id)}>{t.label}</button>
  {/each}
</div>

{#if tab === 'audit'}
  {#if auditError}
    <div class="card" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{auditError}</div>
  {/if}
  <div class="card">
    <form class="spread" style="margin-bottom: 10px; gap: 10px; flex-wrap: wrap" onsubmit={(e) => { e.preventDefault(); loadAudit(); }}>
      <h3 style="margin: 0">Audit Log</h3>
      <div class="row" style="gap: 8px; flex-wrap: wrap">
        <input type="search" placeholder="User" bind:value={auditUser} style="width: 140px" />
        <input type="search" placeholder="Search Actions" bind:value={auditSearch} style="min-width: 200px" />
        <button type="submit" class="secondary">Search</button>
        <ColumnPicker table="audit-log" columns={AUDIT_COLUMNS} />
      </div>
    </form>
    <div class="table-wrap" style="max-height: 70vh; overflow-y: auto">
      <table class="stacked-rows">
        <thead>
          <tr>
            {#if showA('time')}<th title={`Shown in ${displayZoneName()}`}>Time</th>{/if}
            {#if showA('user')}<th>User</th>{/if}
            <th>Action</th>
            {#if showA('result')}<th>Result</th>{/if}
            {#if showA('from')}<th>From</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each audit as entry (entry.id)}
            <tr>
              {#if showA('time')}<td style="white-space: nowrap"><span class="stack-label">Time</span>{formatDateTime(new Date(entry.ts * 1000))}</td>{/if}
              {#if showA('user')}
                <td><span class="stack-label">User</span>
                  <span class="stack-value">
                    {entry.username || '-'}
                    <div class="muted small">{VIA[entry.via] || entry.via}</div>
                  </span>
                </td>
              {/if}
              <td><span class="stack-label">Action</span>
                <span class="stack-value">
                  {entry.action}
                  <div class="muted small"><code>{entry.method} {entry.path}</code></div>
                </span>
              </td>
              {#if showA('result')}
                <td><span class="stack-label">Result</span>
                  <span class="stack-value">
                    <span class="pill" class:ok={entry.status < 400} class:err={entry.status >= 400}>
                      {entry.status < 400 ? 'Done' : entry.status === 401 ? 'Refused' : entry.status === 403 ? 'Not Allowed' : 'Failed'}
                    </span>
                    <div class="muted small">HTTP {entry.status}</div>
                  </span>
                </td>
              {/if}
              {#if showA('from')}<td><span class="stack-label">From</span><ClientLabel address={entry.client} /></td>{/if}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if audit.length === 0}
      <p class="muted">No audit entries{auditUser || auditSearch ? ' match this search' : ' yet'}.</p>
    {/if}
    {#if auditMore}
      <button class="secondary" style="margin-top: 10px" onclick={() => loadAudit(true)}>Load More</button>
    {/if}
    <p class="muted help">Newest first. What was sent is never stored, only what was done.</p>
  </div>
{:else if tab === 'server'}
  {#if error}
    <div class="card" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{error}</div>
  {/if}
  <div class="card">
    <div class="spread" style="margin-bottom: 10px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">Server Log ({fmt(shownLogs.length)}{shownLogs.length !== logs.length ? ` of ${fmt(logs.length)}` : ''})</h3>
      <div class="row" style="gap: 8px; flex-wrap: wrap">
        <input type="search" placeholder="Search Messages" bind:value={logSearch} style="min-width: 200px" />
        <select bind:value={logComponent} aria-label="Component">
          <option value="">All Components</option>
          {#each logComponents as c (c)}<option value={c}>{componentLabel(c)}</option>{/each}
          {#if logComponent && !logComponents.includes(logComponent)}<option value={logComponent}>{componentLabel(logComponent)}</option>{/if}
        </select>
        <select bind:value={logLevel} aria-label="Level">
          <option value="">All Levels</option>
          {#each LEVELS as [value, label] (value)}<option value={value}>{label}</option>{/each}
        </select>
        <button class="secondary" onclick={refresh}>Reload</button>
      </div>
    </div>
    <div class="table-wrap" style="max-height: 70vh; overflow-y: auto">
      <table class="stacked-rows">
        <thead>
          <tr><th title={`Shown in ${displayZoneName()}`}>Time</th><th>Level</th><th>Component</th><th>Message</th></tr>
        </thead>
        <tbody>
          {#each shownLogs as entry, i (i)}
            <tr>
              <td style="white-space: nowrap"><span class="stack-label">Time</span>{formatDateTime(entry.timestamp)}</td>
              <td><span class="stack-label">Level</span><span class:pill={true} class:ok={entry.level === 'info'} class:err={entry.level === 'error'} class:warn={entry.level === 'warn'}>
                {levelLabel(entry.level)}
              </span></td>
              <td><span class="stack-label">Component</span><button type="button" class="link" onclick={() => (logComponent = entry.component)} title="Show only this component">{componentLabel(entry.component)}</button></td>
              <td class="message"><span class="stack-label">Message</span>{entry.message}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if logs.length === 0}
      <p class="muted">No log entries yet.</p>
    {:else if shownLogs.length === 0}
      <p class="muted">No entries match this search.</p>
    {/if}
    <p class="muted help">Newest first. Shows the last 500 entries; older ones are dropped.</p>
  </div>
{:else}
  <div class="card" style="margin-bottom: 14px">
    <form onsubmit={(e) => { e.preventDefault(); apply(); }}>
      <div class="filter-grid">
        <label>Client
          <input placeholder="192.168.1.20 or a device name" bind:value={fClient} />
        </label>
        <label>DNS Account
          <input placeholder="account name" bind:value={fAccount} />
        </label>
        <label>Domain
          <input placeholder="example.com or *.example.com" bind:value={fQname} />
        </label>
        <label>Type
          <select bind:value={fQtype} onchange={apply}>
            <option value="">Any</option>
            {#each QTYPES as t (t)}<option value={t}>{t}</option>{/each}
          </select>
        </label>
        <label>Protocol
          <select bind:value={fProtocol} onchange={apply}>
            <option value="">Any</option>
            {#each PROTOCOLS as [value, label] (value)}<option value={value}>{label}</option>{/each}
          </select>
        </label>
        <label>Result
          <select bind:value={fOutcome} onchange={apply}>
            <option value="">Any</option>
            {#each OUTCOMES as [value, label] (value)}<option value={value}>{label}</option>{/each}
          </select>
        </label>
        <label>Response Code
          <select bind:value={fRcode} onchange={apply}>
            <option value="">Any</option>
            {#each RCODES as r (r)}<option value={r}>{r}</option>{/each}
          </select>
        </label>
        <label>Blocked By
          <select bind:value={fBlockSource} onchange={apply} title="Blocklists: subscribed external feeds. Custom Block: domains you added under Filtering → Custom Block.">
            <option value="">Any</option>
            {#each BLOCK_SOURCES.filter(([v]) => v !== 'allowlist' && v !== 'safe_search') as [value, label] (value)}<option value={value}>{label}</option>{/each}
          </select>
        </label>
        <label>From <span class="tz">{displayZoneName()}</span>
          <input type="datetime-local" bind:value={fFrom} />
        </label>
        <label>To <span class="tz">{displayZoneName()}</span>
          <input type="datetime-local" bind:value={fTo} />
        </label>
      </div>
      <div class="spread" style="margin-top: 12px; gap: 8px; flex-wrap: wrap">
        <div class="row" style="gap: 8px">
          <button type="button" class="secondary" onclick={exportCsv} title="Download every matching query as CSV">Export CSV</button>
          <button type="button" class="danger" onclick={clearLog}>Clear Log</button>
        </div>
        <div class="row" style="gap: 8px; margin-left: auto">
          <button type="submit">Search</button>
          <button type="button" class="secondary" onclick={resetFilters} disabled={!filtersActive}>Reset Filters</button>
          <label class="live">
            <input type="checkbox" checked={live} onchange={toggleLive} />
            <span>Live Update</span>
          </label>
        </div>
      </div>
    </form>
  </div>

  {#if qNotice}
    <div class="card" style="border-color: var(--ok); margin-bottom: 14px">{qNotice}</div>
  {/if}
  {#if qError}
    <div class="card" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{qError}</div>
  {/if}

  <div class="card">
    <div class="spread" style="margin-bottom: 10px; gap: 10px; flex-wrap: wrap">
      <h3 style="margin: 0">{filtersActive ? 'Matching Queries' : 'Queries'} ({fmt(qTotal)})</h3>
      <div class="row" style="gap: 10px">
        <ColumnPicker table="query-log" columns={QUERY_COLUMNS} />
        <label class="per-page">Per Page
          <select bind:value={perPage} onchange={apply}>
            <option value={25}>25</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
            <option value={200}>200</option>
          </select>
        </label>
      </div>
    </div>
    <div class="table-wrap">
    <table class="stacked-rows">
      <thead>
        <tr>
          {#if showQ('time')}<th title={`Shown in ${displayZoneName()}`}>Time</th>{/if}
          {#if showQ('device')}<th>Device</th>{/if}
          {#if showQ('ip')}<th>IP Address</th>{/if}
          <th>Domain</th>
          {#if showQ('type')}<th>Type</th>{/if}
          {#if showQ('protocol')}<th>Protocol</th>{/if}
          {#if showQ('result')}<th>Result</th>{/if}
          {#if showQ('rcode')}<th>Response Code</th>{/if}
          {#if showQ('reason')}<th>Blocked By</th>{/if}
          {#if showQ('took')}<th class="num">Took</th>{/if}
        </tr>
      </thead>
      <tbody>
        {#each qEntries as entry (entry.id)}
          <tr>
            {#if showQ('time')}<td style="white-space: nowrap"><span class="stack-label">Time</span>{formatDateTime(entry.ts)}</td>{/if}
            {#if showQ('device')}
              <td><span class="stack-label">Device</span>
                <span class="stack-value">
                  {#if deviceName(entry.client)}
                    <button type="button" class="link" onclick={() => filterBy('client', entry.client)} title="Show only this device">{deviceName(entry.client)}</button>
                  {:else if !entry.account}<span class="muted">-</span>{/if}
                  {#if entry.account}
                    <button type="button" class="pill account" title="DNS account: show only its queries" onclick={() => { fAccount = entry.account; apply(); }}>{entry.account}</button>
                  {/if}
                </span>
              </td>
            {/if}
            {#if showQ('ip')}<td><span class="stack-label">IP Address</span><button type="button" class="link" onclick={() => filterBy('client', entry.client)} title="Show only this client"><code>{entry.client}</code></button></td>{/if}
            <td><span class="stack-label">Domain</span><button type="button" class="link" onclick={() => filterBy('qname', entry.qname)} title="Show only this domain"><code>{entry.qname}</code></button></td>
            {#if showQ('type')}<td><span class="stack-label">Type</span>{entry.qtype}</td>{/if}
            {#if showQ('protocol')}<td title={PROTOCOLS.find(([v]) => v === entry.protocol)?.[1] || ''}><span class="stack-label">Protocol</span>{PROTOCOL_SHORT[entry.protocol] || entry.protocol.toUpperCase()}</td>{/if}
            {#if showQ('result')}
              <td><span class="stack-label">Result</span><span class:pill={true} class:ok={outcomeClass(entry.outcome) === 'ok'} class:err={outcomeClass(entry.outcome) === 'err'} class:warn={outcomeClass(entry.outcome) === 'warn'}>
                {outcomeLabel(entry.outcome)}
              </span></td>
            {/if}
            {#if showQ('rcode')}<td><span class="stack-label">Response Code</span>{entry.rcode || '-'}</td>{/if}
            {#if showQ('reason')}
              <td class="reason"><span class="stack-label">Blocked By</span>
                <span class="stack-value">
                  {#if entry.outcome === 'blocked'}
                    <span title={entry.block?.reason || 'Logged before reasons were kept'}>
                      {entry.block ? blockSourceLabel(entry.block.source) : 'Unknown'}{#if entry.block?.matched}: <code>{entry.block.matched}</code>{/if}{#if entry.block?.group} <span class="muted">({entry.block.group})</span>{/if}
                    </span>
                    <button type="button" class="link why" onclick={() => (why = entry)} title="Block details: every check this domain meets for this device, and which one decides the block" aria-label="Block details">
                      <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d={actionIcons.info} /></svg>
                    </button>
                  {:else}<span class="muted">-</span>{/if}
                </span>
              </td>
            {/if}
            {#if showQ('took')}<td class="num"><span class="stack-label">Took</span>{entry.elapsed_ms} ms</td>{/if}
          </tr>
        {/each}
      </tbody>
    </table>
    </div>
    {#if qLoaded && !qLoading && qEntries.length === 0 && !qError}
      {#if filtersActive}
        <p class="muted">No queries match these filters.</p>
      {:else}
        <p class="muted">
          No queries recorded yet. Queries appear here as clients use the
          server. If they never do, check that <code>query_db_enabled</code>
          is on in the <code>[logging]</code> section of the config file.
        </p>
      {/if}
    {/if}

    {#if qTotal > perPage}
      <div class="row pager">
        <button class="secondary" disabled={page <= 1 || live} onclick={() => runQuery(page - 1)}>← Prev</button>
        <span class="muted">Page {page} of {fmt(totalPages())}</span>
        <button class="secondary" disabled={page >= totalPages() || live} onclick={() => runQuery(page + 1)}>Next →</button>
      </div>
    {/if}
  </div>
{/if}

{#if why}
  <div class="modal-backdrop" role="presentation" onclick={(e) => e.target === e.currentTarget && (why = null)}>
    <div class="modal card wide" role="dialog" aria-modal="true" aria-labelledby="why-title">
      <div class="spread" style="margin-bottom: 10px">
        <h3 id="why-title" style="margin: 0">Block Details: {why.qname}</h3>
        <button class="secondary" style="padding: 2px 10px" onclick={() => (why = null)} aria-label="Close">✕</button>
      </div>
      {#if why.block}
        <p style="margin-top: 0">At {formatDateTime(why.ts)}: {why.block.reason}.</p>
      {/if}
      <p class="muted help" style="margin-top: 0">How the server treats it now:</p>
      <WhyBlocked domain={why.qname} client={why.client} qtype={why.qtype} block={why.block} protocol={why.protocol} auto={true} />
    </div>
  </div>
{/if}

<style>
  /* The DNS account a query came in on: a clickable, accent-tinted pill.
     Its colours are set here because the global button rule would make
     the text white on the pill's light background. */
  .pill.account {
    margin-left: 6px;
    padding: 2px 9px;
    cursor: pointer;
    font: inherit;
    font-size: 0.78rem;
    font-weight: 600;
    line-height: 1.4;
    color: var(--accent);
    background: var(--panel-2);
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    border: 1px solid var(--accent);
  }
  .pill.account:hover,
  .pill.account:focus-visible {
    color: #fff;
    background: var(--accent);
  }
  .small { font-size: 0.78rem; margin-top: 2px; }
  .reason { max-width: 340px; }
  .why { margin-left: 6px; padding: 0; line-height: 0; vertical-align: middle; }
  .modal-backdrop { position: fixed; inset: 0; background: rgb(0 0 0 / 0.65); display: grid; place-items: center; padding: 16px; z-index: 50; }
  .modal.wide { width: min(980px, 100%); max-height: calc(100vh - 32px); overflow: auto; }
  .filter-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 10px 14px;
  }
  .filter-grid label, .per-page {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 0.85rem;
    color: var(--muted);
  }
  .filter-grid label { position: relative; }
  .tz { position: absolute; right: 0; top: 0; font-size: 0.72rem; }
  .per-page { flex-direction: row; align-items: center; gap: 8px; }
  .live { display: flex; flex-direction: row; gap: 6px; align-items: center; margin-left: 8px; }
  .live input { width: auto; }
  .pager { margin-top: 12px; gap: 10px; align-items: center; }
  .message { word-break: break-word; }
  .help { margin-bottom: 0; }
  /* Table values that filter the list when clicked. */
  .link {
    background: none;
    border: none;
    padding: 0;
    color: inherit;
    cursor: pointer;
    text-align: left;
  }
  .link:hover code { color: var(--accent); text-decoration: underline; }
  .pill.warn {
    color: var(--warn);
    border-color: var(--warn);
  }
</style>
