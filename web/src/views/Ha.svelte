<script>
  // High Availability (docs/HA.md): the floating address this node shares
  // with its peer (keepalived), and the one-way settings sync from the
  // primary to the backup.
  import { onMount } from 'svelte';
  import PageHeader from '../PageHeader.svelte';
  import PageTabs from '../PageTabs.svelte';
  import Modal from '../Modal.svelte';
  import { icons } from '../icons.svelte.js';
  import { api, formatApiError, getStoredUser } from '../api.js';
  import { formatDateTime } from '../datetime.svelte.js';
  import { copyText } from '../clipboard.js';
  import { refreshHa } from '../ha.svelte.js';
  import { conflictOf, keepTogether, withChanges, withVersions, withoutVersions } from '../savedForms.js';

  const isAdmin = getStoredUser()?.role !== 'viewer';

  const TABS = [
    { id: 'status', label: 'Status', tagline: 'Which node holds the floating address, and how the sync is doing.' },
    { id: 'address', label: 'Floating Address', tagline: 'The address clients use, kept by whichever node is healthy (keepalived).' },
    { id: 'ai', label: 'AI Sync', tagline: 'Choose which AI decisions the primary shares and check what the backup received.' },
    { id: 'pairing', label: 'Pairing', tagline: 'Connect the backup to the primary so it copies the primary\'s settings.' },
  ];
  let tab = $state('status');
  const current = $derived(TABS.find((t) => t.id === tab));

  let data = $state(null);
  // The settings as edited. The Floating Address tab and the AI tab's two
  // parts each save their own fields of it.
  let form = $state(null);
  // The settings the form was filled in from, with the versions of the
  // secrets in them.
  let base = {};
  let versions = {};
  let seen = null; // the answer the page shows, for its version
  const ai = $derived(form?.sync_ai);
  const RECOVERY_FIELDS = ['sync_models', 'ai_failover_delay_secs'];
  const AI_FIELDS = ['sync_ai'];
  // Whose URL it is depends on the role, and a secret is that witness's.
  const TIED = [['role', 'peer_url'], ['witness_address', 'witness_secret']];
  const source = $derived(status?.ai_source);
  const syncHealth = $derived.by(() => {
    if (status?.runtime_error) return 'Runtime change pending';
    if (status?.sync_error || status?.sync?.last_error) return 'Sync failed';
    if (!status?.sync?.last_contact) return 'Waiting for first sync';
    const elapsed = Date.now() / 1000 - status.sync.last_contact;
    return elapsed > 2 * data.settings.sync_interval_secs + 60 ? 'Contact overdue' : 'In contact';
  });
  let error = $state(null);
  let notice = $state(null);
  let busy = $state(false);

  // Pairing.
  let newToken = $state(null); // { token, console_fingerprint }
  let pair = $state({ url: '', token: '', fingerprint: '' });
  let probed = $state(null);
  let confirmPromote = $state(false);
  let catalogZone = $state('');

  const status = $derived(data?.status);
  const isBackup = $derived(form?.enabled && form?.role === 'backup');
  const isPrimary = $derived(form?.enabled && form?.role === 'primary');

  // `edits` are the fields of the form to keep as they were changed; all
  // others show the settings. If one was also changed elsewhere, the form is
  // left for saving to point that out.
  async function load(edits = {}) {
    error = null;
    try {
      const next = await api.ha();
      const saved = withVersions(next.settings, next.secret_versions);
      const mine = withVersions(edits, versions);
      if (!conflictOf(saved, base, mine, ...('role' in edits ? TIED : []))) {
        form = withoutVersions(withChanges(structuredClone(saved), base, mine));
        base = saved;
        versions = next.secret_versions;
      }
      data = seen = next;
      if (!pair.url) pair.url = form.peer_url || '';
    } catch (e) {
      error = formatApiError(e);
    }
  }

  onMount(() => load());

  const without = (fields) => Object.fromEntries(Object.entries(form).filter(([k]) => !fields.includes(k)));

  // `saved` names the fields the action saves; unsaved edits to others stay.
  async function run(action, done, saved = []) {
    busy = true;
    error = null;
    notice = null;
    try {
      const result = await action();
      if (done) notice = done(result);
      await load(without(saved));
      refreshHa();
      return result;
    } catch (e) {
      // Changed elsewhere: show that, keeping what was typed.
      if (e.status === 412) await load(without([]));
      error = formatApiError(e);
      return null;
    } finally {
      busy = false;
    }
  }

  // Save these fields. The API replaces all the settings, so they go on top
  // of the ones saved now, which may have changed since the page read them.
  function saveFields(fields, notice) {
    const names = Object.keys(fields);
    const only = (settings) => Object.fromEntries(names.map((k) => [k, settings[k]]));
    let mine = fields;
    return run(() => api.changeHa((now) => {
      const saved = withVersions(now.settings, now.secret_versions);
      const edited = withVersions({ ...form, ...mine }, versions);
      const conflict = conflictOf(saved, base, edited, ...TIED);
      const merged = withoutVersions(keepTogether(withChanges(saved, base, edited), base, edited, ...TIED));
      form = merged;
      mine = only(merged);
      base = saved;
      versions = now.secret_versions;
      data = seen = now;
      if (conflict) throw conflict;
      return { ...now.settings, ...mine };
    }), () => notice, names);
  }

  function save() {
    return saveFields({
      ...without([...RECOVERY_FIELDS, ...AI_FIELDS]),
      virtual_router_id: Number(form.virtual_router_id),
      preempt_delay_secs: Number(form.preempt_delay_secs),
      sync_interval_secs: Number(form.sync_interval_secs),
    }, 'Saved. keepalived is being configured.');
  }

  function saveRecovery() {
    return saveFields({
      sync_models: !!form.sync_models,
      ai_failover_delay_secs: Number(form.ai_failover_delay_secs || 0),
    }, 'Recovery settings saved.');
  }

  function saveAi() {
    const previous = data.settings.sync_ai;
    const withdrawing = previous.enabled && ['threats', 'labels', 'exemptions'].some(
      key => previous[key] && (!ai.enabled || !ai[key]),
    );
    if (withdrawing && !confirm('The next successful sync will remove deselected AI results from the backup. Continue?')) return;
    return saveFields({ sync_ai: ai }, 'AI sync settings saved. The backup will apply them on its next successful sync.');
  }

  async function createToken() {
    const result = await run(() => api.haPairingToken(seen));
    if (result) newToken = result;
  }

  async function probe() {
    probed = null;
    const result = await run(() => api.haProbe(pair.url.trim()));
    if (result) probed = result.fingerprint;
  }

  async function doPair() {
    const result = await run(
      () => api.haPair(seen, pair.url.trim(), pair.token.trim(), pair.fingerprint.trim()),
      (r) => r.status?.runtime_error || `Paired with ${r.primary || 'the primary'}: revision ${r.revision} applied.`,
    );
    if (result) pair = { url: pair.url, token: '', fingerprint: '' };
  }

  function syncNow() {
    return run(() => api.haSyncNow(), (r) => r.runtime_error || (r.applied ? `Revision ${r.revision} applied.` : `Already at revision ${r.revision}.`));
  }

  function setupZones() {
    return run(
      () => api.haSetupZones(seen, catalogZone.trim()),
      (r) =>
        `Zones replicate through the catalog zone ${r.catalog_zone}.` +
        (r.restart_needed ? ' Restart Daygle DNS on this node to start sending NOTIFY.' : ''),
    );
  }

  async function promote() {
    confirmPromote = false;
    await run(
      () => api.haPromote(seen),
      (r) => {
        const adopted = r.zones_adopted ?? [];
        const signed = r.zones_signed ?? [];
        let text = 'This node is now the primary.';
        if (adopted.length) text += ` It took over ${count(adopted.length, 'zone')} copied from the old primary: ${adopted.join(', ')}.`;
        if (signed.length) text += ` Signed ${signed.length === 1 ? 'zone' : 'zones'} ${signed.join(', ')} stay read-only as the old primary signed them: see the warning below.`;
        return text;
      },
    );
  }

  // keepalived reports MASTER, BACKUP or FAULT; show them as words.
  const VRRP_STATES = { MASTER: 'Master', BACKUP: 'Backup', FAULT: 'Fault' };
  function vrrpState(state) {
    return state ? VRRP_STATES[state] || state : 'Unknown';
  }

  function count(n, noun) {
    const v = n ?? 0;
    return `${v.toLocaleString()} ${noun}${v === 1 ? '' : 's'}`;
  }

  function ago(ts) {
    return ts ? formatDateTime(ts * 1000) : 'Never';
  }
</script>

<PageHeader icon={icons.ha} title="High Availability" tagline={current.tagline} />

<PageTabs label="High Availability" tabs={TABS} active={tab} onSelect={(id) => (tab = id)}>

{#if notice}
  <div class="card" style="border-color: var(--ok); margin-bottom: 14px" role="status">{notice}</div>
{/if}
{#if error}
  <div class="card" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px" role="alert">{error}</div>
{/if}

{#if !data || !form}
  {#if !error}<div class="card"><p class="muted">Loading...</p></div>{/if}
{:else if tab === 'status'}
  <div class="card" style="margin-bottom: 14px">
    {#if !status.enabled}
      <p class="muted" style="margin: 0">
        High availability is off. Two Daygle DNS servers can share one
        floating address, with the backup copying the primary's settings.
        Set it up under Floating Address, then Pairing.
      </p>
    {:else}
      <div class="spread">
        <h3 style="margin: 0">{status.node_name}</h3>
        <span class="pill" class:ok={status.holds_virtual_address}>{status.badge}</span>
      </div>
      <div class="status-grid" style="margin-top: 10px">
        <span class="muted">Role</span><span>{status.role === 'primary' ? 'Primary' : 'Backup'}</span>
        <span class="muted">Floating Address</span><code>{status.virtual_address}</code>
        <span class="muted">VRRP State</span><span>{vrrpState(status.vrrp_state)}</span>
        {#if status.vrrp_since}
          <span class="muted">State Since</span><span>{ago(status.vrrp_since)}</span>
        {/if}
        <span class="muted">Peer</span>
        <span>
          <code>{status.peer.address || '-'}</code>
          {#if status.peer.health}
            <span class="pill" class:ok={status.peer.health.reachable} class:bad={!status.peer.health.reachable}>
              {status.peer.health.reachable ? 'Console Reachable' : 'Console Unreachable'}
            </span>
          {/if}
        </span>
        {#if status.role === 'primary'}
          <span class="muted">Revision</span><span>{status.revision ?? '-'}</span>
        {:else}
          <span class="muted">Synced Revision</span><span>{status.sync?.revision ?? 'Not synced yet'}</span>
          <span class="muted">Last Sync</span><span>{ago(status.sync?.synced_at)}</span>
          <span class="muted">Primary Last Answered</span><span>{ago(status.sync?.last_contact)}</span>
          <span class="muted">Synced AI Results</span>
          <span>{count(status.synced_ai.threats, 'threat')}, {count(status.synced_ai.labels, 'label')}, {count(status.synced_ai.exemptions, 'exemption')}</span>
        {/if}
        {#if status.witness}
          <span class="muted">Witness</span>
          <span>
            <span class="pill" class:ok={status.witness.reachable} class:bad={!status.witness.reachable}>
              {status.witness.reachable ? 'Answering' : 'Not Answering'}
            </span>
            {status.witness.lease ? 'This node holds the lease' : status.witness.holder ? `Lease held by ${status.witness.holder}` : 'Lease free'}
            ·
            {status.witness.allowed ? 'May hold the address' : 'Kept from the address (FAULT)'}
          </span>
        {/if}
        {#if status.dhcp?.failover}
          <span class="muted">DHCP</span>
          <span>{status.dhcp.standby ? 'Standby (the other node serves)' : 'Serving'}</span>
        {/if}
      </div>
      {#if status.helper_error}
        <p class="err-text">keepalived: {status.helper_error}</p>
      {/if}
      {#if !status.helper_installed}
        <p class="err-text">The HA helper is not installed on this host. Re-run install.sh to manage keepalived from here.</p>
      {/if}
      {#if status.sync_error}
        <p class="err-text">Sync: {status.sync_error}</p>
      {/if}
      {#each status.warnings as w}
        <p class="warn-text">{w}</p>
      {/each}
      {#if isAdmin}
        <div class="row actions">
          <button class="secondary" onclick={() => load()} disabled={busy}>Reload</button>
          {#if status.role === 'backup'}
            <button onclick={syncNow} disabled={busy}>Sync Now</button>
            <button class="danger" onclick={() => (confirmPromote = true)} disabled={busy}>Promote to Primary</button>
          {/if}
        </div>
      {/if}
    {/if}
  </div>
{:else if tab === 'ai'}
  <div class="card">
    <h3 style="margin: 0 0 12px">AI Synchronisation</h3>
    {#if !status.enabled}
      <p class="muted">Enable High Availability under Floating Address to configure AI sync.</p>
    {:else}
      <div class="status-grid ai-grid">
        <span class="muted">Primary scanner</span>
        <span>{!source ? 'Unknown' : !source.backend ? 'Off' : source.enforce ? 'Enforce' : 'Train'}</span>
        <span class="muted">Primary model</span>
        <span>{source?.backend || 'Unavailable'}</span>
        {#if status.role === 'backup'}
          <span class="muted">Sync health</span>
          <span>{syncHealth}</span>
          <span class="muted">Last contact</span><span>{ago(status.sync?.last_contact)}</span>
          <span class="muted">Last applied</span><span>{ago(status.sync?.synced_at)}</span>
          <span class="muted">Stored results</span>
          <span>{count(status.synced_ai.threats, 'threat')}, {count(status.synced_ai.labels, 'label')}, {count(status.synced_ai.exemptions, 'exemption')}</span>
        {/if}
      </div>
      {#if status.role === 'primary' && ai}
        <label class="checkbox"><input type="checkbox" bind:checked={ai.enabled} disabled={busy || !isAdmin} /><span>Sync AI results to the backup</span></label>
        {#each [['threats', 'Active threat blocks and expiry times'], ['labels', 'Category labels for filtering groups'], ['exemptions', 'Operator exemptions (allow rules)']] as option}
          <label class="checkbox"><input type="checkbox" bind:checked={ai[option[0]]} disabled={busy || !isAdmin || !ai.enabled} /><span>{option[1]}</span></label>
        {/each}
        {#if ai.enabled && !ai.exemptions}
          <p class="warn-text">The backup will lose synced allow rules. Its local AI may block domains you exempted here.</p>
        {/if}
        <p class="muted help">Keep all three selected for consistent filtering. Only Enforce mode shares active threat blocks. Turning off a selection removes those results on the next successful sync.</p>
        {#if isAdmin}
          <button onclick={saveAi} disabled={busy || (ai.enabled && !ai.threats && !ai.labels && !ai.exemptions) || JSON.stringify(ai) === JSON.stringify(data.settings.sync_ai)}>Save AI Sync</button>
          {#if ai.enabled && !ai.threats && !ai.labels && !ai.exemptions}
            <p class="warn-text">Select a result type or turn off AI sync.</p>
          {/if}
        {/if}
      {:else if status.role === 'backup'}
        {#if source}
          <p>Last applied selection · {source.selection.enabled ? [source.selection.threats && 'Threat blocks', source.selection.labels && 'Category labels', source.selection.exemptions && 'Exemptions'].filter(Boolean).join(', ') || 'None' : 'Sync off'}</p>
        {:else}
          <p class="muted">The primary has not reported its AI selection yet. Older versions share all result types.</p>
        {/if}
        <p class="muted help">Change these settings on the primary. The backup enforces synced results even with its scanner off. Expired entries stop matching automatically.</p>
        {#if status.sync_error || status.sync?.last_error}<p class="err-text">{status.sync_error || status.sync.last_error}</p>{/if}
        <div class="row actions">
          <button class="secondary" onclick={() => load()} disabled={busy}>Reload</button>
          {#if isAdmin}<button onclick={syncNow} disabled={busy}>Sync Now</button>{/if}
        </div>
      {/if}
      <h3>Recovery</h3>
      <label class="checkbox"><input type="checkbox" bind:checked={form.sync_models} disabled={busy || !isAdmin} /><span>Stage trained models on the backup</span></label>
      <p class="muted help">Enable on both nodes for hourly copies. Copies remain inactive. Training data, scanner settings and Ollama stay local.</p>
      {#if status.role === 'backup'}
        {#if status.model_sync}<p>{status.model_sync}</p>{/if}
        <label>Scanner takeover delay (seconds)
          <input type="number" min="0" max="86400" bind:value={form.ai_failover_delay_secs} disabled={busy || !isAdmin} />
        </label>
        <p class="muted help">Zero leaves the local AI independent. Set 30–86400 (try 300) to pause local scanning and enforcement until the backup owns the address and loses contact with the primary for this long. Enable the scanner and autonomy locally first. A partition may leave both scanners running.</p>
        {#if data.settings.ai_failover_delay_secs}
          <p>Local AI · {status.ai_standby == null ? 'Unavailable — check scanner settings and restart' : status.ai_standby ? 'On standby' : 'Released from standby'}</p>
        {/if}
      {/if}
      {#if isAdmin}
        <button onclick={saveRecovery} disabled={busy || (status.role === 'backup' && (form.ai_failover_delay_secs == null || !Number.isInteger(form.ai_failover_delay_secs) || (form.ai_failover_delay_secs !== 0 && form.ai_failover_delay_secs < 30) || form.ai_failover_delay_secs > 86400))}>Save Recovery Settings</button>
      {/if}
    {/if}
  </div>
{:else if tab === 'address'}
  <div class="card">
    <label class="checkbox"><input type="checkbox" bind:checked={form.enabled} disabled={!isAdmin} /><span>Enable high availability on this node</span></label>
    <div class="grid2" style="margin-top: 10px">
      <label>Role
        <select bind:value={form.role} disabled={!isAdmin}>
          <option value="primary">Primary (priority 150)</option>
          <option value="backup">Backup (priority 100)</option>
        </select>
      </label>
      <label>Node Name
        <input bind:value={form.node_name} placeholder={data.node_name} spellcheck="false" disabled={!isAdmin} />
      </label>
      <label>Floating Address
        <input bind:value={form.virtual_address} placeholder="192.168.20.5/24" spellcheck="false" disabled={!isAdmin} />
      </label>
      <label>Interface
        <input bind:value={form.interface} list="ha-interfaces" placeholder={data.detected_interface || 'eth0'} spellcheck="false" disabled={!isAdmin} />
        <datalist id="ha-interfaces">{#each data.interfaces as i (i.name + i.address)}<option value={i.name}>{i.address}</option>{/each}</datalist>
      </label>
      <label>Peer Address (the other node)
        <input bind:value={form.peer_address} placeholder="192.168.20.7" spellcheck="false" disabled={!isAdmin} />
      </label>
      <label>Virtual Router ID
        <input type="number" min="1" max="255" bind:value={form.virtual_router_id} disabled={!isAdmin} />
      </label>
      <label>VRRP Password (optional)
        <input type="password" bind:value={form.vrrp_password} autocomplete="new-password" disabled={!isAdmin} />
      </label>
      <label>Wait Before Taking the Address Back (seconds)
        <input type="number" min="0" max="1000" bind:value={form.preempt_delay_secs} disabled={!isAdmin} />
      </label>
      <label>{form.role === 'backup' ? "Primary's Console URL" : "Backup's Console URL (optional)"}
        <input bind:value={form.peer_url} placeholder="https://192.168.20.7:8443" spellcheck="false" disabled={!isAdmin} />
      </label>
      {#if form.role === 'backup'}
        <label>Check the Primary Every (seconds)
          <input type="number" min="10" max="86400" bind:value={form.sync_interval_secs} disabled={!isAdmin} />
        </label>
      {/if}
    </div>
    {#if form.role === 'primary'}
      <label class="checkbox"><input type="checkbox" bind:checked={form.dhcp_failover} disabled={!isAdmin} /><span>DHCP failover: copy the DHCP settings and leases to the backup; only the node holding the floating address serves DHCP</span></label>
    {/if}
    {#if form.role === 'backup'}
      <label class="checkbox"><input type="checkbox" bind:checked={form.sync_users} disabled={!isAdmin} /><span>Also copy console users, two-factor and API tokens</span></label>
    {/if}
    <label class="checkbox"><input type="checkbox" bind:checked={form.install_keepalived} disabled={!isAdmin} /><span>Install keepalived if it is missing</span></label>
    <h3>Witness (optional)</h3>
    <div class="grid2">
      <label>Witness Address
        <input bind:value={form.witness_address} placeholder="192.168.30.9:5399" spellcheck="false" disabled={!isAdmin} />
      </label>
      <label>Witness Secret
        <input type="password" bind:value={form.witness_secret} autocomplete="new-password" disabled={!isAdmin} />
      </label>
    </div>
    <p class="muted help">
      A third host running <code>daygle-dns witness</code> stops both nodes
      holding the floating address when they cannot see each other: a node
      keeps it only while it reaches the other node or holds the witness's
      lease. Use the same address and secret (16 characters or more) on both
      nodes. Failover after a node dies takes about 10 seconds instead of 4.
    </p>
    <p class="muted help">
      Use the same floating address, virtual router ID and password on both
      nodes. The DNS listeners must accept queries on the floating address:
      listening on all addresses covers it. keepalived only uses the first 8
      characters of the password.
    </p>
    {#if data.keepalived_preview}
      <details style="margin-top: 10px">
        <summary class="muted small">keepalived configuration</summary>
        <pre class="mono">{data.keepalived_preview}</pre>
      </details>
    {:else if data.keepalived_error && form.enabled}
      <p class="err-text">{data.keepalived_error}</p>
    {/if}
    {#if isAdmin}
      <div class="row actions">
        <button onclick={save} disabled={busy}>{busy ? 'Saving...' : 'Save'}</button>
      </div>
    {/if}
  </div>
{:else if tab === 'pairing'}
  {#if !form.enabled}
    <div class="card"><p class="muted" style="margin: 0">Turn high availability on under Floating Address first.</p></div>
  {:else if isPrimary}
    <div class="card" style="margin-bottom: 14px">
      <h3 style="margin: 0 0 10px">Pair a Backup</h3>
      {#if !data.console_https}
        <p class="err-text">Turn on HTTPS for the console (Settings, General) first: the backup only syncs over HTTPS.</p>
      {/if}
      <div class="status-grid">
        <span class="muted">Paired</span><span>{data.paired ? `Yes${data.peer_token_created ? `, token created ${ago(data.peer_token_created)}` : ''}` : 'No'}</span>
        <span class="muted">Console certificate</span><code class="small">{data.console_fingerprint || '-'}</code>
      </div>
      {#if newToken}
        <p class="help">Paste this token into the backup's Pairing tab. It is shown only once.</p>
        <div class="row">
          <code class="token">{newToken.token}</code>
          <button class="secondary" onclick={() => copyText(newToken.token)}>Copy</button>
        </div>
      {/if}
      {#if isAdmin}
        <div class="row actions">
          <button onclick={createToken} disabled={busy}>{data.paired ? 'Replace Pairing Token' : 'New Pairing Token'}</button>
        </div>
        <p class="muted help">A new token replaces the old one: the backup must pair again.</p>
      {/if}
      <p class="muted help">
        With the backup's console URL set under Floating Address, this node
        tells the backup about each change so it syncs at once; otherwise the
        backup notices within a minute.
      </p>
    </div>
    <div class="card">
      <h3 style="margin: 0 0 10px">Zones</h3>
      <p class="muted help" style="margin-top: 0">
        Zone records reach the backup by zone transfer. This creates a catalog
        zone, allows transfers to the backup and sends it NOTIFY; the backup
        then adds every zone as a secondary.
      </p>
      {#if isAdmin}
        <div class="row" style="margin-top: 10px">
          <input bind:value={catalogZone} placeholder="catalog.ha.invalid" spellcheck="false" aria-label="Catalog zone name" />
          <button onclick={setupZones} disabled={busy}>Set Up Zone Replication</button>
        </div>
      {/if}
    </div>
  {:else if isBackup}
    <div class="card">
      <h3 style="margin: 0 0 10px">Pair with the Primary</h3>
      <div class="status-grid">
        <span class="muted">Paired</span><span>{data.paired ? 'Yes' : 'No'}</span>
        {#if data.pinned_fingerprint}<span class="muted">Pinned certificate</span><code class="small">{data.pinned_fingerprint}</code>{/if}
      </div>
      {#if isAdmin}
        <div class="grid1" style="margin-top: 10px">
          <label>Primary's Console URL
            <input bind:value={pair.url} placeholder="https://192.168.20.6:8443" spellcheck="false" />
          </label>
          <div class="row">
            <button class="secondary" onclick={probe} disabled={busy || !pair.url}>Show Its Certificate</button>
            {#if probed}<code class="small">{probed}</code>{/if}
          </div>
          <label>Pairing Token
            <input bind:value={pair.token} placeholder="dgl_ha_..." spellcheck="false" autocomplete="off" />
          </label>
          <label>Certificate Fingerprint (as the primary's Pairing tab shows it)
            <input bind:value={pair.fingerprint} placeholder="AB:CD:..." spellcheck="false" />
          </label>
        </div>
        <p class="muted help">
          Pairing replaces this node's synced settings, accounts, groups,
          networks, device names and console users with the primary's.
        </p>
        <div class="row actions">
          <button onclick={doPair} disabled={busy || !pair.url || !pair.token || !pair.fingerprint}>Pair</button>
        </div>
      {/if}
    </div>
  {/if}
{/if}

</PageTabs>

{#if confirmPromote}
  <Modal labelledBy="ha-promote-title" width={480} onDismiss={() => (confirmPromote = false)}>
    <h3 id="ha-promote-title" style="margin: 0 0 10px">Promote to primary?</h3>
    <p>
      Do this only when the primary is gone for good. This node stops
      copying from it, keeps its settings, and takes over the shared
      certificates (renewing them itself) and the zones it copied
      (signed zones stay as the old primary signed them).
    </p>
    <div class="row" style="justify-content: flex-end">
      <button class="secondary" onclick={() => (confirmPromote = false)}>Cancel</button>
      <button class="danger" onclick={promote}>Promote</button>
    </div>
  </Modal>
{/if}

<style>
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .grid1 { display: grid; gap: 10px; }
  label { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: var(--muted); }
  .checkbox { flex-direction: row; align-items: center; gap: 8px; margin-top: 10px; }
  .checkbox input { width: auto; }
  .checkbox span { color: var(--text); }
  .actions { margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--border); }
  .status-grid { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin-bottom: 6px; }
  .ai-grid { grid-template-columns: max-content minmax(0, 1fr); overflow-wrap: anywhere; }
  .err-text { color: var(--danger); }
  .warn-text { color: var(--warn); }
  .mono { font-family: ui-monospace, "Cascadia Code", monospace; font-size: 0.82rem; white-space: pre-wrap; }
  .token { word-break: break-all; padding: 6px 8px; background: var(--panel-2); border-radius: 6px; }
  code { word-break: break-all; }
  @media (max-width: 640px) {
    .grid2 { grid-template-columns: 1fr; }
  }
</style>
