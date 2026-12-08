<script>
  import Modal from '../Modal.svelte';
  import { onMount } from 'svelte';
  import IconButton from '../IconButton.svelte';
  import { api, formatApiError } from '../api.js';
  import NetworkPicker from '../NetworkPicker.svelte';
  import { formatDateTime } from '../datetime.svelte.js';
  import { deviceName, loadDeviceNames } from '../devices.svelte.js';
  import { titleCase } from '../aiLabels.js';

  let groups = $state([]);

  // The Default group: the settings every other group uses, adds to or
  // overrides section by section, and the policy for clients no group
  // covers. It is stored like a group (id 'default') once first saved.
  const DEFAULT_ID = 'default';
  const BLANK_DEFAULT = {
    id: DEFAULT_ID, name: 'Default', enabled: true, clients: [],
    allow: [], block: [], allow_regex: [], block_regex: [], blocklists: [],
    response: { kind: 'nx_domain' }, ai_mode: null, safe_search: false,
    youtube_restricted: false, schedule: [], blocked_services: [],
    blocked_categories: [], blocked_security: [], blocked_tlds: [],
    block_local_addresses: false, limit_payloads: false, sections: null,
    last_modified_at: null,
  };
  const defaultGroup = $derived(groups.find((g) => g.id === DEFAULT_ID) || BLANK_DEFAULT);
  const otherGroups = $derived(groups.filter((g) => g.id !== DEFAULT_ID));

  // The sections a group can take from the Default group, in the editor's
  // order. List sections can also add their own entries to the Default's.
  const SECTIONS = [
    { key: 'response', label: 'Blocked Response', list: false },
    { key: 'security', label: 'Security', list: true },
    { key: 'privacy', label: 'Privacy', list: true },
    { key: 'services', label: 'Blocked Services', list: true },
    { key: 'categories', label: 'Blocked Categories', list: true },
    { key: 'blocklists', label: 'Blocklists', list: true },
    { key: 'ai', label: 'AI Threat Blocking', list: false },
    { key: 'safe_search', label: 'Safe Search', list: false },
    { key: 'rules', label: 'Custom Rules', list: true },
  ];
  const MODE_LABELS = { default: 'Use Default', add: 'Add to Default', override: 'Override' };
  // Named networks (Clients -> Networks) for the client picker.
  let networks = $state([]);
  // DNS account names, offered as group clients.
  let accountNames = $state([]);
  // Blocklists (Filtering -> Blocklists) set to apply to selected groups only.
  let groupLists = $state([]);
  // Services a group can block with one tick, and their categories in order.
  let services = $state([]);
  // Security categories (Dynamic DNS, Free Hosting, ...) a group can block.
  let securityCategories = $state([]);
  // AI content categories the scanner can label a domain with (empty when
  // the AI subsystem is off: then there is nothing to block by category).
  let aiCategories = $state([]);
  // The global `ai.mode`, which a group inherits unless it overrides it.
  let aiGlobalMode = $state('train');
  const serviceCategories = $derived([...new Set(services.map((s) => s.category))]);
  let error = $state(null);
  let notice = $state(null);
  let saving = $state(false);

  // The group being edited (a form copy), or null when the dialog is closed.
  let edit = $state(null);

  // Tester.
  let testClient = $state('');
  let testDomain = $state('');
  let testAccount = $state('');
  let testListener = $state('');
  let testResult = $state(null);

  const DAYS = [
    ['mon', 'Mon'], ['tue', 'Tue'], ['wed', 'Wed'], ['thu', 'Thu'],
    ['fri', 'Fri'], ['sat', 'Sat'], ['sun', 'Sun'],
  ];

  const RESPONSES = [
    { value: 'nx_domain', label: 'NXDOMAIN (Does Not Exist)' },
    { value: 'refused', label: 'REFUSED' },
    { value: 'no_data', label: 'NODATA (Empty Answer)' },
    { value: 'redirect', label: 'Redirect to Address' },
  ];

  async function load() {
    api.networks().then((data) => { networks = data.networks || []; }).catch(() => {});
    api.accounts().then((data) => { accountNames = (data.accounts || []).map((a) => a.name); }).catch(() => {});
    api.blockableServices().then((data) => { services = data.services || []; }).catch(() => {});
    api.securityCategories().then((data) => { securityCategories = data.categories || []; }).catch(() => {});
    api.aiStatus()
      .then((data) => {
        // Binary Threat is a threat finding, never a site category a group
        // can block (it blocks from the Threats tab), so it is not offered.
        aiCategories = [...new Set(data?.backend_categories || [])]
          .filter((category) => category !== 'binary-threat')
          .sort();
        aiGlobalMode = data?.mode || 'train';
      })
      .catch(() => { aiCategories = []; });
    try {
      groups = await api.blockingGroups();
    } catch (e) {
      error = formatApiError(e);
    }
    try {
      const data = await api.blocklistSources();
      groupLists = (data.sources || []).filter((s) => s.scope === 'groups');
    } catch {
      // 404: no blocklists configured.
      groupLists = [];
    }
  }

  function toggleList(name) {
    edit.blocklists = edit.blocklists.includes(name)
      ? edit.blocklists.filter((n) => n !== name)
      : [...edit.blocklists, name];
  }

  // ---- Default group sections --------------------------------------------

  function isPrivacy(id) {
    return securityCategories.find((c) => c.id === id)?.section === 'privacy';
  }

  // How a stored group uses a section (the API spells every mode out).
  function groupMode(g, key) {
    if (g.id === DEFAULT_ID) return 'override';
    const m = g.sections?.[key] || 'default';
    const list = SECTIONS.find((s) => s.key === key)?.list;
    return m === 'add' && !list ? 'override' : m;
  }

  // How the group being edited uses a section (the Default group edits its
  // own settings).
  function mode(key) {
    return edit.isDefault ? 'override' : edit.sections[key] || 'default';
  }

  // The group's own entries for a section, for seeding an override.
  function ownEmpty(key) {
    switch (key) {
      case 'response': return true;
      case 'rules': return !(edit.allow.trim() || edit.block.trim() || edit.allow_regex.trim() || edit.block_regex.trim());
      case 'security': return !edit.blocked_security.some((id) => !isPrivacy(id)) && !edit.blocked_tlds.trim() && !edit.block_local_addresses && !edit.limit_payloads;
      case 'privacy': return !edit.blocked_security.some(isPrivacy);
      case 'services': return !edit.blocked_services.length;
      case 'categories': return !edit.blocked_categories.length;
      case 'blocklists': return !edit.blocklists.length;
      case 'safe_search': return !edit.safe_search && !edit.youtube_restricted;
      case 'ai': return edit.ai_mode === 'inherit';
    }
    return true;
  }

  // Switching a section to Override starts it from the Default's settings
  // when the group has none of its own, so the group edits a copy.
  function setMode(key, m) {
    if (m === 'override' && mode(key) !== 'override' && ownEmpty(key)) {
      const d = defaultGroup;
      switch (key) {
        case 'response':
          edit.responseKind = d.response?.kind || 'nx_domain';
          edit.redirectAddr = d.response?.address || '0.0.0.0';
          break;
        case 'rules':
          edit.allow = d.allow.join('\n');
          edit.block = d.block.join('\n');
          edit.allow_regex = d.allow_regex.join('\n');
          edit.block_regex = d.block_regex.join('\n');
          break;
        case 'security':
          edit.blocked_security = [...edit.blocked_security, ...d.blocked_security.filter((id) => !isPrivacy(id))];
          edit.blocked_tlds = d.blocked_tlds.map((t) => '.' + t).join('\n');
          edit.block_local_addresses = d.block_local_addresses;
          edit.limit_payloads = d.limit_payloads;
          break;
        case 'privacy':
          edit.blocked_security = [...edit.blocked_security, ...d.blocked_security.filter(isPrivacy)];
          break;
        case 'services': edit.blocked_services = [...d.blocked_services]; break;
        case 'categories': edit.blocked_categories = [...d.blocked_categories]; break;
        case 'blocklists': edit.blocklists = [...d.blocklists]; break;
        case 'safe_search':
          edit.safe_search = d.safe_search;
          edit.youtube_restricted = d.youtube_restricted;
          break;
        case 'ai': edit.ai_mode = d.ai_mode || 'inherit'; break;
      }
    }
    edit.sections = { ...edit.sections, [key]: m };
  }

  // Whether a tick in a list section is on for the group being edited, and
  // whether it is fixed by the Default (not the group's to change here).
  function isOn(key, field, id) {
    const m = mode(key);
    const dHas = defaultGroup[field].includes(id);
    const own = edit[field].includes(id);
    return m === 'default' ? dHas : m === 'add' ? dHas || own : own;
  }
  function isFixed(key, field, id) {
    const m = mode(key);
    return m === 'default' || (m === 'add' && defaultGroup[field].includes(id));
  }
  // The same for a switch in a list section.
  function flagOn(key, field) {
    const m = mode(key);
    return m === 'default' ? !!defaultGroup[field] : m === 'add' ? !!(defaultGroup[field] || edit[field]) : !!edit[field];
  }
  function flagFixed(key, field) {
    const m = mode(key);
    return m === 'default' || (m === 'add' && !!defaultGroup[field]);
  }
  function aiShown() {
    return mode('ai') === 'default' ? defaultGroup.ai_mode || 'inherit' : edit.ai_mode;
  }
  function ssDefault() {
    return mode('safe_search') === 'default';
  }
  function setFlag(field, value) {
    edit[field] = value;
  }

  // What a stored group enforces for a switch, once the Default is applied.
  function effFlag(g, key, field) {
    const m = groupMode(g, key);
    const d = defaultGroup;
    return m === 'default' ? !!d[field] : m === 'add' ? !!(d[field] || g[field]) : !!g[field];
  }
  function effAi(g) {
    return groupMode(g, 'ai') === 'default' ? defaultGroup.ai_mode : g.ai_mode;
  }
  function effResponse(g) {
    return groupMode(g, 'response') === 'default' ? defaultGroup.response : g.response;
  }

  // The sections a stored group takes wholly from the Default, and those it
  // adds to, for the table.
  function followed(g, m) {
    return SECTIONS.filter((s) => groupMode(g, s.key) === m).map((s) => s.label);
  }
  // A list section's own count for the table: hidden when the section
  // follows the Default, prefixed with + when it adds to it.
  function ownCount(g, key, n) {
    const m = groupMode(g, key);
    if (m === 'default' || !n) return '';
    return m === 'add' ? `+${n}` : `${n}`;
  }

  // Split a textarea into a trimmed list on newlines or commas.
  function parseList(text) {
    return (text || '')
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  // Split a regex textarea on newlines only: a comma is part of a pattern
  // (`\d{1,3}`), not a separator.
  function parseLines(text) {
    return (text || '')
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
  }

  // The categories to offer: the scanner's, plus any the group already
  // blocks that the scanner no longer lists (AI off, or another model), so
  // they can still be seen and unticked.
  const categoryChoices = $derived(
    [...new Set([...aiCategories, ...(edit?.blocked_categories || [])])].sort(),
  );

  function startEdit(group) {
    notice = null;
    error = null;
    edit = group
      ? {
          id: group.id,
          originalName: group.name,
          name: group.name,
          enabled: group.enabled,
          clients: [...group.clients],
          allow: group.allow.join('\n'),
          block: group.block.join('\n'),
          allow_regex: group.allow_regex.join('\n'),
          block_regex: group.block_regex.join('\n'),
          blocklists: [...(group.blocklists || [])],
          responseKind: group.response?.kind || 'nx_domain',
          redirectAddr: group.response?.address || '0.0.0.0',
          ai_mode: group.ai_mode || 'inherit',
          safe_search: !!group.safe_search,
          youtube_restricted: !!group.youtube_restricted,
          schedule: (group.schedule || []).map((w) => ({ ...w, days: [...(w.days || [])] })),
          blocked_services: [...(group.blocked_services || [])],
          blocked_categories: [...(group.blocked_categories || [])],
          blocked_security: [...(group.blocked_security || [])],
          blocked_tlds: (group.blocked_tlds || []).map((t) => '.' + t).join('\n'),
          block_local_addresses: !!group.block_local_addresses,
          limit_payloads: !!group.limit_payloads,
          isDefault: group.id === DEFAULT_ID,
          sections: Object.fromEntries(SECTIONS.map((s) => [s.key, groupMode(group, s.key)])),
        }
      : {
          id: null,
          originalName: null,
          name: '',
          enabled: true,
          clients: [],
          allow: '',
          block: '',
          allow_regex: '',
          block_regex: '',
          blocklists: [],
          responseKind: 'nx_domain',
          redirectAddr: '0.0.0.0',
          ai_mode: 'inherit',
          safe_search: false,
          youtube_restricted: false,
          schedule: [],
          blocked_services: [],
          blocked_categories: [],
          blocked_security: [],
          blocked_tlds: '',
          block_local_addresses: false,
          limit_payloads: false,
          isDefault: false,
          // A new group starts from the Default everywhere; its own domain
          // rules add to the Default's.
          sections: Object.fromEntries(SECTIONS.map((s) => [s.key, s.key === 'rules' ? 'add' : 'default'])),
        };
  }

  // A copy of a group: every rule, switch and response comes along, but not
  // its clients. An empty client list covers every client, so the copy also
  // starts disabled until its own clients are chosen and it is enabled.
  function duplicateGroup(group) {
    startEdit(group);
    edit = {
      ...edit,
      id: null,
      originalName: null,
      name: `${group.name} copy`,
      clients: [],
      enabled: false,
      duplicateOf: group.name,
    };
  }

  function toggleCategory(category) {
    edit.blocked_categories = edit.blocked_categories.includes(category)
      ? edit.blocked_categories.filter((c) => c !== category)
      : [...edit.blocked_categories, category];
  }

  function toggleService(id) {
    edit.blocked_services = edit.blocked_services.includes(id)
      ? edit.blocked_services.filter((s) => s !== id)
      : [...edit.blocked_services, id];
  }

  function toggleSecurity(id) {
    edit.blocked_security = edit.blocked_security.includes(id)
      ? edit.blocked_security.filter((s) => s !== id)
      : [...edit.blocked_security, id];
  }

  function securityNames(ids) {
    return ids.map((id) => securityCategories.find((c) => c.id === id)?.name || id).join(', ');
  }

  // Where a category's list comes from and how its download stands, for
  // its tooltip and status line ('' for categories without a list).
  function feedSummary(c) {
    if (!c.feed) return '';
    const s = c.feed_status;
    let state;
    if (s?.updated_at) {
      state = `${s.entries.toLocaleString()} entries, updated ${formatDateTime(s.updated_at)}`;
      if (s.error) state += ` (last update failed: ${s.error})`;
    } else if (s?.error) {
      state = `Not downloaded yet: ${s.error}`;
    } else {
      state = 'Downloaded once a group uses it';
    }
    return `List: ${c.feed.source}. ${state}.`;
  }

  function serviceNames(ids) {
    return ids.map((id) => services.find((s) => s.id === id)?.name || id).join(', ');
  }

  function addWindow() {
    edit.schedule = [
      ...edit.schedule,
      { days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '08:00', end: '15:00' },
    ];
  }

  function toggleDay(w, day) {
    w.days = w.days.includes(day)
      ? w.days.filter((d) => d !== day)
      : DAYS.map(([d]) => d).filter((d) => d === day || w.days.includes(d));
  }

  // "Mon-Fri 08:00-15:00" for the list's tooltip.
  function describeWindow(w) {
    const days = w.days?.length
      ? DAYS.filter(([d]) => w.days.includes(d)).map(([, l]) => l).join(', ')
      : 'Every day';
    return `${days} ${w.start}-${w.end}`;
  }

  function closeEdit() {
    if (!saving) edit = null;
  }

  async function saveGroup() {
    if (!edit) return;
    const name = edit.name.trim();
    if (!name) {
      error = 'Error: Give the group a name.';
      return;
    }
    const response =
      edit.responseKind === 'redirect'
        ? { kind: 'redirect', address: edit.redirectAddr.trim() }
        : { kind: edit.responseKind };
    const body = {
      // The id makes this an edit of that group, so renaming it works.
      id: edit.id,
      name,
      enabled: edit.enabled,
      clients: [...edit.clients],
      allow: parseList(edit.allow),
      block: parseList(edit.block),
      allow_regex: parseLines(edit.allow_regex),
      block_regex: parseLines(edit.block_regex),
      blocklists: edit.blocklists,
      response,
      ai_mode: edit.ai_mode === 'inherit' ? null : edit.ai_mode,
      safe_search: edit.safe_search,
      youtube_restricted: edit.youtube_restricted,
      schedule: edit.schedule,
      blocked_services: edit.blocked_services,
      blocked_categories: edit.blocked_categories,
      blocked_security: edit.blocked_security,
      blocked_tlds: parseList(edit.blocked_tlds),
      block_local_addresses: edit.block_local_addresses,
      limit_payloads: edit.limit_payloads,
      sections: edit.isDefault ? null : edit.sections,
    };
    saving = true;
    error = null;
    try {
      await api.saveBlockingGroup(body);
      const added = !edit.id;
      const wasDefault = edit.isDefault;
      edit = null;
      notice = wasDefault
        ? 'Default settings saved and applied live.'
        : added ? `Group "${name}" added and applied live.` : `Group "${name}" saved and applied live.`;
      await load();
    } catch (e) {
      error = formatApiError(e);
    } finally {
      saving = false;
    }
  }

  async function removeGroup(group) {
    if (!confirm(`Delete filtering group "${group.name}"?`)) return;
    notice = null;
    error = null;
    try {
      await api.deleteBlockingGroup(group.id);
      notice = `Group "${group.name}" deleted.`;
      await load();
    } catch (e) {
      error = formatApiError(e);
    }
  }

  async function move(group, direction) {
    notice = null;
    error = null;
    try {
      groups = await api.moveBlockingGroup(group.id, direction);
    } catch (e) {
      error = formatApiError(e);
    }
  }

  async function runTest() {
    testResult = null;
    error = null;
    try {
      testResult = await api.testBlocking(
        testClient.trim(),
        testDomain.trim(),
        testListener || undefined,
        testAccount || undefined,
      );
    } catch (e) {
      error = formatApiError(e);
    }
  }

  function responseLabel(response) {
    if (!response) return '-';
    if (response.kind === 'redirect') return `Redirect → ${response.address}`;
    return RESPONSES.find((r) => r.value === response.kind)?.label || response.kind;
  }

  onMount(() => {
    loadDeviceNames();
  });

  onMount(() => {
    load();
  });
</script>

{#if notice}
  <div class="card" style="border-color: var(--ok); margin-bottom: 14px">{notice}</div>
{/if}
{#if error && !edit}
  <div class="card" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{error}</div>
{/if}

<div class="card" style="margin-bottom: 14px">
  <div class="spread" style="margin-bottom: 10px">
    <h3 style="margin: 0">Filtering Groups ({otherGroups.length})</h3>
    <button onclick={() => startEdit(null)}>Add Group</button>
  </div>

  {#if otherGroups.length === 0}
    <p class="muted">
      No filtering groups yet. Add one to give a set of devices (by IP, network
      or DNS account) their own settings. Until then the Default settings
      below apply to every client.
    </p>
  {/if}
  <div class="table-wrap">
    <table class="stacked-rows">
      <thead>
        <tr><th>Name</th><th>Clients</th><th>Settings</th><th>Blocked Response</th><th>Last Modified</th><th class="num">Actions</th></tr>
      </thead>
      <tbody>
        {#each otherGroups as g, i (g.id)}
          {@const overrides = followed(g, 'override')}
          {@const adds = followed(g, 'add')}
          {@const ai = effAi(g)}
          <tr class:disabled={!g.enabled}>
            <td><span class="stack-label">Name</span><span class="stack-value">
              <strong>{g.name}</strong>
              {#if !g.enabled}<span class="pill">Disabled</span>{/if}
              {#if ai === 'train'}<span class="pill" title="AI threats are recorded for these clients but never auto-blocked">AI Record Only</span>{/if}
              {#if ai === 'enforce'}<span class="pill ok" title="AI threats auto-block these clients even if the global mode records only">AI Enforce</span>{/if}
              {#if effFlag(g, 'safe_search', 'safe_search')}<span class="pill" title="Google, Bing and DuckDuckGo always use Safe Search for these clients">Safe Search</span>{/if}
              {#if effFlag(g, 'safe_search', 'youtube_restricted')}<span class="pill" title="YouTube always uses Restricted Mode for these clients">YouTube Restricted</span>{/if}
              {#if effFlag(g, 'security', 'block_local_addresses')}<span class="pill" title="Answers with local network addresses for public names are blocked">Rebinding Protection</span>{/if}
              {#if effFlag(g, 'security', 'limit_payloads')}<span class="pill" title="Answers with oversized DNS payloads are blocked">Payload Limit</span>{/if}
              {#if g.schedule?.length}<span class="pill" title={'Applies only: ' + g.schedule.map(describeWindow).join('; ')}>Scheduled</span>{/if}
            </span></td>
            <td class="muted"><span class="stack-label">Clients</span>{g.clients.length ? g.clients.map((c) => (deviceName(c) ? `${deviceName(c)} (${c})` : c.replace(/^account:\s*/i, 'Account: '))).join(', ') : 'All Clients'}</td>
            <td class="muted"><span class="stack-label">Settings</span><span class="stack-value">
              {#if !overrides.length && !adds.length}
                <div>Uses Default for everything</div>
              {:else}
                {#if overrides.length}<div class="inherits" title={overrides.join(', ')}>Overrides: {overrides.join(', ')}</div>{/if}
                {#if adds.length}<div class="inherits" title={adds.join(', ')}>Adds to Default: {adds.join(', ')}</div>{/if}
                {@render ownSummary(g)}
                {#if followed(g, 'default').length}<div class="inherits" title={followed(g, 'default').join(', ')}>Everything else from Default</div>{/if}
              {/if}
            </span></td>
            <td class="muted"><span class="stack-label">Blocked Response</span>{responseLabel(effResponse(g))}{groupMode(g, 'response') === 'default' ? ' (Default)' : ''}</td>
            <td class="muted nowrap" title={g.last_modified_at || ''}><span class="stack-label">Last Modified</span>
              {g.last_modified_at ? formatDateTime(g.last_modified_at) : '-'}
            </td>
            <td class="num actions-cell">
              <div class="row" style="gap: 6px; justify-content: flex-end">
                <IconButton icon="up" label="Move {g.name} up" onclick={() => move(g, 'up')} disabled={i === 0} />
                <IconButton icon="down" label="Move {g.name} down" onclick={() => move(g, 'down')} disabled={i === otherGroups.length - 1} />
                <IconButton icon="edit" label="Edit" onclick={() => startEdit(g)} />
                <IconButton icon="duplicate" label="Duplicate" title="Duplicate: copy this group's rules without its clients" onclick={() => duplicateGroup(g)} />
                <IconButton icon="delete" variant="danger" label="Delete {g.name}" onclick={() => removeGroup(g)} />
              </div>
            </td>
          </tr>
        {/each}
        <tr class="default-row">
          <td><span class="stack-label">Name</span><span class="stack-value">
            <strong>Default</strong>
            <span class="pill" title="Always checked last">Always Last</span>
            {#if defaultGroup.ai_mode === 'train'}<span class="pill">AI Record Only</span>{/if}
            {#if defaultGroup.ai_mode === 'enforce'}<span class="pill ok">AI Enforce</span>{/if}
            {#if defaultGroup.safe_search}<span class="pill">Safe Search</span>{/if}
            {#if defaultGroup.youtube_restricted}<span class="pill">YouTube Restricted</span>{/if}
            {#if defaultGroup.block_local_addresses}<span class="pill">Rebinding Protection</span>{/if}
            {#if defaultGroup.limit_payloads}<span class="pill">Payload Limit</span>{/if}
          </span></td>
          <td class="muted"><span class="stack-label">Clients</span>{otherGroups.length ? 'Every client no group above covers' : 'All Clients'}</td>
          <td class="muted"><span class="stack-label">Settings</span><span class="stack-value">
            {@render ownSummary(defaultGroup)}
          </span></td>
          <td class="muted"><span class="stack-label">Blocked Response</span>{responseLabel(defaultGroup.response)}</td>
          <td class="muted nowrap" title={defaultGroup.last_modified_at || ''}><span class="stack-label">Last Modified</span>
            {defaultGroup.last_modified_at ? formatDateTime(defaultGroup.last_modified_at) : '-'}
          </td>
          <td class="num actions-cell">
            <div class="row" style="gap: 6px; justify-content: flex-end">
              <IconButton icon="edit" label="Edit Default settings" onclick={() => startEdit(defaultGroup)} />
            </div>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
  <p class="muted help">
    Groups are checked top to bottom and the first one covering the client
    applies to it alone; groups below it are not used for that client.
    <strong>Default</strong> is always checked last and covers every client
    no group above covers. It is also where each group starts from: in a
    group, each section can <em>Use Default</em> (follow the Default
    settings, including later changes), <em>Add to Default</em> (the
    Default's entries plus the group's own) or <em>Override</em> (the
    group's own settings alone, so a group can also turn off something the
    Default turns on). In the group that applies, a domain on Custom Allow
    is never blocked. To exempt a device from a broader group (one device on
    a LAN), give it a group of its own above the broader one. A group with
    no client networks covers every client.
  </p>
</div>

{#snippet ownSummary(g)}
  {@const rules = ownCount(g, 'rules', g.allow.length + g.allow_regex.length + g.block.length + g.block_regex.length)}
  {@const lists = ownCount(g, 'blocklists', g.blocklists?.length || 0)}
  {@const sec = ownCount(g, 'security', (g.blocked_security || []).filter((id) => !isPrivacy(id)).length + (g.blocked_tlds?.length || 0))}
  {@const priv = ownCount(g, 'privacy', (g.blocked_security || []).filter(isPrivacy).length)}
  {@const svc = ownCount(g, 'services', g.blocked_services?.length || 0)}
  {@const cats = ownCount(g, 'categories', g.blocked_categories?.length || 0)}
  {#if rules}<div title={[...g.allow, ...g.allow_regex].map((r) => 'Allow ' + r).concat([...g.block, ...g.block_regex].map((r) => 'Block ' + r)).join('\n')}>{rules} Custom Rule{rules === '1' || rules === '+1' ? '' : 's'}</div>{/if}
  {#if lists}<div title={g.blocklists.join(', ')}>{lists} Blocklist{lists === '1' || lists === '+1' ? '' : 's'}</div>{/if}
  {#if sec}<div title={securityNames((g.blocked_security || []).filter((id) => !isPrivacy(id))) + (g.blocked_tlds?.length ? ' · TLDs: ' + g.blocked_tlds.map((t) => '.' + t).join(', ') : '')}>{sec} Security Item{sec === '1' || sec === '+1' ? '' : 's'}</div>{/if}
  {#if priv}<div title={securityNames((g.blocked_security || []).filter(isPrivacy))}>{priv} Privacy Item{priv === '1' || priv === '+1' ? '' : 's'}</div>{/if}
  {#if svc}<div title={serviceNames(g.blocked_services)}>{svc} Blocked Service{svc === '1' || svc === '+1' ? '' : 's'}</div>{/if}
  {#if cats}<div title={g.blocked_categories.map(titleCase).join(', ')}>{cats} Blocked Categor{cats === '1' || cats === '+1' ? 'y' : 'ies'}</div>{/if}
  {#if !rules && !lists && !sec && !priv && !svc && !cats && g.id === DEFAULT_ID}<div>Nothing blocked by default</div>{/if}
{/snippet}

<div class="card">
  <h3 style="margin: 0 0 10px">Test a Query</h3>
  <p class="muted help" style="margin: 0 0 10px">
    Check what the filtering groups would do with a domain asked by a given client.
  </p>
  <form class="row" style="flex-wrap: wrap; gap: 8px" onsubmit={(e) => { e.preventDefault(); runTest(); }}>
    <input style="flex: 1; min-width: 160px" bind:value={testClient} aria-label="Client IP address" placeholder="Client IP, e.g. 192.168.1.50" />
    <input style="flex: 1; min-width: 160px" bind:value={testDomain} aria-label="Domain to test" placeholder="Domain, e.g. ads.example.com" />
    <select bind:value={testListener} aria-label="DNS listener">
      <option value="">Plain DNS</option>
      <option value="dot">DoT</option>
      <option value="doh">DoH</option>
      <option value="doq">DoQ</option>
    </select>
    {#if accountNames.length}
      <select bind:value={testAccount} aria-label="DNS account">
        <option value="">No Account</option>
        {#each accountNames as a (a)}<option value={a}>Account: {a}</option>{/each}
      </select>
    {/if}
    <button type="submit" disabled={!testClient.trim() || !testDomain.trim()}>Test</button>
  </form>
  {#if testResult}
    <div class="result">
      <span class="pill" class:err={testResult.blocked} class:ok={!testResult.blocked}>
        {testResult.blocked ? 'Blocked' : 'Allowed'}
      </span>
      {#if testResult.blocked && testResult.group}
        <span class="pill group">By {testResult.group}</span>
      {/if}
      <span class="muted">{testResult.reason}</span>
      {#if testResult.ai_mode}
        <span class="muted ai-note">
          AI threat blocking: {testResult.ai_mode === 'enforce' ? 'Enforce' : 'Record Only'}
          {testResult.ai_group ? `(group "${testResult.ai_group}")` : '(global mode)'}
        </span>
      {/if}
      {#if testResult.scheduled_off?.length}
        <span class="muted ai-note">
          Outside their schedule now, so skipped: {testResult.scheduled_off.join(', ')}
        </span>
      {/if}
      {#if testResult.safe_search_target}
        <span class="muted ai-note">
          Safe Search: answered with <code>{testResult.safe_search_target}</code>
        </span>
      {/if}
    </div>
  {/if}
</div>

{#snippet sectionHead(key, title)}
  <div class="section-title section-head">
    <span>{title}</span>
    {#if !edit.isDefault}
      {@const list = SECTIONS.find((x) => x.key === key)?.list}
      <div class="modes" role="radiogroup" aria-label="{title}: use the Default settings or the group's own">
        {#each list ? ['default', 'add', 'override'] : ['default', 'override'] as m (m)}
          <button type="button" role="radio" aria-checked={mode(key) === m} class="mode" class:on={mode(key) === m} onclick={() => setMode(key, m)}>{MODE_LABELS[m]}</button>
        {/each}
      </div>
    {/if}
  </div>
  {#if !edit.isDefault && mode(key) === 'default'}
    <p class="muted help inherit-note">Follows the Default settings, shown below; changes to the Default apply here too.</p>
  {:else if !edit.isDefault && mode(key) === 'add'}
    <p class="muted help inherit-note">The Default's entries (locked below) plus this group's own.</p>
  {/if}
{/snippet}

{#snippet fromDefault(items)}
  {#if items.length}
    <p class="muted from-default">From Default: {items.join(', ')}</p>
  {/if}
{/snippet}

{#if edit}
  {@const D = defaultGroup}
  <Modal labelledBy="group-title" width={760} onDismiss={() => closeEdit()}>
    <div class="spread modal-title">
      <h3 id="group-title" style="margin: 0">{edit.isDefault ? 'Edit Default Settings' : edit.id ? `Edit Filtering Group - ${edit.originalName}` : edit.duplicateOf ? 'Duplicate Filtering Group' : 'Add Filtering Group'}</h3>
      <button class="secondary" style="padding: 2px 10px" onclick={closeEdit} aria-label="Close">✕</button>
    </div>
    {#if error}
      <p class="dialog-error">{error}</p>
    {/if}
    {#if edit.isDefault}
      <p class="muted help">
        These settings apply to every client no filtering group covers, and
        are where every group starts from: each section of a group can use
        them, add to them or override them.
      </p>
    {/if}
    {#if edit.duplicateOf}
      <p class="muted help">
        Copied from "{edit.duplicateOf}" without its clients. It starts
        disabled because a group with no clients covers every client:
        choose this copy's clients, then enable it.
      </p>
    {/if}

    {#if !edit.isDefault}
      <div class="grid2">
        <label>Name <input bind:value={edit.name} placeholder="Kids' Devices" /></label>
      </div>
      <label class="checkbox"><input type="checkbox" bind:checked={edit.enabled} /><span>Enabled</span></label>

      <div class="section-title">Clients</div>
      <NetworkPicker {networks} listeners devices accounts={accountNames} bind:value={edit.clients} />
      <p class="muted help">
        Tick named networks, pick named devices (Clients → Devices) and/or
        type addresses. A device is matched by its address, so give it a
        DHCP reservation to keep the address fixed. DoT, DoH and DoQ match any
        client connecting over that encrypted listener, wherever it is - use
        them (alone or combined) to give public/remote users their own rules.
        A DNS account (Clients → DNS Accounts) matches its devices wherever
        they connect from, over DoT, DoH or DoQ. Leave empty for every client.
      </p>

      <div class="section-title">Schedule</div>
      {#each edit.schedule as w, i (i)}
        <div class="window">
          <div class="days">
            {#each DAYS as [day, label] (day)}
              <label class="day" class:on={w.days.includes(day)}>
                <input type="checkbox" checked={w.days.includes(day)} onchange={() => toggleDay(w, day)} />{label}
              </label>
            {/each}
          </div>
          <label class="time">From <input type="time" bind:value={w.start} required /></label>
          <label class="time">Until <input type="time" bind:value={w.end} required /></label>
          <button class="secondary" onclick={() => (edit.schedule = edit.schedule.filter((_, j) => j !== i))} aria-label="Remove time window">✕</button>
        </div>
      {/each}
      <button class="secondary" style="margin-top: 4px" onclick={addWindow}>Add Time Window</button>
      <p class="muted help">
        {#if edit.schedule.length}
          The group applies only inside these windows; at other times it is
          skipped as if it did not exist, so the next group covering the
          client (or the Default) applies.
        {:else}
          The group applies all the time. Add a time window to apply it only
          at certain times, such as school hours or bedtime.
        {/if}
        A window ending earlier than it starts runs past midnight (21:00
        until 07:00 on Friday covers Friday night into Saturday morning).
        Times use the server's time zone under Settings → General → Display
        Defaults.
      </p>
    {/if}

    {@render sectionHead('response', 'Blocked Response')}
    <div class="grid2">
      {#if mode('response') === 'default'}
        <label>Blocked Response
          <select disabled value={D.response?.kind || 'nx_domain'}>
            {#each RESPONSES as r (r.value)}<option value={r.value}>{r.label}</option>{/each}
          </select>
        </label>
        {#if D.response?.kind === 'redirect'}
          <label>Redirect Address <input disabled value={D.response.address} /></label>
        {/if}
      {:else}
        <label>Blocked Response
          <select bind:value={edit.responseKind}>
            {#each RESPONSES as r (r.value)}<option value={r.value}>{r.label}</option>{/each}
          </select>
        </label>
        {#if edit.responseKind === 'redirect'}
          <label>Redirect Address <input bind:value={edit.redirectAddr} placeholder="0.0.0.0" /></label>
        {/if}
      {/if}
    </div>

    {@render sectionHead('security', 'Security')}
    <div class="security-list" class:locked={mode('security') === 'default'}>
      {#each securityCategories.filter((c) => c.section !== 'privacy') as c (c.id)}
        <label class="security" title={c.feed?.url || ''}>
          <input type="checkbox" checked={isOn('security', 'blocked_security', c.id)} disabled={isFixed('security', 'blocked_security', c.id)} onchange={() => toggleSecurity(c.id)} />
          <span>
            <strong>{c.name}</strong>
            <span class="muted">{c.description}</span>
            {#if c.feed}<span class="muted feed">{feedSummary(c)}</span>{/if}
          </span>
        </label>
      {/each}
      <label class="security">
        <input type="checkbox" checked={flagOn('security', 'block_local_addresses')} disabled={flagFixed('security', 'block_local_addresses')} onchange={(e) => setFlag('block_local_addresses', e.currentTarget.checked)} />
        <span>
          <strong>Local Network Addresses</strong>
          <span class="muted">Block answers that give a public name a private, loopback or link-local
            address, which a web page could use to reach devices on your network (DNS rebinding).
            Local names such as nas.lan or printer.home.arpa, conditional forwarders and stub zones
            are not affected.</span>
        </span>
      </label>
      <label class="security">
        <input type="checkbox" checked={flagOn('security', 'limit_payloads')} disabled={flagFixed('security', 'limit_payloads')} onchange={(e) => setFlag('limit_payloads', e.currentTarget.checked)} />
        <span>
          <strong>DNS Payload Delivery</strong>
          <span class="muted">Block answers carrying more data than everyday use needs (NULL records,
            or over 1 KB of TXT data), which malware uses to receive hidden commands and files over
            DNS. Websites and email are not affected.</span>
        </span>
      </label>
    </div>
    {#if mode('security') === 'default'}
      <label>Blocked TLDs <textarea rows="2" disabled value={D.blocked_tlds.map((t) => '.' + t).join('\n')}></textarea></label>
    {:else}
      {#if mode('security') === 'add'}{@render fromDefault(D.blocked_tlds.map((t) => '.' + t))}{/if}
      <label>
        Blocked TLDs{mode('security') === 'add' ? ' (This Group)' : ''}
        <textarea rows="2" bind:value={edit.blocked_tlds} placeholder=".zip, .mov"></textarea>
      </label>
    {/if}
    <p class="muted help">
      Blocks every domain under these top-level domains, one per line or
      separated by commas. Custom Allow still takes precedence over both the
      security categories and blocked TLDs. Each list-based category uses a
      maintained public list, downloaded and refreshed by the server every
      12 hours once a group uses it.
    </p>

    {@render sectionHead('privacy', 'Privacy')}
    <div class="security-list">
      {#each securityCategories.filter((c) => c.section === 'privacy' && !c.id.startsWith('native_')) as c (c.id)}
        <label class="security" title={c.feed?.url || ''}>
          <input type="checkbox" checked={isOn('privacy', 'blocked_security', c.id)} disabled={isFixed('privacy', 'blocked_security', c.id)} onchange={() => toggleSecurity(c.id)} />
          <span>
            <strong>{c.name}</strong>
            <span class="muted">{c.description}</span>
            {#if c.feed}<span class="muted feed">{feedSummary(c)}</span>{/if}
          </span>
        </label>
      {/each}
    </div>

    <div class="service-category">Native Tracking</div>
    <div class="services">
      {#each securityCategories.filter((c) => c.id.startsWith('native_')) as c (c.id)}
        {@const on = isOn('privacy', 'blocked_security', c.id)}
        {@const fixed = isFixed('privacy', 'blocked_security', c.id)}
        <label class="service" class:on class:fixed title={`${c.description}\n\n${feedSummary(c)}`}>
          <input type="checkbox" checked={on} disabled={fixed} onchange={() => toggleSecurity(c.id)} />{c.name.replace(/^Native Tracking: /, '')}
        </label>
      {/each}
    </div>
    <p class="muted help">
      Blocks the telemetry, usage analytics and system ads that devices,
      operating systems and apps send by themselves, using HaGeZi's
      maintained Native Tracker lists (hover a vendor for its list's
      status).
    </p>

    {@render sectionHead('services', 'Blocked Services')}
    {#each serviceCategories as category (category)}
      <div class="service-category">{category}</div>
      <div class="services">
        {#each services.filter((s) => s.category === category) as s (s.id)}
          {@const on = isOn('services', 'blocked_services', s.id)}
          {@const fixed = isFixed('services', 'blocked_services', s.id)}
          <label class="service" class:on class:fixed title={s.domains.join(', ')}>
            <input type="checkbox" checked={on} disabled={fixed} onchange={() => toggleService(s.id)} />{s.name}
          </label>
        {/each}
      </div>
    {/each}
    <p class="muted help">
      Blocks every domain the service uses, and their subdomains (hover a
      service to see them). Combine with a schedule to block, for example,
      games and social media at bedtime only. Custom Allow still takes
      precedence. Apps change their domains from time to time, so a blocked
      service may occasionally work partly until the list is updated.
    </p>

    {@render sectionHead('categories', 'Blocked Categories')}
    {#if categoryChoices.length}
      <div class="services">
        {#each categoryChoices as category (category)}
          {@const on = isOn('categories', 'blocked_categories', category)}
          {@const fixed = isFixed('categories', 'blocked_categories', category)}
          <label class="service" class:on class:fixed>
            <input type="checkbox" checked={on} disabled={fixed} onchange={() => toggleCategory(category)} />{titleCase(category)}
          </label>
        {/each}
      </div>
      <p class="muted help">
        Blocks domains the AI scanner has categorized as one of the ticked
        categories, and their subdomains. The AI only supplies the label:
        this rule applies in both Train and Enforce mode, and Custom Allow
        still takes precedence. Categories come from the loaded model, so
        changing the model can change the list.
        {#if !aiCategories.length}
          The AI scanner is off, so these ticked categories block nothing
          until it is turned back on.
        {/if}
      </p>
    {:else}
      <p class="muted help">
        No AI categories are available. Turn the AI scanner on under Settings
        → AI Scanner (or check its model) to categorize domains, then come
        back to block a category here.
      </p>
    {/if}

    {@render sectionHead('blocklists', 'Blocklists')}
    {#if groupLists.length || D.blocklists.length}
      <div class="lists">
        {#each groupLists as l (l.name)}
          <label class="checkbox">
            <input type="checkbox" checked={isOn('blocklists', 'blocklists', l.name)} disabled={isFixed('blocklists', 'blocklists', l.name)} onchange={() => toggleList(l.name)} />
            <span>{l.name}</span>
            <span class="muted small">{Number(l.domains || 0).toLocaleString()} domains{l.enabled ? '' : ' · Disabled'}</span>
          </label>
        {/each}
      </div>
      <p class="muted help">
        Blocks the domains on the ticked lists; Custom Allow still takes
        precedence. Lists set to Everyone already apply to every client.
      </p>
    {:else}
      <p class="muted help">
        No blocklists are set to apply to selected filtering groups. Under
        Filtering → Blocklists, add or edit a list and set <strong>Applies To</strong>
        to <strong>Selected Filtering Groups Only</strong>, then tick it here.
      </p>
    {/if}

    {@render sectionHead('ai', 'AI Threat Blocking')}
    {#each [['inherit', `Follow the AI Scanner setting (${aiGlobalMode === 'enforce' ? 'Enforce' : 'Train'})`], ['enforce', 'Always enforce - auto-block detected threats'], ['train', 'Record only - never auto-block']] as [value, label] (value)}
      <label class="checkbox">
        <input type="radio" name="ai-mode" checked={aiShown() === value} disabled={mode('ai') === 'default'} onchange={() => (edit.ai_mode = value)} />
        <span>{label}</span>
      </label>
    {/each}
    <p class="muted help">
      Auto-blocking covers detected threats only; Blocked Categories above
      are a rule of their own and apply in either mode.
    </p>

    {@render sectionHead('safe_search', 'Safe Search')}
    <label class="checkbox"><input type="checkbox" checked={ssDefault() ? D.safe_search : edit.safe_search} disabled={ssDefault()} onchange={(e) => (edit.safe_search = e.currentTarget.checked)} /><span>Force Safe Search on Google, Bing and DuckDuckGo</span></label>
    <label class="checkbox"><input type="checkbox" checked={ssDefault() ? D.youtube_restricted : edit.youtube_restricted} disabled={ssDefault()} onchange={(e) => (edit.youtube_restricted = e.currentTarget.checked)} /><span>Force YouTube Restricted Mode</span></label>
    <p class="muted help">
      Hides explicit results whatever the device or account settings say.
      The Safe Search switches under Filtering → Response Filters force it
      for every client on top of this, with no exceptions.
    </p>

    {@render sectionHead('rules', 'Custom Rules')}
    {#if mode('rules') === 'default'}
      <div class="grid2">
        <label>Allow <textarea rows="3" disabled value={[...D.allow, ...D.allow_regex.map((r) => '/' + r + '/')].join('\n')}></textarea></label>
        <label>Block <textarea rows="3" disabled value={[...D.block, ...D.block_regex.map((r) => '/' + r + '/')].join('\n')}></textarea></label>
      </div>
    {:else}
      {#if mode('rules') === 'add'}
        {@render fromDefault([...D.allow, ...D.allow_regex.map((r) => '/' + r + '/')].map((r) => 'allow ' + r).concat([...D.block, ...D.block_regex.map((r) => '/' + r + '/')].map((r) => 'block ' + r)))}
      {/if}
      <div class="grid2">
        <label>Allow <textarea rows="4" bind:value={edit.allow} placeholder={'school.example.com\n*.work.example'}></textarea></label>
        <label>Block <textarea rows="4" bind:value={edit.block} placeholder={'*.doubleclick.net\ngames.example'}></textarea></label>
      </div>
      <p class="muted help">One per line; <code>*.example.com</code> covers the subdomains. Allow beats block.</p>
      <div class="grid2">
        <label>Allow Regex (Optional) <textarea rows="2" bind:value={edit.allow_regex} placeholder={'^cdn\\d+\\.'}></textarea></label>
        <label>Block Regex (Optional) <textarea rows="2" bind:value={edit.block_regex} placeholder={'^ads?[0-9]*\\.'}></textarea></label>
      </div>
      <p class="muted help">
        Regular expressions matched against the full domain name, one per
        line, ignoring case. A pattern matches anywhere in the name unless
        anchored with <code>^</code> and <code>$</code>.
      </p>
    {/if}

    <div class="row actions">
      <button onclick={saveGroup} disabled={saving || !edit.name.trim()}>
        {saving ? 'Saving...' : edit.isDefault ? 'Save Default Settings' : edit.id ? 'Save Group' : 'Add Group'}
      </button>
      <button class="secondary" onclick={closeEdit} disabled={saving}>Cancel</button>
    </div>
  </Modal>
{/if}

<style>
  textarea { width: 100%; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  label { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: var(--muted); }
  .modal-title { margin-bottom: 12px; }
  .section-title {
    margin: 14px 0 8px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }
  .section-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .modes { display: inline-flex; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; text-transform: none; letter-spacing: 0; }
  .mode { background: transparent; color: var(--muted); border: 0; border-radius: 0; padding: 3px 10px; font-size: 0.78rem; font-weight: 500; }
  .mode + .mode { border-left: 1px solid var(--border); }
  .mode.on { background: var(--accent); color: #fff; }
  .inherit-note { margin: -4px 0 8px; }
  .from-default { font-size: 0.8rem; margin: 0 0 6px; }
  .service.fixed { opacity: 0.75; cursor: default; }
  .default-row td { border-top: 2px solid var(--border); }
  .inherits { max-width: 340px; }
  .checkbox { flex-direction: row; align-items: center; gap: 8px; margin-top: 10px; }
  .checkbox input { width: auto; }
  .checkbox span { color: var(--text); }
  .checkbox span.muted { color: var(--muted); }
  .lists { display: flex; flex-direction: column; gap: 2px; }
  .lists .checkbox { margin-top: 4px; }
  .actions { margin-top: 22px; padding-top: 14px; border-top: 1px solid var(--border); }
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
  .result { margin-top: 12px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .pill.group { border-color: var(--accent); color: var(--accent); }
  .ai-note { flex-basis: 100%; }
  .window { display: flex; align-items: flex-end; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
  .days { display: flex; gap: 4px; flex-wrap: wrap; }
  .day { flex-direction: row; align-items: center; gap: 0; padding: 5px 8px; border: 1px solid var(--border); border-radius: 6px; cursor: pointer; color: var(--muted); }
  .day.on { border-color: var(--accent); color: var(--accent); }
  .day input { position: absolute; opacity: 0; width: 1px; height: 1px; }
  .day:focus-within { outline: 2px solid var(--accent); outline-offset: 1px; }
  .time { width: 120px; }
  .security-list { display: grid; gap: 6px; margin-bottom: 10px; }
  .security { flex-direction: row; align-items: flex-start; gap: 10px; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; cursor: pointer; }
  .security:has(input:checked) { border-color: var(--danger); }
  .security input { margin-top: 3px; width: auto; flex-shrink: 0; }
  .security > span { display: flex; flex-direction: column; gap: 2px; font-size: 0.85rem; }
  .security .muted { font-size: 0.8rem; }
  .security .feed { font-style: italic; }
  .service-category { font-size: 0.78rem; color: var(--muted); margin: 8px 0 4px; }
  .services { display: flex; flex-wrap: wrap; gap: 6px; }
  .service { flex-direction: row; align-items: center; gap: 0; padding: 5px 10px; border: 1px solid var(--border); border-radius: 999px; cursor: pointer; color: var(--text); font-size: 0.82rem; }
  .service.on { border-color: var(--danger); color: var(--danger); }
  .service input { position: absolute; opacity: 0; width: 1px; height: 1px; }
  .service:focus-within { outline: 2px solid var(--accent); outline-offset: 1px; }
  @media (max-width: 640px) {
    .grid2 { grid-template-columns: 1fr; }
  }
</style>
