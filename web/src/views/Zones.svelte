<script>
  import Modal from '../Modal.svelte';
  import { onMount } from 'svelte';
  import IconButton from '../IconButton.svelte';
  import { api, formatApiError } from '../api.js';
  import { asShown } from '../shownItems.js';
  import { reverseZoneName } from '../reverseZone.js';
  import { formatDateTime } from '../datetime.svelte.js';
  import { duration } from '../aiLabels.js';
  import ColumnPicker from '../ColumnPicker.svelte';
  import { isHidden } from '../columns.svelte.js';
  import { saveText } from '../download.js';
  import { withNamedZone } from '../namedZones.js';
  import { changedFields, conflictOf, withChanges } from '../savedForms.js';

  const COLUMNS = [
    { key: 'name', label: 'Name', locked: true },
    { key: 'type', label: 'Type' },
    { key: 'details', label: 'Details' },
    { key: 'dnssec', label: 'DNSSEC' },
    { key: 'status', label: 'Status' },
    { key: 'last-modified', label: 'Last Modified' },
  ];
  const show = (key) => !isHidden('zones', key);

  let { onOpenRecords = () => {} } = $props();

  let zones = $state([]);
  // Server config: supplies the stub and forwarder zones and the default
  // primary nameserver.
  let config = $state(null);
  // Page-level messages: `error` in red, `notice` (success) in green. While a
  // dialog is open its own failures show inside it (`dialogError`), where
  // they can be seen.
  let error = $state(null);
  let notice = $state(null);
  // The signed zone whose DS records are shown (to publish at the parent).
  let dsZone = $state(null);
  let dialogError = $state(null);
  let showAdd = $state(false);
  let savingZone = $state(false);
  let zoneFileName = $state('');

  // In-progress SOA editor for an existing primary zone, or null when closed.
  let soaEdit = $state(null);
  let savingSoa = $state(false);

  let newZone = $state({
    name: '',
    zone_type: 'primary',
    primary_ns: '',
    admin_mailbox: '',
    serial: 1,
    refresh: 3600,
    retry: 600,
    expire: 86400,
    minimum: 3600,
    serial_date_scheme: false,
    import_text: null,
    mastersText: '',
    refresh_secs: 3600,
    nssText: '',
    upstreamsText: '',
    stubEnabled: true,
    sourcesText: '',
  });
  // The stub, forwarder or root zone being edited, as it was when it was
  // opened, or null when adding a zone.
  let editing = $state.raw(null);
  const editingName = $derived(editing?.name ?? null);

  // Stub and conditional-forwarder zones live in the server settings, not
  // the zone database, so they come from the config rather than /zones.
  const stubs = $derived(config?.authoritative?.stub_zones || []);
  const forwarders = $derived(config?.recursive?.conditional_zones || []);
  // The Secondary ROOT Zone (RFC 8806) is a resolver setting too, with its
  // transfer state from /local-root.
  const localRoot = $derived(config?.recursive?.local_root || null);
  const rootEnabled = $derived(!!localRoot?.enabled);
  let rootStatus = $state(null);
  const rowCount = $derived(zones.length + stubs.length + forwarders.length + (rootEnabled ? 1 : 0));
  const isSettingsZone = $derived(
    newZone.zone_type === 'stub' || newZone.zone_type === 'forwarder' || newZone.zone_type === 'root',
  );
  // Live preview when the Zone Name is a network such as 192.168.0.0/24.
  const reverse = $derived(reverseZoneName(newZone.name));

  async function loadConfig() {
    try {
      config = await api.config();
    } catch {
      // The zone list still works; stub/forwarder rows just stay hidden.
    }
  }

  async function loadRootStatus() {
    try {
      rootStatus = await api.localRoot();
    } catch {
      rootStatus = null;
    }
  }

  // Zone aliases (other names a zone is served under), by zone id.
  let aliases = $state({});

  async function loadZones() {
    error = null;
    try {
      zones = await api.zones();
      const list = await api.zoneAliases().catch(() => []);
      const byZone = {};
      for (const a of list) (byZone[a.zone_id] ||= []).push(a.name);
      aliases = byZone;
    } catch (e) {
      error = formatApiError(e);
    }
  }

  function resetZoneForm() {
    newZone = {
      name: '',
      zone_type: 'primary',
      primary_ns: '',
      admin_mailbox: '',
      serial: 1,
      refresh: 3600,
      retry: 600,
      expire: 86400,
      minimum: 3600,
      serial_date_scheme: false,
      import_text: null,
      mastersText: '',
      refresh_secs: 3600,
      nssText: '',
      upstreamsText: '',
      stubEnabled: true,
      sourcesText: '',
    };
    zoneFileName = '';
    editing = null;
  }

  function splitLines(text) {
    return (text || '')
      .split(/[\n,]+/)
      .map((value) => value.trim())
      .filter(Boolean);
  }

  function clearMessages() {
    notice = null;
    error = null;
    dialogError = null;
  }

  function openEditStub(stub) {
    clearMessages();
    resetZoneForm();
    editing = $state.snapshot(stub);
    newZone.zone_type = 'stub';
    newZone.name = stub.name;
    newZone.nssText = stub.nss.join('\n');
    newZone.refresh_secs = stub.refresh_secs;
    newZone.stubEnabled = stub.enabled;
    showAdd = true;
  }

  function openEditRoot() {
    clearMessages();
    resetZoneForm();
    editing = { name: '.', sources: [...(localRoot?.sources || [])] };
    newZone.zone_type = 'root';
    newZone.name = '.';
    newZone.sourcesText = editing.sources.join('\n');
    showAdd = true;
  }

  // The root zone has no name of its own to type.
  function chooseZoneType() {
    if (newZone.zone_type === 'root') newZone.name = '.';
    else if (newZone.name === '.') newZone.name = '';
  }

  async function refreshRoot() {
    clearMessages();
    try {
      await api.refreshLocalRoot();
      notice = 'Checking the root zone sources for a newer copy.';
      setTimeout(loadRootStatus, 2000);
    } catch (e) {
      error = formatApiError(e);
    }
  }

  function openEditForwarder(fwd) {
    clearMessages();
    resetZoneForm();
    editing = $state.snapshot(fwd);
    newZone.zone_type = 'forwarder';
    newZone.name = fwd.name;
    newZone.upstreamsText = fwd.upstreams.join('\n');
    showAdd = true;
  }

  // Save a stub or forwarder by replacing that whole list in the settings.
  function saveSettingsZone(name) {
    return api.changeSettings((fresh) => {
      config = fresh;
      return withSettingsZone(fresh, name);
    });
  }

  function withSettingsZone(fresh, name) {
    if (newZone.zone_type === 'root') {
      const root = fresh.recursive?.local_root;
      if (editing === null && root?.enabled) {
        throw new Error('A Secondary ROOT Zone already exists');
      }
      if (editing !== null && JSON.stringify(root?.sources || []) !== JSON.stringify(editing.sources)) {
        throw new Error('The sources were changed elsewhere since you opened this. Close it and open it again to see the change.');
      }
      return { recursive: { local_root: { enabled: true, sources: splitLines(newZone.sourcesText) } } };
    }
    if (newZone.zone_type === 'stub') {
      const zone = {
        name,
        nss: splitLines(newZone.nssText),
        refresh_secs: Number(newZone.refresh_secs) || 3600,
        enabled: newZone.stubEnabled,
      };
      const list = withNamedZone(fresh.authoritative?.stub_zones || [], zone, editing);
      if (!list) throw new Error(`A stub zone named ${name} already exists`);
      return { authoritative: { stub_zones: list } };
    }
    const zone = { name, upstreams: splitLines(newZone.upstreamsText) };
    const list = withNamedZone(fresh.recursive?.conditional_zones || [], zone, editing);
    if (!list) throw new Error(`A conditional forwarder for ${name} already exists`);
    return { recursive: { conditional_zones: list } };
  }

  async function removeSettingsZone(kind, name) {
    const message = {
      stub: `Delete stub zone ${name}?`,
      forwarder: `Delete conditional forwarder ${name}?`,
      root: 'Delete the Secondary ROOT Zone? Root queries go back to the root servers.',
    }[kind];
    if (!confirm(message)) return;
    clearMessages();
    try {
      await api.changeSettings(({ recursive, authoritative }) => {
        if (kind === 'root') {
          return { recursive: { local_root: { enabled: false, sources: recursive?.local_root?.sources || [] } } };
        }
        const others = (list) => (list || []).filter((z) => z.name !== name);
        return kind === 'stub'
          ? { authoritative: { stub_zones: others(authoritative?.stub_zones) } }
          : { recursive: { conditional_zones: others(recursive?.conditional_zones) } };
      });
      if (kind === 'root') rootStatus = null;
      notice = kind === 'root' ? 'Secondary ROOT Zone deleted.' : `Zone ${name} deleted.`;
      await loadConfig();
    } catch (e) {
      error = formatApiError(e);
    }
  }

  // SOA values a new zone gets when left alone (Settings, else this
  // server's host name and the first administrator's email).
  let zoneDefaults = $state(null);

  async function openAddZone() {
    clearMessages();
    resetZoneForm();
    showAdd = true;
    try {
      zoneDefaults = await api.zoneDefaults();
    } catch {
      zoneDefaults = null;
    }
    // Pre-fill, so the values the zone will get are visible and editable.
    if (!newZone.primary_ns) newZone.primary_ns = zoneDefaults?.primary_ns || '';
    if (!newZone.admin_mailbox) {
      newZone.admin_mailbox = zoneDefaults?.admin_email || zoneDefaults?.admin_mailbox || '';
    }
  }

  // jane\.doe.example.com. -> jane.doe@example.com when the split is clear
  // (mirrors the server's rname_to_email), else the SOA form unchanged.
  function mailboxForDisplay(rname) {
    const text = (rname || '').trim().replace(/\.$/, '');
    let local = '';
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (c === '\\' && i + 1 < text.length) local += text[++i];
      else if (c === '.') {
        const domain = text.slice(i + 1);
        return local && domain.includes('.') ? `${local}@${domain}` : rname;
      } else local += c;
    }
    return rname;
  }

  function closeAddZone() {
    if (!savingZone) showAdd = false;
  }

  // The zone's settings dialog. A secondary zone's SOA comes from its master,
  // so for those only the serving state can be changed here.
  function openSoa(zone) {
    clearMessages();
    const secondary = zone.zone_type === 'secondary';
    const settings = zoneSettings(zone, aliases[zone.id] || [], secondary);
    soaEdit = {
      zone,
      secondary,
      ...zoneForm(settings),
      base: settings,
      serial: zone.serial,
      serialShown: zone.serial,
      bumpSerial: true,
    };
  }

  const SOA_NAMES = ['primary_ns', 'admin_mailbox'];
  const SOA_NUMBERS = ['refresh', 'retry', 'expire', 'minimum'];

  // What the dialog changes in a zone. `base` holds this as the dialog was
  // filled in from it, to tell what was changed here from what was changed
  // elsewhere.
  function zoneSettings(zone, aliasNames, secondary) {
    const settings = { disabled: zone.enabled === false, aliases: aliasNames };
    if (secondary) return settings;
    return {
      ...settings,
      primary_ns: zone.primary_ns || '',
      admin_mailbox: mailboxForDisplay(zone.admin_mailbox || ''),
      ...Object.fromEntries(SOA_NUMBERS.map((f) => [f, zone[f]])),
    };
  }

  const zoneForm = ({ aliases: names, ...settings }) => ({ ...settings, aliasesText: names.join('\n') });

  // The same as typed in the dialog.
  function typedSettings(form) {
    const settings = { disabled: Boolean(form.disabled), aliases: splitLines(form.aliasesText) };
    if (form.secondary) return settings;
    return {
      ...settings,
      ...Object.fromEntries(SOA_NAMES.map((f) => [f, form[f].trim()])),
      ...Object.fromEntries(SOA_NUMBERS.map((f) => [f, Number(form[f]) || form[f]])),
    };
  }

  const zoneChanged = (form) => Object.keys(changedFields(form.base, typedSettings(form))).length > 0;

  function closeSoa() {
    if (!savingSoa) soaEdit = null;
  }

  // Save the zone's settings on top of what was changed elsewhere since the
  // dialog was opened. Its SOA, its state and its aliases have requests of
  // their own. Returns whether the zone was turned on or off.
  async function changeZone(form) {
    let soaSent = false;
    let statusChanged = false;
    await api.changeZone(form.zone.id, (now) => {
      const [was, mine] = [form.base, typedSettings(form)];
      const saved = zoneSettings(now, now.aliases.map((a) => a.name), form.secondary);
      const conflict = conflictOf(saved, was, mine);
      const next = withChanges(saved, was, mine);
      Object.assign(form, zoneForm(next), { base: saved });
      if (conflict) throw conflict;

      const { disabled, aliases: names, ...soa } = next;
      const changed = changedFields(saved, next);
      const steps = [];
      // Sent even when nothing in it changed: it also advances the serial.
      if (!form.secondary && (!soaSent || Object.keys(soa).some((f) => f in changed))) {
        const body = { ...soa, bump_serial: form.bumpSerial };
        // The serial moves by itself when a record changes, so only one that
        // was typed here is sent.
        if (!form.bumpSerial && Number(form.serial) !== form.serialShown) body.serial = Number(form.serial) || form.serial;
        steps.push({
          path: '/soa',
          body,
          done: (answer) => {
            soaSent = true;
            // As stored, which may be spelled differently.
            const stored = zoneSettings(answer, [], false);
            for (const f of Object.keys(soa)) form[f] = form.base[f] = stored[f];
            form.serial = form.serialShown = answer.serial;
          },
        });
      }
      if ('disabled' in changed) {
        steps.push({
          path: '/enabled',
          body: { enabled: !disabled },
          done: () => {
            statusChanged = true;
            form.base.disabled = disabled;
          },
        });
      }
      if ('aliases' in changed) steps.push({ path: '/aliases', body: { aliases: names } });
      return steps;
    });
    return statusChanged;
  }

  async function saveSoa() {
    if (!soaEdit) return;
    const form = soaEdit;
    savingSoa = true;
    dialogError = null;
    try {
      const statusChanged = await changeZone(form);
      const { disabled } = form;
      soaEdit = null;
      if (form.secondary && !statusChanged) {
        notice = `Settings for ${form.zone.name} saved and applied live.`;
      } else if (form.secondary) {
        notice = disabled
          ? `${form.zone.name} disabled and is no longer being served.`
          : `${form.zone.name} enabled and is now being served.`;
      } else {
        const status = statusChanged
          ? disabled
            ? ' The zone is disabled and no longer served.'
            : ' The zone is served again.'
          : '';
        notice = `Settings for ${form.zone.name} saved and applied live.${status}`;
      }
      await loadZones();
    } catch (e) {
      dialogError = formatApiError(e);
      await loadZones(); // for when it is opened again
    } finally {
      savingSoa = false;
    }
  }

  async function chooseZoneFile(event) {
    const file = event.currentTarget.files?.[0];
    if (!file) return;
    zoneFileName = file.name;
    // Pre-filled defaults would override the file's own SOA; clear any the
    // user has not changed.
    if (newZone.primary_ns === (zoneDefaults?.primary_ns || '')) newZone.primary_ns = '';
    if ([zoneDefaults?.admin_email, zoneDefaults?.admin_mailbox].includes(newZone.admin_mailbox)) newZone.admin_mailbox = '';
    try {
      newZone.import_text = await file.text();
    } catch (e) {
      newZone.import_text = null;
      dialogError = `Could not read ${file.name}: ${e.message || e}`;
    }
  }

  async function createZone() {
    dialogError = null;
    if (reverse?.error) {
      dialogError = reverse.error;
      return;
    }
    const name = reverse?.name || newZone.name.trim();
    if (!name) {
      dialogError = 'Enter a zone name.';
      return;
    }
    if (isSettingsZone) {
      if (newZone.zone_type === 'stub' && newZone.stubEnabled && splitLines(newZone.nssText).length === 0) {
        dialogError = 'Add at least one nameserver for the stub zone.';
        return;
      }
      if (newZone.zone_type === 'forwarder' && splitLines(newZone.upstreamsText).length === 0) {
        dialogError = 'Add at least one upstream server for the forwarder.';
        return;
      }
      savingZone = true;
      const newZoneWasRoot = newZone.zone_type === 'root';
      try {
        const wasEditing = editing !== null;
        await saveSettingsZone(name);
        showAdd = false;
        resetZoneForm();
        notice = wasEditing ? `Zone ${name} updated and applied live.` : `Zone ${name} created and applied live.`;
        await loadConfig();
        if (newZoneWasRoot && !wasEditing) {
          notice = 'Secondary ROOT Zone added. The root zone is being transferred and verified.';
          await loadRootStatus();
        }
      } catch (e) {
        dialogError = formatApiError(e);
      } finally {
        savingZone = false;
      }
      return;
    }
    const masters = newZone.mastersText
      .split(/[\n,]+/)
      .map((value) => value.trim())
      .filter(Boolean);
    if (newZone.zone_type === 'secondary' && masters.length === 0) {
      dialogError = 'Add at least one master server for a secondary zone.';
      return;
    }
    savingZone = true;
    const createdType = newZone.zone_type;
    try {
      await api.createZone({
        name,
        zone_type: newZone.zone_type,
        primary_ns: newZone.primary_ns.trim() || null,
        admin_mailbox: newZone.admin_mailbox.trim() || null,
        serial: newZone.serial_date_scheme ? null : Number(newZone.serial) || 1,
        refresh: Number(newZone.refresh) || 3600,
        retry: Number(newZone.retry) || 600,
        expire: Number(newZone.expire) || 86400,
        minimum: Number(newZone.minimum) || 3600,
        serial_date_scheme: newZone.serial_date_scheme,
        import_text: newZone.import_text,
        masters,
        refresh_secs: Number(newZone.refresh_secs) || 3600,
      });
      showAdd = false;
      resetZoneForm();
      notice =
        createdType === 'secondary'
          ? `Zone ${name} created. Its records are being transferred from the master.`
          : `Zone ${name} created. Add its records on the Records tab.`;
      await loadZones();
    } catch (e) {
      dialogError = formatApiError(e);
    } finally {
      savingZone = false;
    }
  }

  async function removeZone(zone) {
    if (!confirm(`Delete zone ${zone.name} and all its records? Export it first if you may need it again.`)) return;
    clearMessages();
    try {
      const names = (list) => [...list].sort();
      const check = asShown('zone', { ...zone, aliases: names(aliases[zone.id] || []) });
      await api.deleteZone(zone.id, (now) => {
        check({ ...now, aliases: names(now.aliases.map((a) => a.name)) });
        // Every record change advances the serial; a copy's follows its primary.
        if (zone.zone_type === 'primary' && now.serial !== zone.serial) {
          throw new Error(`Records of ${zone.name} were changed elsewhere in the meantime. `
            + 'Nothing was deleted: look at them, then delete the zone again to go ahead.');
        }
      });
      notice = `Zone ${zone.name} deleted.`;
      await loadZones();
    } catch (e) {
      await loadZones();
      error = formatApiError(e);
    }
  }

  // Signing goes by how the zone is shown to be signed.
  const signedAs = ({ dnssec, nsec3 }) => asShown('zone', { dnssec, nsec3 });

  async function toggleSign(zone) {
    // Unsigning while the parent zone still publishes a DS record makes the
    // zone fail validation everywhere, so say so before doing it.
    if (
      zone.dnssec &&
      !confirm(
        `Stop signing ${zone.name}? If the parent zone has a DS record for it, remove that first, or validating resolvers will treat the zone as bogus.`,
      )
    ) {
      return;
    }
    clearMessages();
    try {
      if (zone.dnssec) {
        await api.unsignZone(zone.id, signedAs(zone));
        notice = `${zone.name} is no longer signed.`;
      } else {
        await api.signZone(zone.id, signedAs(zone));
        notice = `${zone.name} is now signed. Publish its DS record at the parent zone to complete the chain of trust.`;
      }
      await loadZones();
      dsZone = zone.dnssec ? null : zones.find((z) => z.id === zone.id && z.ds?.length) || null;
    } catch (e) {
      await loadZones();
      error = formatApiError(e);
    }
  }

  // Switch a signed zone between NSEC and NSEC3 proofs of non-existence.
  async function toggleNsec3(zone) {
    clearMessages();
    try {
      await api.signZone(zone.id, signedAs(zone), { nsec3: !zone.nsec3 });
      notice = zone.nsec3
        ? `${zone.name} now proves missing names with NSEC.`
        : `${zone.name} now proves missing names with NSEC3 (hashed names, so the zone cannot be listed by walking it).`;
      await loadZones();
    } catch (e) {
      await loadZones();
      error = formatApiError(e);
    }
  }

  // Download the zone as a BIND-style zone file (a full backup that imports
  // back through Add Zone).
  async function exportZone(zone) {
    clearMessages();
    try {
      const text = await api.exportZone(zone.id);
      saveText(text, 'text/plain', `${zone.name}.zone`);
    } catch (e) {
      error = formatApiError(e);
    }
  }

  // DNS Server Domain (Zones -> Settings) pre-fills and
  // placeholders the SOA Primary Nameserver for new zones.
  let dnsServerDomain = $derived(zoneDefaults?.primary_ns || config?.authoritative?.default_primary_ns || '');

  onMount(() => {
    loadZones();
    loadConfig();
    loadRootStatus();
  });

  // While the root zone is being fetched, check on it every few seconds.
  $effect(() => {
    if (!rootEnabled || rootStatus?.serving || rootStatus?.last_error) return;
    const timer = setInterval(loadRootStatus, 3000);
    return () => clearInterval(timer);
  });

  function formatTime(value) {
    return value ? formatDateTime(value) : '-';
  }

  // "3600" -> "1 Hour", shown beside the seconds fields.
  function hint(secs) {
    const n = Number(secs);
    return Number.isInteger(n) && n > 0 ? duration(n) : '';
  }
</script>

{#if notice}
  <div class="card notice ok">{notice}</div>
{/if}
{#if error}
  <div class="card notice error">{error}</div>
{/if}

<div class="card">
  <div class="spread" style="margin-bottom: 10px">
    <h3 style="margin: 0">Zones ({rowCount})</h3>
    <div class="row" style="gap: 8px">
      <ColumnPicker table="zones" columns={COLUMNS} />
      <button onclick={openAddZone}>Add Zone</button>
    </div>
  </div>
  <div class="table-wrap">
    <table class="stacked-rows">
      <thead>
        <tr>
          <th>Name</th>
          {#if show('type')}<th>Type</th>{/if}
          {#if show('details')}<th>Details</th>{/if}
          {#if show('dnssec')}<th>DNSSEC</th>{/if}
          {#if show('status')}<th>Status</th>{/if}
          {#if show('last-modified')}<th>Last Modified</th>{/if}
          <th class="num">Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each zones as zone (zone.id)}
          <tr class:disabled={!zone.enabled}>
            <td><span class="stack-label">Name</span><code>{zone.name}</code></td>
            {#if show('type')}<td><span class="stack-label">Type</span><span class="pill">{zone.zone_type === 'secondary' ? 'Secondary' : 'Primary'}</span></td>{/if}
            {#if show('details')}
              <td class="muted"><span class="stack-label">Details</span><span class="stack-value">
                Serial {zone.serial}{#if zone.zone_type === 'secondary' && zone.masters?.length}{` · from ${zone.masters.join(', ')}`}{/if}{#if zone.catalog}{` · catalog ${zone.catalog}`}{/if}{#if aliases[zone.id]?.length}{` · also ${aliases[zone.id].join(', ')}`}{/if}
              </span></td>
            {/if}
            {#if show('dnssec')}<td><span class="stack-label">DNSSEC</span><span class:pill={true} class:ok={zone.dnssec}>{zone.dnssec ? (zone.nsec3 ? 'Signed · NSEC3' : 'Signed · NSEC') : 'Unsigned'}</span></td>{/if}
            {#if show('status')}<td><span class="stack-label">Status</span><span class:pill={true} class:ok={zone.enabled} title={zone.enabled ? 'Serving this zone' : 'Not served until enabled'}>{zone.enabled ? 'Enabled' : 'Disabled'}</span></td>{/if}
            {#if show('last-modified')}<td class="muted nowrap" title={zone.last_modified_at || zone.created_at}><span class="stack-label">Last Modified</span>{formatTime(zone.last_modified_at || zone.created_at)}</td>{/if}
            <td class="num actions-cell">
              <div class="row" style="gap: 6px; justify-content: flex-end">
                <IconButton icon="edit" label="Edit the zone's settings: serving state, and its SOA (nameserver, contact, timers)" onclick={() => openSoa(zone)} />
                <IconButton icon="records" label="Records" onclick={() => onOpenRecords(zone.id)} />
                {#if zone.zone_type !== 'secondary'}
                  <IconButton icon={zone.dnssec ? 'unsign' : 'sign'} label={zone.dnssec ? 'Unsign: stop DNSSEC signing' : 'Sign the zone with DNSSEC'} onclick={() => toggleSign(zone)} />
                  {#if zone.dnssec && zone.ds?.length}
                    <IconButton icon="key" label="DS record to publish at the parent zone (your registrar)" onclick={() => (dsZone = zone)} />
                  {/if}
                  {#if zone.dnssec}
                    <IconButton icon="hash" label={zone.nsec3 ? 'Use NSEC: prove missing names with NSEC' : 'Use NSEC3: prove missing names with NSEC3, which keeps the zone from being listed by walking it'} onclick={() => toggleNsec3(zone)} />
                  {/if}
                {/if}
                <IconButton icon="download" label="Export: download as a zone file" onclick={() => exportZone(zone)} />
                {#if !zone.catalog}
                  <IconButton icon="delete" variant="danger" label="Delete {zone.name}" onclick={() => removeZone(zone)} />
                {/if}
              </div>
            </td>
          </tr>
        {/each}
        {#each stubs as stub (stub.name)}
          <tr class:disabled={!stub.enabled}>
            <td><span class="stack-label">Name</span><code>{stub.name}</code></td>
            {#if show('type')}<td><span class="stack-label">Type</span><span class="pill">Stub</span></td>{/if}
            {#if show('details')}<td class="muted"><span class="stack-label">Details</span>NS {stub.nss.join(', ') || '-'}</td>{/if}
            {#if show('dnssec')}<td class="muted"><span class="stack-label">DNSSEC</span>-</td>{/if}
            {#if show('status')}<td><span class="stack-label">Status</span><span class:pill={true} class:ok={stub.enabled}>{stub.enabled ? 'Enabled' : 'Disabled'}</span></td>{/if}
            {#if show('last-modified')}<td class="muted"><span class="stack-label">Last Modified</span>-</td>{/if}
            <td class="num actions-cell">
              <div class="row" style="gap: 6px; justify-content: flex-end">
                <IconButton icon="edit" label="Edit" onclick={() => openEditStub(stub)} />
                <IconButton icon="delete" variant="danger" label="Delete {stub.name}" onclick={() => removeSettingsZone('stub', stub.name)} />
              </div>
            </td>
          </tr>
        {/each}
        {#if rootEnabled}
          <tr>
            <td><span class="stack-label">Name</span><code>.</code></td>
            {#if show('type')}<td><span class="pill" style="white-space: nowrap">Secondary ROOT</span></td>{/if}
            {#if show('details')}
            <td class="muted"><span class="stack-label">Details</span><span class="stack-value">
              {#if rootStatus?.serving}
                <span title={`Last checked ${formatTime(rootStatus.last_checked)} · from ${rootStatus.source}`}>
                  Serial {rootStatus.serial} · {rootStatus.tlds} TLDs
                </span>
              {:else if rootStatus?.last_error}
                <span style="color: var(--danger)">Not in Use: {rootStatus.last_error}</span>
              {:else}
                Transferring and Verifying the Root Zone...
              {/if}
            </span></td>
            {/if}
            {#if show('dnssec')}
              <td><span class="stack-label">DNSSEC</span>
                {#if rootStatus?.serving}
                  <span class="pill ok" title="ZONEMD digest and DNSSEC signatures verified">Verified</span>
                {:else}
                  <span class="muted">-</span>
                {/if}
              </td>
            {/if}
            {#if show('status')}<td><span class="stack-label">Status</span><span class="pill ok" title="Configured and in use">Enabled</span></td>{/if}
            {#if show('last-modified')}<td class="muted"><span class="stack-label">Last Modified</span>-</td>{/if}
            <td class="num actions-cell">
              <div class="row" style="gap: 6px; justify-content: flex-end">
                <IconButton icon="refresh" label="Refresh: transfer and verify the root zone now" onclick={refreshRoot} />
                <IconButton icon="edit" label="Edit" onclick={openEditRoot} />
                <IconButton icon="delete" variant="danger" label="Delete the Secondary ROOT Zone" onclick={() => removeSettingsZone('root', '.')} />
              </div>
            </td>
          </tr>
        {/if}
        {#each forwarders as fwd (fwd.name)}
          <tr>
            <td><span class="stack-label">Name</span><code>{fwd.name}</code></td>
            {#if show('type')}<td><span class="stack-label">Type</span><span class="pill">Forwarder</span></td>{/if}
            {#if show('details')}<td class="muted"><span class="stack-label">Details</span>→ {fwd.upstreams.join(', ')}</td>{/if}
            {#if show('dnssec')}<td class="muted"><span class="stack-label">DNSSEC</span>-</td>{/if}
            {#if show('status')}<td><span class="stack-label">Status</span><span class="pill ok" title="Configured and in use">Enabled</span></td>{/if}
            {#if show('last-modified')}<td class="muted"><span class="stack-label">Last Modified</span>-</td>{/if}
            <td class="num actions-cell">
              <div class="row" style="gap: 6px; justify-content: flex-end">
                <IconButton icon="edit" label="Edit" onclick={() => openEditForwarder(fwd)} />
                <IconButton icon="delete" variant="danger" label="Delete {fwd.name}" onclick={() => removeSettingsZone('forwarder', fwd.name)} />
              </div>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if dsZone}
    <div class="card" style="margin-top: 12px">
      <div class="spread">
        <h3 style="margin: 0">DS for {dsZone.name}</h3>
        <button class="secondary" onclick={() => (dsZone = null)}>Close</button>
      </div>
      <p class="muted">
        Publish this at the parent zone (usually through your registrar) to
        complete the chain of trust. During a key rollover there are two:
        publish both, and remove the old one once its key is retired.
      </p>
      <pre style="white-space: pre-wrap; word-break: break-all">{dsZone.ds.join('\n')}</pre>
    </div>
  {/if}
  {#if rowCount === 0}
    <p class="muted">
      No zones yet. Add a primary zone to serve your own records, or a
      secondary, stub or forwarder zone for names hosted elsewhere.
    </p>
  {/if}
</div>

{#if showAdd}
  <Modal labelledBy="add-zone-title" width={760} onDismiss={() => closeAddZone()}>
    <div class="spread modal-title">
      <h3 id="add-zone-title" style="margin: 0">{editingName ? `Edit Zone - ${editingName}` : 'Add Zone'}</h3>
      <button class="secondary" style="padding: 2px 10px" onclick={closeAddZone} aria-label="Close">✕</button>
    </div>
    {#if dialogError}<p class="dialog-error">{dialogError}</p>{/if}

    <div class="grid2">
      <label>Zone Name <input placeholder="example.com or 192.168.0.0/24" bind:value={newZone.name} disabled={newZone.zone_type === 'root'} /></label>
      <label>Zone Type
        <select bind:value={newZone.zone_type} onchange={chooseZoneType} disabled={editingName !== null}>
          <option value="primary">Primary Zone</option>
          <option value="secondary">Secondary Zone</option>
          <option value="stub">Stub Zone</option>
          <option value="forwarder">Conditional Forwarder Zone</option>
          <option value="root" disabled={rootEnabled && editingName === null}>Secondary ROOT Zone</option>
        </select>
      </label>
    </div>
    {#if reverse?.name}
      <p class="muted help">Creates the reverse zone <code>{reverse.name}</code>.</p>
    {:else if reverse?.error}
      <p class="help" style="color: var(--danger)">{reverse.error}</p>
    {/if}

    {#if newZone.zone_type === 'stub'}
      <div class="section-title">Stub Nameservers</div>
      <label>Nameservers <textarea rows="3" placeholder={'192.0.2.53\nns1.branch.example.com'} bind:value={newZone.nssText}></textarea></label>
      <div class="grid2">
        <label>Refresh Interval (Seconds) <span class="hint">{hint(newZone.refresh_secs)}</span><input type="number" min="60" bind:value={newZone.refresh_secs} /></label>
        <label class="checkbox"><input type="checkbox" bind:checked={newZone.stubEnabled} /><span>Enabled</span></label>
      </div>
      <p class="muted help">
        Queries for this zone go straight to its own nameservers instead of the
        upstreams. Use IPs, IP:port, or hostnames (resolved when the zone is
        applied). One per line.
      </p>
    {:else if newZone.zone_type === 'root'}
      <div class="section-title">Root Zone Sources</div>
      <label>Transfer Servers <textarea rows="3" placeholder={'Leave empty for the IANA defaults\n(ICANN transfer servers and root servers b, c, d, f, g, k)'} bind:value={newZone.sourcesText}></textarea></label>
      <p class="muted help">
        Keeps a local copy of the root zone (RFC 8806), transferred over AXFR
        and accepted only when its ZONEMD digest and DNSSEC signatures verify
        against the root trust anchor. In recursive mode root queries are
        answered from it; in forwarding mode names under top-level domains
        that do not exist are answered NXDOMAIN without asking the upstreams
        (use a conditional forwarder for private TLDs such as
        <code>.lan</code>). Refreshed on the zone's own schedule; a copy
        that cannot be refreshed for a week stops being used. Use IP,
        IP:port or [IPv6]:port, one per line.
      </p>
    {:else if newZone.zone_type === 'forwarder'}
      <div class="section-title">Forwarder Upstreams</div>
      <label>Upstream Servers <textarea rows="3" placeholder={'10.0.0.53\ntls://10.0.0.53:853@dns.corp.example'} bind:value={newZone.upstreamsText}></textarea></label>
      <p class="muted help">
        Queries for this zone and its subdomains are resolved through these
        servers instead of the default upstreams. Accepts the same forms as
        Settings → Resolver. One per line.
      </p>
    {:else}
    <div class="section-title">SOA Settings</div>
    <div class="grid2">
      <label>Primary Nameserver <input placeholder={dnsServerDomain || 'ns1.example.com.'} bind:value={newZone.primary_ns} /></label>
      <label>Administrator Email <input placeholder={`admin@${newZone.name.trim().replace(/\.$/, '') || 'example.com'}`} bind:value={newZone.admin_mailbox} /></label>
      <label>Serial <input type="number" min="1" bind:value={newZone.serial} disabled={newZone.serial_date_scheme} /></label>
      <label class="checkbox"><input type="checkbox" bind:checked={newZone.serial_date_scheme} /><span>Date-Based Serial (YYYYMMDDnn)</span></label>
      <label>Refresh (Seconds) <span class="hint">{hint(newZone.refresh)}</span><input type="number" min="1" bind:value={newZone.refresh} /></label>
      <label>Retry (Seconds) <span class="hint">{hint(newZone.retry)}</span><input type="number" min="1" bind:value={newZone.retry} /></label>
      <label>Expire (Seconds) <span class="hint">{hint(newZone.expire)}</span><input type="number" min="1" bind:value={newZone.expire} /></label>
      <label>Minimum TTL (Seconds) <span class="hint">{hint(newZone.minimum)}</span><input type="number" min="1" bind:value={newZone.minimum} /></label>
    </div>
    <p class="muted help">
      Pre-filled from the Settings tab, or when those are
      empty, this server's name and the first administrator's email. The
      timers tell secondary servers how often to check for changes; the
      defaults suit most zones.
    </p>

    {#if newZone.zone_type === 'secondary'}
      <div class="section-title">Secondary Masters</div>
      <label>Master Servers <textarea rows="3" placeholder="192.0.2.10&#10;192.0.2.11:5353" bind:value={newZone.mastersText}></textarea></label>
      <label>Refresh Interval (Seconds) <span class="hint">{hint(newZone.refresh_secs)}</span><input type="number" min="1" bind:value={newZone.refresh_secs} /></label>
      <p class="muted help">The first reachable master is used for AXFR/IXFR. Secondary records are read-only and refresh automatically.</p>
    {:else}
      <div class="section-title">Import (Optional)</div>
      <label>Import Zone File
        <input type="file" accept=".zone,.db,.txt,text/plain" onchange={chooseZoneFile} />
      </label>
      {#if zoneFileName}
        <p class="muted help">Selected: {zoneFileName}. SOA values found in the file will be used unless you override them above.</p>
      {:else}
        <p class="muted help">A BIND-style zone file, such as one downloaded with Export. Leave empty to start with an empty zone.</p>
      {/if}
    {/if}
    {/if}

    <div class="row actions">
      <button onclick={createZone} disabled={savingZone || !newZone.name.trim()}>
        {savingZone ? 'Saving...' : editingName ? 'Save Zone' : 'Create Zone'}
      </button>
      <button class="secondary" onclick={closeAddZone} disabled={savingZone}>Cancel</button>
    </div>
  </Modal>
{/if}

{#if soaEdit}
  <Modal labelledBy="edit-soa-title" width={760} onDismiss={() => closeSoa()}>
    <div class="spread modal-title">
      <h3 id="edit-soa-title" style="margin: 0">Edit Zone - {soaEdit.zone.name}</h3>
      <button class="secondary" style="padding: 2px 10px" onclick={closeSoa} aria-label="Close">✕</button>
    </div>
    {#if dialogError}<p class="dialog-error">{dialogError}</p>{/if}

    <label class="checkbox plain">
      <input type="checkbox" bind:checked={soaEdit.disabled} />
      <span>Disabled (Keep for Later)</span>
    </label>
    <p class="muted help">
      A disabled zone keeps its records but is not answered until it is
      enabled again.
    </p>

    {#if soaEdit.secondary}
      <p class="muted help">
        This is a secondary zone: its SOA record comes from the master, so
        only its serving state can be changed here.
      </p>
    {:else}
      <div class="section-title">SOA Parameters</div>
      <div class="grid2">
        <label>Primary Nameserver <input placeholder={dnsServerDomain || 'ns1.example.com.'} bind:value={soaEdit.primary_ns} /></label>
        <label>Administrator Email <input placeholder="hostmaster@example.com" bind:value={soaEdit.admin_mailbox} /></label>
        <label>Serial <input type="number" min="1" bind:value={soaEdit.serial} disabled={soaEdit.bumpSerial} /></label>
        <label class="checkbox"><input type="checkbox" bind:checked={soaEdit.bumpSerial} /><span>Increment Serial on Save</span></label>
        <label>Refresh (Seconds) <span class="hint">{hint(soaEdit.refresh)}</span><input type="number" min="1" bind:value={soaEdit.refresh} /></label>
        <label>Retry (Seconds) <span class="hint">{hint(soaEdit.retry)}</span><input type="number" min="1" bind:value={soaEdit.retry} /></label>
        <label>Expire (Seconds) <span class="hint">{hint(soaEdit.expire)}</span><input type="number" min="1" bind:value={soaEdit.expire} /></label>
        <label>Minimum TTL (Seconds) <span class="hint">{hint(soaEdit.minimum)}</span><input type="number" min="1" bind:value={soaEdit.minimum} /></label>
      </div>
      {#if soaEdit.bumpSerial}
        <p class="muted help">The serial is incremented automatically so downstream secondaries and transfers pick up the change.</p>
      {:else}
        <p class="muted help">Serial is set exactly to the value above. Prefer automatic increments unless you know the zone's history.</p>
      {/if}
    {/if}

    {#if !soaEdit.zone.name.endsWith('.arpa')}
      <div class="section-title">Aliases</div>
      <label>Also Serve This Zone As <textarea rows="2" placeholder={'example.net\nexample.org'} bind:value={soaEdit.aliasesText} spellcheck="false"></textarea></label>
      <p class="muted help">
        One domain per line. Every name in an alias answers with this zone's
        records (<code>www.example.net</code> like <code>www.{soaEdit.zone.name}</code>),
        with the record data as it is. Aliases are served unsigned, are not
        transferred to secondaries, and cannot be a zone hosted here.
      </p>
    {/if}

    <div class="row actions">
      <button
        onclick={saveSoa}
        disabled={savingSoa || (soaEdit.secondary && !zoneChanged(soaEdit))}
      >{savingSoa ? 'Saving...' : 'Save Zone'}</button>
      <button class="secondary" onclick={closeSoa} disabled={savingSoa}>Cancel</button>
    </div>
  </Modal>
{/if}

<style>
  .notice { margin-bottom: 14px; }
  .notice.ok { border-color: var(--ok); }
  .nowrap { white-space: nowrap; }
  .notice.error { border-color: var(--danger); color: var(--danger); }
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
  /* The friendly duration beside a seconds field, e.g. "1 Hour". */
  .hint { position: absolute; right: 0; top: 0; font-size: 0.75rem; }
  label:has(.hint) { position: relative; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  label { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: var(--muted); }
  .modal-title { margin-bottom: 12px; }
  /* Matches the Users dialog section headings. */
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
  .checkbox { flex-direction: row; align-items: center; gap: 8px; padding-top: 22px; }
  /* A checkbox that stands on its own rather than inside the grid. */
  .checkbox.plain { padding-top: 4px; margin-bottom: 4px; }
  .checkbox input { width: auto; }
  .checkbox span { color: var(--text); }
  .actions { margin-top: 22px; padding-top: 14px; border-top: 1px solid var(--border); }
  @media (max-width: 640px) {
    .grid2 { grid-template-columns: 1fr; }
  }
</style>
