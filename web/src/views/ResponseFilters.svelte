<script>
  import { onMount } from 'svelte';
  import { api, formatApiError } from '../api.js';
  import { conflictOf, withChanges } from '../savedForms.js';

  let loaded = $state(false);
  let cnameInspection = $state(true);
  let cnameBusy = $state(false);
  let safeSearch = $state(false);
  let youtubeRestricted = $state(false);
  let safeBusy = $state(false);
  let blockPage = $state({ enabled: false, ipv4: '', ipv6: '', listen: '0.0.0.0', port: 80, message: '' });
  let blockPageBusy = $state(false);
  let safeBrowsingKey = $state('');
  let safeBrowsingBusy = $state(false);
  let filterAaaa = $state(false);
  let filterAaaaExcept = $state('');
  let busy = $state(false);
  let error = $state(null);
  let notice = $state(null);

  const REDACTED = '[redacted]'; // what a stored key reads back as

  // The sections with a Save of their own: how each is read from the settings
  // and shown in the form.
  const SECTIONS = {
    cname: {
      read: ({ policy }) => ({ cname_inspection: policy?.cname_inspection !== false }),
      show: (v) => { cnameInspection = v.cname_inspection; },
    },
    safeBrowsing: {
      // With its version, which tells that a stored key was replaced.
      read: ({ policy, secret_versions: versions }) => ({
        safe_browsing_key: policy?.safe_browsing_key
          ? REDACTED + (versions?.['policy.safe_browsing_key'] || '')
          : '',
      }),
      show: ({ safe_browsing_key: key }) => { safeBrowsingKey = withoutVersion(key); },
    },
    safeSearch: {
      read: ({ policy }) => ({
        safe_search: !!policy?.safe_search,
        youtube_restricted: !!policy?.youtube_restricted,
      }),
      show: (v) => {
        safeSearch = v.safe_search;
        youtubeRestricted = v.youtube_restricted;
      },
    },
    blockPage: {
      read: ({ block_page: page }) => ({
        enabled: !!page?.enabled,
        ipv4: page?.ipv4 || '',
        ipv6: page?.ipv6 || '',
        listen: page?.listen || '0.0.0.0',
        port: page?.port || 80,
        message: page?.message || '',
      }),
      show: (v) => { blockPage = { ...v }; },
    },
    filterAaaa: {
      read: ({ policy }) => ({
        filter_aaaa: !!policy?.filter_aaaa,
        filter_aaaa_except: policy?.filter_aaaa_except || [],
      }),
      show: (v) => {
        filterAaaa = v.filter_aaaa;
        filterAaaaExcept = v.filter_aaaa_except.join('\n');
      },
    },
  };
  const withoutVersion = (key) => (key.startsWith(REDACTED) ? REDACTED : key);
  const shown = {}; // each section as last read from the settings

  function show(name, cfg) {
    shown[name] = SECTIONS[name].read(cfg);
    SECTIONS[name].show(shown[name]);
  }

  // Save what `form` changed in a section, keeping what was changed
  // elsewhere since it was read.
  async function saveSection(name, form, body) {
    let mine = form;
    await api.changeSettings((config) => {
      const saved = SECTIONS[name].read(config);
      const conflict = conflictOf(saved, shown[name], mine);
      mine = withChanges(saved, shown[name], mine);
      shown[name] = saved;
      SECTIONS[name].show(mine);
      if (conflict) throw conflict;
      return body(mine);
    });
    show(name, await api.config());
    return mine;
  }

  async function load() {
    error = null;
    try {
      const cfg = await api.config();
      for (const name of Object.keys(SECTIONS)) show(name, cfg);
      loaded = true;
    } catch (e) {
      error = formatApiError(e);
    }
  }

  // Split a textarea into a trimmed list on newlines or commas.
  function parseList(text) {
    return (text || '')
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function saveCnameInspection() {
    cnameBusy = true;
    error = null;
    notice = null;
    try {
      const saved = await saveSection('cname', { cname_inspection: cnameInspection }, (policy) => ({ policy }));
      notice = `CNAME inspection ${saved.cname_inspection ? 'on' : 'off'}.`;
    } catch (e) {
      error = formatApiError(e);
    } finally {
      cnameBusy = false;
    }
  }

  async function saveSafeSearch() {
    safeBusy = true;
    error = null;
    notice = null;
    try {
      await saveSection(
        'safeSearch',
        { safe_search: safeSearch, youtube_restricted: youtubeRestricted },
        (policy) => ({ policy }),
      );
      notice = 'Safe Search settings saved.';
    } catch (e) {
      error = formatApiError(e);
    } finally {
      safeBusy = false;
    }
  }

  async function saveBlockPage() {
    blockPageBusy = true;
    error = null;
    notice = null;
    try {
      const page = await saveSection('blockPage', {
        enabled: blockPage.enabled,
        ipv4: blockPage.ipv4.trim(),
        ipv6: blockPage.ipv6.trim(),
        listen: blockPage.listen.trim() || '0.0.0.0',
        port: Number(blockPage.port) || 80,
        message: blockPage.message,
      }, (block_page) => ({ block_page }));
      notice = `Block page ${page.enabled ? 'on' : 'off'}.`;
    } catch (e) {
      error = formatApiError(e);
    } finally {
      blockPageBusy = false;
    }
  }

  async function saveSafeBrowsing() {
    safeBrowsingBusy = true;
    error = null;
    notice = null;
    try {
      const typed = safeBrowsingKey.trim();
      const saved = await saveSection(
        'safeBrowsing',
        { safe_browsing_key: typed === REDACTED ? shown.safeBrowsing.safe_browsing_key : typed },
        ({ safe_browsing_key: key }) => ({ policy: { safe_browsing_key: withoutVersion(key) } }),
      );
      notice = saved.safe_browsing_key
        ? 'Safe Browsing key saved. The lists download in the background.'
        : 'Safe Browsing key removed.';
    } catch (e) {
      error = formatApiError(e);
    } finally {
      safeBrowsingBusy = false;
    }
  }

  async function saveFilterAaaa() {
    busy = true;
    error = null;
    notice = null;
    try {
      await saveSection(
        'filterAaaa',
        { filter_aaaa: filterAaaa, filter_aaaa_except: parseList(filterAaaaExcept) },
        (policy) => ({ policy }),
      );
      notice = 'Filter AAAA settings saved.';
    } catch (e) {
      error = formatApiError(e);
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    load();
  });
</script>

{#if notice}
  <div class="card" style="border-color: var(--ok); margin-bottom: 14px">{notice}</div>
{/if}
{#if error}
  <div class="card" style="border-color: var(--danger); color: var(--danger); margin-bottom: 14px">{error}</div>
{/if}

{#if loaded}
  <div class="card" style="margin-bottom: 14px">
    <div class="spread" style="margin-bottom: 10px">
      <h3 style="margin: 0">CNAME Inspection</h3>
      <label class="check">
        <input type="checkbox" bind:checked={cnameInspection} /> <span>Enabled</span>
      </label>
    </div>
    <p class="muted help" style="margin: 0 0 10px">
      Also checks the names an answer leads to through CNAME records, and blocks
      the query when one of them is blocked. Trackers often hide behind a
      first-party name (<code>metrics.shop.example</code> pointing to
      <code>tracker.example</code>) that a blocklist alone would let through.
      Blocklists, Custom Allow, Custom Block and filtering groups all apply;
      a name on Custom Allow is never blocked this way.
    </p>
    <div class="row">
      <button onclick={saveCnameInspection} disabled={cnameBusy}>{cnameBusy ? 'Saving...' : 'Save'}</button>
    </div>
  </div>

  <div class="card" style="margin-bottom: 14px">
    <h3 style="margin: 0 0 10px">Safe Search</h3>
    <label class="check" style="display: flex">
      <input type="checkbox" bind:checked={safeSearch} />
      <span>Force Safe Search on Google, Bing and DuckDuckGo</span>
    </label>
    <label class="check" style="display: flex; margin-top: 6px">
      <input type="checkbox" bind:checked={youtubeRestricted} />
      <span>Force YouTube Restricted Mode</span>
    </label>
    <p class="muted help" style="margin: 10px 0">
      Answers the search engines' names with their "safe" addresses, which
      hide explicit results whatever the device, browser or account settings
      say. These switches apply to every client, with no exceptions. To turn
      them on by default but let some groups turn them off (adults' devices,
      say), leave them off here and set them in the Default filtering group
      under Clients → Filtering Groups instead. Devices using their own encrypted DNS
      (for example a browser's secure DNS) bypass this, as they bypass all
      filtering.
    </p>
    <div class="row">
      <button onclick={saveSafeSearch} disabled={safeBusy}>{safeBusy ? 'Saving...' : 'Save'}</button>
    </div>
  </div>

  <div class="card" style="margin-bottom: 14px">
    <h3 style="margin: 0 0 10px">Google Safe Browsing</h3>
    <label class="stacked">
      <span>API Key</span>
      <input type="password" autocomplete="off" bind:value={safeBrowsingKey} placeholder="Not set" />
    </label>
    <p class="muted help" style="margin: 10px 0">
      Lets filtering groups block malware and phishing sites on Google Safe
      Browsing's lists: tick Google Safe Browsing under a group's Security
      section in Clients → Filtering Groups. The lists are downloaded to this
      server and updated every half hour or so; Google is asked only when a
      name's hash matches a listed prefix, and then only for that short
      prefix, never with your address. Create a key with the Safe Browsing
      API enabled in the Google Cloud console. Google allows the API for
      non-commercial use only.
    </p>
    <div class="row">
      <button onclick={saveSafeBrowsing} disabled={safeBrowsingBusy}>{safeBrowsingBusy ? 'Saving...' : 'Save'}</button>
    </div>
  </div>

  <div class="card" style="margin-bottom: 14px">
    <div class="spread" style="margin-bottom: 10px">
      <h3 style="margin: 0">Block Page</h3>
      <label class="check">
        <input type="checkbox" bind:checked={blockPage.enabled} /> <span>Enabled</span>
      </label>
    </div>
    <div class="grid">
      <label class="field"><span>This Server's IPv4 Address</span><input bind:value={blockPage.ipv4} placeholder="192.168.1.2" /></label>
      <label class="field"><span>This Server's IPv6 Address (Optional)</span><input bind:value={blockPage.ipv6} placeholder="fd00::2" /></label>
      <label class="field"><span>Page Port</span><input type="number" min="1" max="65535" bind:value={blockPage.port} /></label>
      <label class="field"><span>Listen On</span><input bind:value={blockPage.listen} placeholder="0.0.0.0" /></label>
    </div>
    <label class="field" style="margin-top: 10px">
      <span>Message on the Page (Optional)</span>
      <textarea rows="2" bind:value={blockPage.message} placeholder="Need this site for school? Ask Sam."></textarea>
    </label>
    <p class="muted help" style="margin: 10px 0">
      Instead of saying a blocked site does not exist, point it at this
      server, where a page says what was blocked and why. Enter the address
      devices reach this server at. The page is served over plain HTTP,
      normally on port 80, so it cannot be the web console's port. Most sites
      use HTTPS, and for those the browser shows its own security warning
      instead of the page (a site's certificate cannot be imitated); the page
      shows for plain links and apps that use HTTP. Applies to Blocklists,
      Custom Allow, Custom Block, CNAME inspection, the AI and filtering groups
      whose blocked response is NXDOMAIN.
    </p>
    <div class="row">
      <button onclick={saveBlockPage} disabled={blockPageBusy}>{blockPageBusy ? 'Saving...' : 'Save'}</button>
    </div>
  </div>

  <div class="card">
    <div class="spread" style="margin-bottom: 10px">
      <h3 style="margin: 0">Filter AAAA (Force IPv4)</h3>
      <label class="check">
        <input type="checkbox" bind:checked={filterAaaa} /> <span>Enabled</span>
      </label>
    </div>
    <p class="muted help" style="margin: 0 0 10px">
      Answers IPv6 (AAAA) lookups with an empty response, so devices with both
      IPv4 and IPv6 use IPv4. Useful when IPv6 is broken or slow on your
      network.
    </p>
    <label class="field">
      <span>Keep IPv6 For</span>
      <textarea
        rows="3"
        placeholder={'*.ipv6.example.com\nnas.home.arpa'}
        bind:value={filterAaaaExcept}
      ></textarea>
    </label>
    <p class="muted help">Names that keep their IPv6 answers, one per line; <code>*.example.com</code> covers the subdomains.</p>
    <div class="row" style="margin-top: 10px">
      <button onclick={saveFilterAaaa} disabled={busy}>{busy ? 'Saving...' : 'Save'}</button>
    </div>
  </div>
{:else if !error}
  <div class="card">
    <p class="muted">Loading...</p>
  </div>
{/if}

<style>
  textarea { width: 100%; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
  .field { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: var(--muted); }
  .check { display: inline-flex; align-items: center; gap: 8px; }
</style>
