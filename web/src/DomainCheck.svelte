<script>
  import { untrack } from 'svelte';
  import { api, formatApiError, getStoredUser } from './api.js';
  import { formatDateTime } from './datetime.svelte.js';
  import { blockSourceLabel, blockGroup, matchedLabel, withoutDomain } from './blockSources.js';
  import ClientLabel from './ClientLabel.svelte';

  // How the server treats a domain for a device: its verdict, every check in
  // the order a query meets them, and the latest logged blocks of the domain.
  //
  // On its own (Filtering -> Domain Check) it is a form. Given `entry`, a
  // blocked query-log row, it explains that query first: what blocked it
  // and how to allow it, then whether the server still decides the same
  // way. The form is tucked away there, for trying other domains or devices.
  //
  // A refusal at the listener (listener access, DNS accounts) happens before
  // any domain check, so it is explained here instead of being run through
  // checks that never applied to it.
  let { entry = null, domain = '', note = '' } = $props();

  // The query log's transport names, as the form's "Asked Over" values.
  const LISTENER_OF_PROTOCOL = { tls: 'dot', https: 'doh', h3: 'doh', quic: 'doq' };
  const PROTOCOL_NAMES = { tls: 'DNS over TLS', https: 'DNS over HTTPS', h3: 'DNS over HTTPS', quic: 'DNS over QUIC' };
  // Placeholders logged before refusals kept the name asked for.
  const PLACEHOLDERS = ['(account-required)', '(listener-denied)'];
  // Blocks decided on the answer, which the checks below (made on the
  // question) cannot reproduce.
  const ANSWER_SOURCES = ['cname', 'local_address', 'payload'];
  // Sources whose reason says more than the source, match and group shown
  // above it (a zone's trigger, a CNAME chain, a plugin's own words).
  const REASON_SOURCES = ['rpz', 'cname', 'local_address', 'payload', 'plugin', 'client_rule', 'denied_network', 'aaaa_filter'];

  const isAdmin = getStoredUser()?.role !== 'viewer';
  const block = untrack(() => entry?.block ?? null);
  const loggedDomain = untrack(() => entry?.qname || domain);

  // Why the logged query was refused at the listener, or null when the
  // domain checks below apply to it.
  const refusal = untrack(() => {
    if (block?.source !== 'listener') return null;
    const over = PROTOCOL_NAMES[entry.protocol] || 'an encrypted listener';
    const reason = block.reason || '';
    if (/client is not allowed/.test(reason)) {
      return {
        title: 'Refused at the listener: device not allowed',
        text: `The device connected over ${over} from an address that is not in that listener's allowed networks, so the server refused the connection's queries before looking at the domain. The domain checks below never ran for it.`,
        fix: 'Add the device\'s network to the listener\'s allowed networks in Settings, or have the device use plain DNS.',
      };
    }
    if (/unknown or disabled/.test(reason)) {
      return {
        title: 'Refused at the listener: unknown DNS account',
        text: `The device connected over ${over} as a client ID that names no enabled DNS account, and this server requires one, so its queries were refused before the domain was looked at. The domain checks below never ran for it.`,
        fix: 'Check the client ID in the device\'s DNS setting, or enable its account under DNS Accounts.',
      };
    }
    return {
      title: 'Refused at the listener: no DNS account',
      text: `The device connected over ${over} without naming a DNS account, and "Require an account" is on, so its queries were refused before the domain was looked at. The domain checks below never ran for it.`,
      fix: 'Android and Wear OS do this on their own: with Private DNS on "Automatic" they try DNS over TLS on every network without a server name, then fall back to plain DNS when refused, so the device still resolves (and is still filtered). Each device has its own Private DNS setting; a watch does not use the phone\'s. To stop these, set the device\'s Private DNS to <client id>.<account domain>, turn its Private DNS off, or turn off "Require an account".',
    };
  });
  const placeholder = untrack(() => PLACEHOLDERS.includes(loggedDomain));

  // The form starts from the logged query (its device, type, transport and
  // DNS account, so the check asks what the device asked), then is the
  // user's to edit.
  let form = $state(untrack(() => ({
    domain: placeholder ? '' : loggedDomain,
    client: entry?.client || '',
    qtype: entry?.qtype || 'A',
    listener: LISTENER_OF_PROTOCOL[entry?.protocol] || '',
    account: entry?.account || '',
  })));
  let result = $state(null);
  // What the shown result was asked with (the form as submitted).
  let asked = $state(null);
  let error = $state(null);
  let busy = $state(false);
  let showHelp = $state(false);

  // Allow actions on a blocked verdict.
  let allowBusy = $state(false);
  let allowNotice = $state(null);
  let allowError = $state(null);

  const RESULT_LABELS = {
    block: 'Blocks',
    allow: 'Allows',
    rewrite: 'Rewrites',
    none: 'No Match',
    off: 'Not Active',
  };
  // How the answer reads (the API's action names).
  const ANSWERS = { block: 'NXDOMAIN', refused: 'REFUSED', nodata: 'No Data', redirect: 'Redirect' };
  const LISTENERS = [
    ['', 'Plain DNS'],
    ['dot', 'DNS over TLS'],
    ['doh', 'DNS over HTTPS'],
    ['doq', 'DNS over QUIC'],
  ];

  async function run() {
    if (!form.domain.trim() || !form.client.trim()) return;
    busy = true;
    error = null;
    try {
      const params = { domain: form.domain.trim(), client: form.client.trim(), qtype: form.qtype || 'A' };
      if (form.listener) params.listener = form.listener;
      if (form.account.trim()) params.account = form.account.trim();
      result = await api.explainBlocking(params);
      asked = { qtype: params.qtype, listener: params.listener || '', account: params.account || '' };
    } catch (e) {
      result = null;
      asked = null;
      error = formatApiError(e);
    } finally {
      busy = false;
    }
  }

  const norm = (d) => (d || '').trim().toLowerCase().replace(/\.$/, '');

  // Whether the result answers the logged query itself: the same domain,
  // device, type, transport and DNS account, not something typed into the
  // form since.
  const aboutEntry = $derived(
    Boolean(
      block && result && asked &&
        norm(result.domain) === norm(entry.qname) &&
        result.client === entry.client &&
        asked.qtype === (entry.qtype || 'A') &&
        asked.listener === (LISTENER_OF_PROTOCOL[entry.protocol] || '') &&
        asked.account.toLowerCase() === (entry.account || '').toLowerCase(),
    ),
  );

  // How the logged block compares with what the server decides now, for
  // the logged query: 'same', 'answer' (decided on the answer, so the
  // checks cannot say) or 'changed'.
  const comparison = $derived.by(() => {
    if (!aboutEntry) return null;
    if (ANSWER_SOURCES.includes(block.source)) return 'answer';
    const v = result.verdict;
    if (!v.blocked) return 'changed';
    const same =
      v.source === block.source &&
      (v.group || null) === blockGroup(block) &&
      (v.matched || null) === (block.matched || null);
    return same ? 'same' : 'changed';
  });

  // The check that decided, highlighted in the list.
  function decides(check) {
    const v = result?.verdict;
    if (!v?.source || check.source !== v.source) return false;
    if (v.group && check.group !== v.group) return false;
    return !v.matched || !check.matched || check.matched === v.matched;
  }

  // "AI Scanner · category ads".
  function summary(source, matched) {
    const what = matchedLabel(source, matched);
    return what ? `${blockSourceLabel(source)} · ${what}` : blockSourceLabel(source);
  }

  async function allowEverywhere(name) {
    allowBusy = true;
    allowError = null;
    allowNotice = null;
    try {
      await api.changeSettings((config) => {
        const list = config.policy?.allowlist || [];
        const listed = list.some((d) => norm(d) === norm(name));
        return listed ? null : { policy: { allowlist: [...list, name] } };
      });
      allowNotice = `${name} is on Custom Allow: no device has it blocked by lists, groups or the AI.`;
      await run();
    } catch (e) {
      allowError = formatApiError(e);
    } finally {
      allowBusy = false;
    }
  }

  async function allowInGroup(name, groupName) {
    allowBusy = true;
    allowError = null;
    allowNotice = null;
    try {
      const groups = await api.blockingGroups();
      const group = (groups || []).find((g) => g.name === groupName);
      if (!group) throw new Error(`There is no filtering group named "${groupName}" any more.`);
      await api.allowInBlockingGroup(group.id, name);
      allowNotice = `${name} is allowed for the devices in ${groupName}.`;
      await run();
    } catch (e) {
      allowError = formatApiError(e);
    } finally {
      allowBusy = false;
    }
  }

  // Run on open for a logged query; a listener refusal is explained above
  // instead, since running the domain checks would only report "Not
  // Blocked" for a query that was.
  $effect(() => {
    if (untrack(() => entry?.client && !refusal && !placeholder)) run();
  });
</script>

{#snippet allowActions(name, group)}
  {#if isAdmin && name}
    <div class="actions">
      <button type="button" class="secondary" disabled={allowBusy} onclick={() => allowEverywhere(name)}>Allow for Everyone</button>
      {#if group}
        <button type="button" class="secondary" disabled={allowBusy} onclick={() => allowInGroup(name, group)}>Allow in {group}</button>
      {/if}
    </div>
  {/if}
  {#if allowNotice}<p class="notice">{allowNotice}</p>{/if}
  {#if allowError}<p class="error">{allowError}</p>{/if}
{/snippet}

<!-- Labelled facts: [label, value] pairs, empty values left out; a value
     under "Device" is an address, shown with its device name. -->
{#snippet facts(rows)}
  <dl class="facts">
    {#each rows.filter(([, v]) => v) as [label, value] (label)}
      <div><dt>{label}</dt><dd>{#if label === 'Device'}<ClientLabel address={value} />{:else if label === 'Domain'}<code>{value}</code>{:else}{value}{/if}</dd></div>
    {/each}
  </dl>
{/snippet}

{#snippet checkForm()}
  <form class="ask" onsubmit={(e) => { e.preventDefault(); run(); }}>
    <label class="wide">Domain <input placeholder="ads.example.com" bind:value={form.domain} spellcheck="false" /></label>
    <label>Device <input placeholder="192.168.1.20 or a device name" bind:value={form.client} spellcheck="false" /></label>
    <label>DNS Account <input placeholder="none" bind:value={form.account} spellcheck="false" /></label>
    <label class="narrow">Type
      <select bind:value={form.qtype}>
        {#each ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'HTTPS'] as t (t)}<option value={t}>{t}</option>{/each}
      </select>
    </label>
    <label>Asked Over
      <select bind:value={form.listener}>
        {#each LISTENERS as [value, label] (value)}<option value={value}>{label}</option>{/each}
      </select>
    </label>
    <button type="submit" disabled={busy || !form.domain.trim() || !form.client.trim()}>{busy ? 'Checking...' : 'Check'}</button>
  </form>
{/snippet}

{#if refusal}
  <div class="verdict blocked refusal">
    <span class="pill err">Refused</span>
    <strong>{refusal.title}</strong>
    <p>{refusal.text}</p>
    <p class="muted">{refusal.fix}</p>
    <p class="muted small">
      {#if placeholder}This entry was logged before refusals kept the name the device asked for.{/if}
      To see how the server would treat a domain once the device gets through, enter it below and press Check.
    </p>
  </div>
{:else if block}
  <!-- What happened to the logged query. -->
  <div class="verdict blocked">
    <div class="headline">
      <span class="pill err">Blocked</span>
      <strong>{summary(block.source, block.matched)}</strong>
    </div>
    {@render facts([
      ['When', entry.ts ? formatDateTime(entry.ts) : ''],
      ['Device', entry.client],
      ['DNS Account', entry.account],
      ['Group', blockGroup(block)],
      ['Answer', entry.rcode],
    ])}
    {#if block.reason && REASON_SOURCES.includes(block.source)}
      <p class="muted small reason">{withoutDomain(block.reason, entry.qname)}</p>
    {/if}
    {@render allowActions(entry.qname, blockGroup(block))}
  </div>
{/if}

{#if note}<p class="muted">{note}</p>{/if}

{#if entry}
  <details class="retest" open={Boolean(refusal) || !entry.client}>
    <summary>Check a different domain, device or type</summary>
    {@render checkForm()}
  </details>
{:else}
  {@render checkForm()}
{/if}

{#if error}<p class="error">{error}</p>{/if}

{#if result}
  {#if comparison === 'same'}
    <p class="muted small status">Checked again now: still blocked the same way.</p>
  {:else if comparison === 'answer'}
    <p class="muted small status">
      This block was decided on the answer ({blockSourceLabel(block.source)}), which the checks below do not
      cover: they look at the question only.
    </p>
  {:else}
    <!-- A domain or device typed into the form, or a logged block the
         server no longer decides the same way. -->
    <div class="verdict" class:blocked={result.verdict.blocked} class:changed={comparison === 'changed'}>
      {#if comparison === 'changed'}
        <p class="change">
          Checked again now, the server decides differently from when this was logged: a setting, list or the
          device's group has changed since.
        </p>
      {/if}
      <div class="headline">
        <span class="pill" class:err={result.verdict.blocked} class:ok={!result.verdict.blocked}>
          {result.verdict.blocked ? 'Blocked' : 'Not Blocked'}{comparison === 'changed' ? ' Now' : ''}
        </span>
        <strong>
          {#if result.verdict.blocked}{summary(result.verdict.source, result.verdict.matched)}{:else}{withoutDomain(result.verdict.reason, result.domain)}{/if}
        </strong>
      </div>
      {#if result.verdict.blocked}
        {@render facts([
          ...(aboutEntry ? [] : [['Domain', result.domain], ['Device', result.client]]),
          ['Group', result.verdict.group],
          ['Answer', ANSWERS[result.verdict.action] || result.verdict.action],
        ])}
        {#if !aboutEntry}{@render allowActions(result.domain, result.verdict.group)}{/if}
      {:else if !aboutEntry}
        {@render facts([['Domain', result.domain], ['Device', result.client]])}
      {/if}
    </div>
  {/if}

  <div class="section-head">
    <h4>Checks, in Order</h4>
    <button type="button" class="text-button small" aria-expanded={showHelp} onclick={() => (showHelp = !showHelp)}>
      {showHelp ? 'Hide' : 'How checks are ordered'}
    </button>
  </div>
  {#if showHelp}
    <p class="muted help small">
      A query meets these checks top to bottom: Custom Allow stops every later check, the first block answers
      the query, and a filtering group's own allow entries stop later groups. CNAME inspection and response
      policy zone rules on answers run once the answer arrives, so they show in the recent blocks below rather
      than here.
    </p>
  {/if}
  {#if result.checks.length === 0}
    <p class="muted">Nothing is set up that could block this domain for this device.</p>
  {:else}
    <div class="table-wrap">
      <table class="checks stacked-rows">
        <thead><tr><th>Check</th><th>Result</th><th>Details</th></tr></thead>
        <tbody>
          {#each result.checks as check, i (i)}
            <tr class:decides={decides(check)}>
              <td class="nowrap"><span class="stack-label">Check</span><span class="stack-value">{blockSourceLabel(check.source)}{#if check.group}<div class="muted small">{check.group}</div>{/if}</span></td>
              <td><span class="stack-label">Result</span><span class="stack-value">
                <span class="pill" class:err={check.result === 'block'} class:ok={check.result === 'allow'} class:warn={check.result === 'rewrite'}>
                  {RESULT_LABELS[check.result] || check.result}
                </span>{#if decides(check)}<span class="decided small">Decides</span>{/if}
              </span></td>
              <td class="col-wide"><span class="stack-label">Details</span><span class="stack-value">{withoutDomain(check.detail, result.domain)}</span></td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if result.recent.length === 0}
    <h4>Recent Blocks</h4>
    <p class="muted">No blocks of this domain in the query log.</p>
  {:else}
    <details class="recent" open={!entry}>
      <summary>
        <span class="chevron" aria-hidden="true">▸</span>
        <h4>Recent Blocks</h4>
        <span class="muted small">
          latest {result.recent.length}{#if new Set(result.recent.map((r) => r.client)).size === 1}, all from {result.recent[0].client}{/if}
        </span>
      </summary>
      <div class="table-wrap">
        <table class="recent stacked-rows">
          <thead><tr><th>Time</th><th>Device</th><th>Blocked By</th><th>Group</th></tr></thead>
          <tbody>
            {#each result.recent as row (row.id)}
              <tr title={row.block?.reason || ''}>
                <td class="nowrap"><span class="stack-label">Time</span>{formatDateTime(row.ts)}</td>
                <td><span class="stack-label">Device</span><ClientLabel address={row.client} /></td>
                <td><span class="stack-label">Blocked By</span><span class="stack-value">{#if row.block}{blockSourceLabel(row.block.source)}{#if row.block.matched}<span class="muted">{' · '}{matchedLabel(row.block.source, row.block.matched)}</span>{/if}{:else}<span class="muted">Logged before reasons were kept</span>{/if}</span></td>
                <td><span class="stack-label">Group</span>{blockGroup(row.block) || '-'}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </details>
  {/if}
{/if}

<style>
  .ask { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin: 10px 0 12px; }
  .ask label { display: flex; flex-direction: column; gap: 4px; flex: 1 1 150px; }
  .ask label.wide { flex: 2 1 240px; }
  .ask label.narrow { flex: 0 1 90px; }
  .ask button { flex: 0 0 auto; }
  .error { color: var(--danger); margin: 6px 0 0; }
  .notice { color: var(--ok); margin: 6px 0 0; }
  .verdict { display: flex; flex-direction: column; gap: 8px; padding: 12px 14px; border: 1px solid var(--ok); border-radius: 8px; margin-bottom: 14px; }
  .verdict.blocked { border-color: var(--danger); }
  .verdict.changed { border-color: var(--warn); }
  .headline { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; font-size: 1.05rem; }
  .facts { display: flex; flex-wrap: wrap; gap: 6px 24px; margin: 0; }
  .facts div { display: flex; gap: 6px; align-items: baseline; }
  .facts dt { color: var(--muted); font-size: 0.85rem; }
  .facts dd { margin: 0; }
  .reason { margin: 0; }
  .change { margin: 0; color: var(--warn); }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; }
  .refusal p { margin: 0; }
  .small { font-size: 0.8rem; }
  .status { margin: 0 0 12px; }
  .retest { margin-bottom: 12px; }
  details > summary { cursor: pointer; color: var(--accent); width: fit-content; }
  details.recent > summary { display: flex; gap: 8px; align-items: baseline; color: inherit; width: auto; list-style: none; }
  details.recent > summary::-webkit-details-marker { display: none; }
  .chevron { color: var(--accent); display: inline-block; transition: transform 0.15s; }
  details.recent[open] .chevron { transform: rotate(90deg); }
  .text-button { background: none; border: none; padding: 0; color: var(--accent); cursor: pointer; }
  .text-button:hover { text-decoration: underline; }
  details.recent > summary h4 { margin: 14px 0 8px; display: inline; }
  .section-head { display: flex; align-items: baseline; gap: 12px; }
  h4 { margin: 14px 0 8px; }
  .help { margin-top: 0; }
  tr.decides td { background: color-mix(in srgb, var(--danger) 10%, transparent); }
  .decided { margin-left: 8px; color: var(--danger); font-weight: 600; }
</style>
