<script>
  import { untrack } from 'svelte';
  import { api, formatApiError } from './api.js';
  import { formatDateTime } from './datetime.svelte.js';
  import { blockSourceLabel } from './blockSources.js';
  import ClientLabel from './ClientLabel.svelte';

  // Why a domain is (or is not) blocked for a device: the server's verdict,
  // every check in the order a query meets them, and the latest logged
  // blocks of the domain. `auto` runs it as soon as it opens (from a query
  // log row).
  // `block` and `protocol` describe the logged query being explained, when
  // there is one: a refusal at the listener (listener access, DNS accounts)
  // happens before any domain check, so it is explained here instead of
  // being run through checks that never applied to it.
  let { domain = '', client = '', qtype = 'A', listener = '', block = null, protocol = '', auto = false } = $props();

  // The query log's transport names, as the form's "Asked Over" values.
  const LISTENER_OF_PROTOCOL = { tls: 'dot', https: 'doh', h3: 'doh', quic: 'doq' };
  const PROTOCOL_NAMES = { tls: 'DNS over TLS', https: 'DNS over HTTPS', h3: 'DNS over HTTPS', quic: 'DNS over QUIC' };
  // Placeholders logged before refusals kept the name asked for.
  const PLACEHOLDERS = ['(account-required)', '(listener-denied)'];

  // Why the logged query was refused at the listener, or null when the
  // domain checks below apply to it.
  const refusal = untrack(() => {
    if (block?.source !== 'listener') return null;
    const over = PROTOCOL_NAMES[protocol] || 'an encrypted listener';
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
  const placeholder = untrack(() => PLACEHOLDERS.includes(domain));

  // The form starts from the props, then is the user's to edit.
  let form = $state(untrack(() => ({
    domain: placeholder ? '' : domain,
    client,
    qtype: qtype || 'A',
    listener: listener || LISTENER_OF_PROTOCOL[protocol] || '',
  })));
  let result = $state(null);
  let error = $state(null);
  let busy = $state(false);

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
      result = await api.explainBlocking(params);
    } catch (e) {
      result = null;
      error = formatApiError(e);
    } finally {
      busy = false;
    }
  }

  // The check that decided, highlighted in the list.
  function decides(check) {
    const v = result?.verdict;
    if (!v?.source || check.source !== v.source) return false;
    if (v.group && check.group !== v.group) return false;
    return !v.matched || !check.matched || check.matched === v.matched;
  }

  $effect(() => {
    // A listener refusal is explained above the form; running the domain
    // checks on open would only report "Not Blocked" for a query that was.
    if (auto && !untrack(() => refusal)) run();
  });
</script>

{#if refusal}
  <div class="verdict blocked refusal">
    <span class="pill err">Refused</span>
    <strong>{refusal.title}</strong>
    <p>{refusal.text}</p>
    <p class="muted">{refusal.fix}</p>
    <p class="muted small">
      {#if placeholder}This entry was logged before refusals kept the name the device asked for.{/if}
      To see how the server would treat a domain once the device gets through, enter it and press Check.
    </p>
  </div>
{/if}

<form class="ask" onsubmit={(e) => { e.preventDefault(); run(); }}>
  <label>Domain <input placeholder="ads.example.com" bind:value={form.domain} spellcheck="false" /></label>
  <label>Device <input placeholder="192.168.1.20 or a device name" bind:value={form.client} spellcheck="false" /></label>
  <label>Type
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

{#if error}<p class="error">{error}</p>{/if}

{#if result}
  <div class="verdict" class:blocked={result.verdict.blocked}>
    <span class="pill" class:err={result.verdict.blocked} class:ok={!result.verdict.blocked}>
      {result.verdict.blocked ? 'Blocked' : 'Not Blocked'}
    </span>
    <span>
      <code>{result.domain}</code> for <ClientLabel address={result.client} />:
      {result.verdict.reason}
    </span>
    {#if result.verdict.blocked}
      <div class="muted small">
        By {blockSourceLabel(result.verdict.source)}{#if result.verdict.group} in group <strong>{result.verdict.group}</strong>{/if}{#if result.verdict.matched}{' '}· matched <code>{result.verdict.matched}</code>{/if}
        {' '}· answered {ANSWERS[result.verdict.action] || result.verdict.action}
      </div>
    {/if}
  </div>

  <h4>Every Check, in Order</h4>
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
                </span>
              </span></td>
              <td><span class="stack-label">Details</span><span class="stack-value">{check.detail}{#if decides(check)} <span class="pill decided">Decides</span>{/if}</span></td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <p class="muted help">
    A query meets these checks top to bottom: Custom Allow stops every later
    check, the first block answers the query, and a filtering group's own
    allow entries stop later groups. CNAME inspection and response policy
    zone rules on answers run once the answer arrives, so they show in the
    recent blocks below rather than here.
  </p>

  <h4>Recent Blocks of This Domain</h4>
  {#if result.recent.length === 0}
    <p class="muted">No blocks of <code>{result.domain}</code> in the query log.</p>
  {:else}
    <div class="table-wrap">
      <table class="recent stacked-rows">
        <thead><tr><th>Time</th><th>Device</th><th>Blocked By</th><th>Reason</th></tr></thead>
        <tbody>
          {#each result.recent as row (row.id)}
            <tr>
              <td class="nowrap"><span class="stack-label">Time</span>{formatDateTime(row.ts)}</td>
              <td><span class="stack-label">Device</span><ClientLabel address={row.client} /></td>
              <td><span class="stack-label">Blocked By</span><span class="stack-value">{row.block ? blockSourceLabel(row.block.source) : '-'}{#if row.block?.group}<div class="muted small">{row.block.group}</div>{/if}</span></td>
              <td class="muted"><span class="stack-label">Reason</span>{row.block?.reason || 'Logged before reasons were kept'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{/if}

<style>
  .ask { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; margin-bottom: 12px; }
  .ask label { display: flex; flex-direction: column; gap: 4px; flex: 1 1 160px; }
  .ask button { flex: 0 0 auto; }
  .error { color: var(--danger); }
  /* The Details column holds the sentence explaining a check. Left to shrink,
     a phone card squeezes it to about 130px and every row becomes five lines
     of three words - while the table still "fits", because text that wraps
     never overflows and the measured rule sees no reason to stack it. Saying
     how wide the column has to be makes the table wider than that card, so
     it stacks there and stays a table wherever the card can hold it. Only
     while it is a table: a block row keeps its own width. */
  .checks:not(.is-stacked) td:last-child { min-width: 240px; }
  /* Same for the recent-blocks reason. A block shows it at the card's full
     width; a table that has only just become possible would give it ~76px, so
     even a short reason wraps to three lines and a long one to nine, leaving
     rows taller than the blocks they replaced (185px against 128px). 240px is
     the width at which a long reason costs about the same either way. */
  .recent:not(.is-stacked) td:last-child { min-width: 240px; }
  .verdict { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; padding: 10px 12px; border: 1px solid var(--ok); border-radius: 8px; margin-bottom: 14px; }
  .verdict.blocked { border-color: var(--danger); }
  .verdict .small { flex-basis: 100%; }
  .refusal p { flex-basis: 100%; margin: 0; }
  .small { font-size: 0.8rem; }
  h4 { margin: 14px 0 8px; }
  tr.decides td { background: color-mix(in srgb, var(--danger) 10%, transparent); }
  .pill.decided { margin-left: 6px; }
</style>
