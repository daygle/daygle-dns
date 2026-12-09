<script>
  import { untrack } from 'svelte';
  import { deviceNames, loadDeviceNames } from './devices.svelte.js';

  // Pick client networks: tick named networks (Clients -> Networks) and/or
  // type other addresses. `value` is the list as the server stores it:
  // network names followed by CIDRs or single addresses.
  let {
    networks = [],
    value = $bindable([]),
    label = 'Other Addresses (CIDRs or IPs, comma-separated)',
    placeholder = '10.8.0.0/16',
    // Optional listener keywords (DOT/DOH/DOQ) shown as chips that group by
    // "which listener the query arrived on" rather than by address. Only
    // used where the server accepts them (filtering groups).
    listeners = false,
    // Offer named devices (Clients -> Devices): picking one adds its address,
    // and typed addresses of named devices show their names.
    devices = false,
    // DNS account names (Clients -> DNS Accounts), shown as chips that add
    // `account:<name>` entries. Only where the server accepts them
    // (filtering groups).
    accounts = [],
    // Offer an "Everyone" chip that stores 0.0.0.0/0 and ::/0. Only for the
    // encrypted listeners' client networks, where a listed network may also
    // recurse: there it differs from an empty list, which lets anyone
    // connect but leaves recursion to Recursion Access.
    everyone = false,
  } = $props();

  // Named devices, by name.
  const namedDevices = $derived(
    Object.entries(deviceNames.map)
      .map(([address, name]) => ({ address, name }))
      .sort((a, b) => a.name.localeCompare(b.name)),
  );
  // The typed addresses that belong to a named device.
  const typedDevices = $derived(
    others(extra)
      .filter((entry) => deviceNames.map[entry])
      .map((entry) => ({ address: entry, name: deviceNames.map[entry] })),
  );

  $effect(() => {
    if (devices) loadDeviceNames();
  });

  function addDevice(e) {
    const address = e.currentTarget.value;
    e.currentTarget.value = '';
    if (!address || others(extra).includes(address)) return;
    extra = [...others(extra), address].join(', ');
    value = compose();
  }

  function removeDevice(address) {
    extra = others(extra).filter((entry) => entry !== address).join(', ');
    value = compose();
  }

  const LISTENERS = [
    { key: 'DOT', label: 'DoT' },
    { key: 'DOH', label: 'DoH' },
    { key: 'DOQ', label: 'DoQ' },
  ];
  const isListener = (entry) => LISTENERS.some((l) => l.key === String(entry).trim().toUpperCase());
  // `account:<name>` entries, and the account each names (lowercase).
  const isAccount = (entry) => /^account:/i.test(String(entry).trim());
  const accountOf = (entry) => String(entry).trim().slice('account:'.length).trim().toLowerCase();

  const nameOf = (entry) =>
    networks.find((n) => n.name.toLowerCase() === String(entry).trim().toLowerCase())?.name;

  // Ticked names follow `value`; the typed text is kept as typed.
  const named = $derived(value.map(nameOf).filter(Boolean));
  // Ticked listener keywords, as the strings the server stores ("DOT").
  const listenersOn = $derived(
    LISTENERS.map((l) => l.key).filter((key) => value.some((v) => String(v).trim().toUpperCase() === key)),
  );
  // Ticked accounts, as the entries the server stores ("account:Kid"),
  // read from `value` itself (so saved ones survive while the account list
  // is loading or failed to load), spelt as the account list spells them.
  const accountsOn = $derived(
    value.filter(isAccount).map((v) => {
      const known = accounts.find((name) => name.toLowerCase() === accountOf(v));
      return `account:${known ?? String(v).trim().slice('account:'.length).trim()}`;
    }),
  );
  // Chips: every account, plus selected ones the list does not (yet) show.
  const accountChips = $derived([
    ...accounts,
    ...accountsOn
      .map((entry) => entry.slice('account:'.length))
      .filter((name) => !accounts.some((a) => a.toLowerCase() === name.toLowerCase())),
  ]);
  // Every IPv4 and IPv6 address. The chip is on when both are listed.
  const EVERYONE = ['0.0.0.0/0', '::/0'];
  const isEveryone = (entry) => EVERYONE.includes(String(entry).trim());
  const everyoneOn = $derived(
    everyone && EVERYONE.every((e) => value.some((v) => String(v).trim() === e)),
  );
  // Entries shown in the typed text: not a chip of any kind.
  const isTyped = (v) => !nameOf(v) && !isListener(v) && !isAccount(v) && !(everyoneOn && isEveryone(v));
  let extra = $state(value.filter(isTyped).join(', '));
  // Follow `value` when the parent replaces it (Discard Changes, Reload):
  // the typed text otherwise kept the discarded addresses, and the next
  // tick of a chip put them back into `value`. Typing updates `value` from
  // `extra`, so the two agree then and the text is left as typed.
  $effect.pre(() => {
    const fromValue = value.filter(isTyped);
    const fromText = untrack(() => others(extra).filter(isTyped));
    if (fromValue.join('\n') !== fromText.join('\n')) {
      extra = fromValue.join(', ');
    }
  });

  // The typed entries, less the ones the Everyone chip stands for.
  function typedEntries() {
    return others(extra).filter((v) => !(everyoneOn && isEveryone(v)));
  }

  // The list the server stores, from the chips and the typed text.
  function compose({ l = listenersOn, a = accountsOn, n = named, e = everyoneOn } = {}) {
    return [...new Set([...l, ...a, ...n, ...(e ? EVERYONE : []), ...typedEntries()])];
  }

  // The chip takes over any 0.0.0.0/0 or ::/0 in the typed text, either
  // way: left there, a wildcard hidden while the chip was on came back
  // into `value` with the next chip toggle after unticking Everyone.
  function toggleEveryone() {
    const next = !everyoneOn;
    extra = others(extra).filter((v) => !isEveryone(v)).join(', ');
    value = compose({ e: next });
  }

  function others(text) {
    return text
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function rebuild() {
    return compose();
  }

  function toggle(name) {
    const next = named.includes(name) ? named.filter((n) => n !== name) : [...named, name];
    value = compose({ n: next });
  }

  function toggleListener(key) {
    const next = listenersOn.includes(key) ? listenersOn.filter((k) => k !== key) : [...listenersOn, key];
    value = compose({ l: next });
  }

  function toggleAccount(name) {
    const entry = `account:${name}`;
    const next = accountsOn.includes(entry)
      ? accountsOn.filter((a) => a !== entry)
      : [...accountsOn, entry];
    value = compose({ a: next });
  }

  function typed(e) {
    extra = e.currentTarget.value;
    value = compose();
  }
</script>

<div class="chips" role="group" aria-label="Network filters">
  {#if networks.length}
    {#each networks as n (n.name)}
      <label class="chip" class:on={named.includes(n.name)} title={n.cidrs.join(', ')}>
        <input type="checkbox" checked={named.includes(n.name)} onchange={() => toggle(n.name)} />
        {n.name}
      </label>
    {/each}
  {/if}
  {#if everyone}
    <label
      class="chip"
      class:on={everyoneOn}
      title="0.0.0.0/0 and ::/0: anyone may connect and use recursion on this listener, whatever Recursion Access says. Pair with Require an account (Clients → DNS Accounts)."
    >
      <input type="checkbox" checked={everyoneOn} onchange={toggleEveryone} />
      Everyone (May Use Recursion)
    </label>
  {/if}
  {#if listeners}
    {#each LISTENERS as l (l.key)}
      <label
        class="chip"
        class:on={listenersOn.includes(l.key)}
        title="Queries arriving over DNS over {l.key === 'DOT'
              ? 'TLS'
              : l.key === 'DOH'
                ? 'HTTPS'
                : 'QUIC'}"
      >
        <input
          type="checkbox"
          checked={listenersOn.includes(l.key)}
          onchange={() => toggleListener(l.key)}
        />
        {l.label}
      </label>
    {/each}
  {/if}
  {#each accountChips as name (name)}
    <label class="chip" class:on={accountsOn.includes(`account:${name}`)} title="Queries from the DNS account '{name}', wherever it connects from">
      <input type="checkbox" checked={accountsOn.includes(`account:${name}`)} onchange={() => toggleAccount(name)} />
      Account: {name}
    </label>
  {/each}
</div>
<label class="other">{label} <input {placeholder} value={extra} oninput={typed} /></label>
{#if devices}
  {#if typedDevices.length}
    <div class="chips devices" role="group" aria-label="Devices">
      {#each typedDevices as d (d.address)}
        <span class="chip on" title={d.address}>
          {d.name} <code>{d.address}</code>
          <button type="button" class="remove" onclick={() => removeDevice(d.address)} aria-label="Remove {d.name}">✕</button>
        </span>
      {/each}
    </div>
  {/if}
  {#if namedDevices.length}
    <label class="other">Add a Device
      <select onchange={addDevice}>
        <option value="">Pick a named device...</option>
        {#each namedDevices as d (d.address)}
          <option value={d.address} disabled={others(extra).includes(d.address)}>{d.name} ({d.address})</option>
        {/each}
      </select>
    </label>
  {/if}
{/if}

<style>
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .chip {
    display: inline-flex;
    flex-direction: row;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border: 1px solid var(--border);
    border-radius: 999px;
    cursor: pointer;
    color: var(--text);
    font-size: 0.85rem;
  }
  .chip.on { border-color: var(--accent); background: rgb(91 140 255 / 0.15); }
  .chip input { width: auto; margin: 0; }
  .other { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: var(--muted); }
  .devices { margin: 10px 0; }
  .devices code { color: var(--muted); font-size: 0.8rem; }
  .remove { padding: 0 4px; border: none; background: none; color: var(--muted); cursor: pointer; }
  label.other + label.other { margin-top: 10px; }
</style>
