<script>
  import Modal from '../Modal.svelte';
  import { onMount } from 'svelte';
  import IconButton from '../IconButton.svelte';
  import { api, formatApiError } from '../api.js';
  import { asShown } from '../shownItems.js';
  import { conflictOf, withChanges } from '../savedForms.js';

  // Named networks (LAN, VPN, IoT...) that settings taking client networks
  // can name instead of repeating the addresses. Saved on their own, like
  // the Backup tab.
  let networks = $state([]);
  let loading = $state(true);
  let error = $state(null);
  let notice = $state(null);
  let saving = $state(false);
  // The network being added or edited, or null when the dialog is closed.
  let edit = $state(null);
  let dialogError = $state(null);

  async function load() {
    try {
      networks = (await api.networks()).networks || [];
    } catch (e) {
      error = formatApiError(e);
    } finally {
      loading = false;
    }
  }

  function formOf({ name, cidrs, description }) {
    return { name, cidrs: cidrs.join('\n'), description: description || '' };
  }

  function bodyOf(form) {
    return {
      name: form.name.trim(),
      cidrs: form.cidrs.split(/[\n,]/).map((c) => c.trim()).filter(Boolean),
      description: form.description.trim(),
    };
  }

  function startEdit(network) {
    error = null;
    notice = null;
    dialogError = null;
    const form = formOf(network || { name: '', cidrs: [], description: '' });
    // `base` is what the dialog was filled in with, to tell what was changed
    // here from what was changed elsewhere.
    edit = { ...form, base: bodyOf(form), originalName: network?.name || null, usedBy: network?.used_by || [] };
  }

  function closeEdit() {
    if (!saving) edit = null;
  }

  async function save() {
    if (!edit) return;
    const { name } = bodyOf(edit);
    saving = true;
    dialogError = null;
    try {
      if (edit.originalName) {
        await api.changeNetwork(edit.originalName, (now) => {
          const [saved, was, mine] = [bodyOf(formOf(now)), edit.base, bodyOf(edit)];
          const conflict = conflictOf(saved, was, mine);
          const next = withChanges(saved, was, mine);
          Object.assign(edit, formOf(next), { base: saved });
          if (conflict) throw conflict;
          return next;
        });
      } else {
        await api.createNetwork(bodyOf(edit));
      }
      const renamed = edit.originalName && edit.originalName !== name;
      notice = edit.originalName
        ? `Network "${name}" saved${renamed ? `; settings that used "${edit.originalName}" now use "${name}"` : ''}.`
        : `Network "${name}" added.`;
      edit = null;
      await load();
    } catch (e) {
      dialogError = formatApiError(e);
      await load(); // for when it is opened again
    } finally {
      saving = false;
    }
  }

  async function remove(network) {
    if (!confirm(`Delete network "${network.name}"?`)) return;
    error = null;
    notice = null;
    try {
      await api.deleteNetwork(network.name, asShown('network', network));
      notice = `Network "${network.name}" deleted.`;
      await load();
    } catch (e) {
      await load();
      error = formatApiError(e);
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

<div class="card">
  <div class="spread" style="margin-bottom: 10px">
    <h3 style="margin: 0">Networks ({networks.length})</h3>
    <button onclick={() => startEdit(null)}>Add Network</button>
  </div>
  {#if loading}
    <p class="muted">Loading...</p>
  {:else}
    <div class="table-wrap">
      <table class="stacked-rows">
        <thead>
          <tr><th>Name</th><th>Addresses</th><th>Used By</th><th class="num">Actions</th></tr>
        </thead>
        <tbody>
          {#each networks as n (n.name)}
            <tr>
              <td><span class="stack-label">Name</span><span class="stack-value">
                <strong>{n.name}</strong>
                {#if n.builtin}<span class="pill">Built-In</span>{/if}
                {#if n.description}<div class="muted small">{n.description}</div>{/if}
              </span></td>
              <td><span class="stack-label">Addresses</span><span class="stack-value">
                <div class="row" style="gap: 6px; flex-wrap: wrap">
                  {#each n.cidrs as c}<span class="pill">{c}</span>{/each}
                </div>
              </span></td>
              <td class="muted small"><span class="stack-label">Used By</span><span class="stack-value">
                {#if n.used_by.length}
                  {#each n.used_by as u}<div>{u}</div>{/each}
                {:else}
                  Not Used
                {/if}
              </span></td>
              <td class="num actions-cell">
                {#if !n.builtin}
                  <div class="row" style="gap: 6px; justify-content: flex-end">
                    <IconButton icon="edit" label="Edit" onclick={() => startEdit(n)} />
                    <IconButton
                      icon="delete"
                      variant="danger"
                      onclick={() => remove(n)}
                      disabled={n.used_by.length > 0}
                      title={n.used_by.length ? 'In use: remove it from the settings listed first' : `Delete ${n.name}`}
                      label="Delete {n.name}" />
                  </div>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <p class="muted help">
    Name your networks once (LAN, VPN, IoT...) and pick them wherever a setting
    asks for client networks: split horizon, filtering groups, resolution policies,
    recursion access and more. Changing a network's addresses changes every
    setting that uses it straight away; renaming it keeps them pointing at it.
    A network in use cannot be deleted. The built-in networks cannot be
    changed.
  </p>
</div>

{#if edit}
  <Modal labelledBy="network-title" width={620} onDismiss={() => closeEdit()}>
    <div class="spread" style="margin-bottom: 12px">
      <h3 id="network-title" style="margin: 0">{edit.originalName ? `Edit Network - ${edit.originalName}` : 'Add Network'}</h3>
      <button class="secondary" style="padding: 2px 10px" onclick={closeEdit} aria-label="Close">✕</button>
    </div>
    {#if dialogError}<p class="dialog-error">{dialogError}</p>{/if}
    <div class="grid2">
      <label>Name <input bind:value={edit.name} placeholder="LAN" maxlength="64" /></label>
      <label>Description (Optional) <input bind:value={edit.description} placeholder="Home devices" /></label>
    </div>
    <label style="margin-top: 10px">Addresses
      <textarea rows="4" bind:value={edit.cidrs} placeholder={'192.168.20.0/24\nfd00:20::/64\n10.0.0.5'}></textarea>
    </label>
    <p class="muted help">CIDR networks or single addresses, one per line.</p>
    {#if edit.usedBy.length}
      <p class="muted help">
        Used by {edit.usedBy.join(', ')}. A change applies to all of them at
        once.
      </p>
    {/if}
    <div class="row actions">
      <button onclick={save} disabled={saving || !edit.name.trim() || !edit.cidrs.trim()}>
        {saving ? 'Saving...' : edit.originalName ? 'Save Network' : 'Add Network'}
      </button>
      <button class="secondary" onclick={closeEdit} disabled={saving}>Cancel</button>
    </div>
  </Modal>
{/if}

<style>
  .pill { margin-left: 6px; }
  td .row .pill { margin-left: 0; }
  textarea { width: 100%; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  label { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: var(--muted); }
  .actions { margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--border); }
  .dialog-error { color: var(--danger); margin: 0 0 10px; }
  @media (max-width: 640px) {
    .grid2 { grid-template-columns: 1fr; }
  }
</style>
