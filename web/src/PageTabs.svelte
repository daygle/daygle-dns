<script>
  let { label, tabs, active, onSelect, children } = $props();
  const groupId = $props.id();
  let tablist = $state();
  let focused = $state(null);

  export function focusTab(id) {
    const button = tablist?.querySelectorAll('[role="tab"]')[tabs.findIndex((tab) => tab.id === id)];
    button?.focus({ preventScroll: true });
    button?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }

  function moveFocus(event, index) {
    let next;
    switch (event.key) {
      case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
      case 'ArrowRight': next = (index + 1) % tabs.length; break;
      case 'Home': next = 0; break;
      case 'End': next = tabs.length - 1; break;
      default: return;
    }
    event.preventDefault();
    focusTab(tabs[next].id);
  }
</script>

{#if tabs.length > 1}
  <div
    class="tabs"
    role="tablist"
    aria-label={label}
    bind:this={tablist}
    onfocusout={(event) => {
      if (!tablist.contains(event.relatedTarget)) focused = null;
    }}
  >
    {#each tabs as tab, index (tab.id)}
      <button
        type="button"
        class="tab"
        id={`${groupId}-tab-${tab.id}`}
        role="tab"
        aria-selected={active === tab.id}
        aria-controls={`${groupId}-panel-${tab.id}`}
        tabindex={(focused ?? active) === tab.id ? 0 : -1}
        onfocus={() => (focused = tab.id)}
        onkeydown={(event) => moveFocus(event, index)}
        onclick={() => onSelect(tab.id)}
      >{tab.label}</button>
    {/each}
  </div>
  {#each tabs as tab (tab.id)}
    <div
      id={`${groupId}-panel-${tab.id}`}
      role="tabpanel"
      aria-labelledby={`${groupId}-tab-${tab.id}`}
      tabindex="0"
      hidden={active !== tab.id}
    >
      {#if active === tab.id}{@render panel(tab)}{/if}
    </div>
  {/each}
{:else}
  {@render panel(tabs[0])}
{/if}

<!-- A tab may carry `readOnly` (a message: its controls are disabled, as on
     an HA backup for what the primary manages) or `notice` (a message
     shown above an editable panel). -->
{#snippet panel(tab)}
  {#if tab?.readOnly}
    <p class="tab-note" role="note">{tab.readOnly}</p>
    <fieldset class="read-only" disabled>{@render children()}</fieldset>
  {:else}
    {#if tab?.notice}<p class="tab-note" role="note">{tab.notice}</p>{/if}
    {@render children()}
  {/if}
{/snippet}

<style>
  .tab-note {
    margin: 0 0 12px;
    padding: 8px 12px;
    border-left: 3px solid var(--warn);
    background: var(--panel-2);
    border-radius: 4px;
    font-size: 0.86rem;
  }
  fieldset.read-only { border: 0; margin: 0; padding: 0; min-inline-size: 0; }
</style>
