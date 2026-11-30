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
      {#if active === tab.id}{@render children()}{/if}
    </div>
  {/each}
{:else}
  {@render children()}
{/if}
