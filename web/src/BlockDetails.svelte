<script>
  import Modal from './Modal.svelte';
  import DomainCheck from './DomainCheck.svelte';

  // The Block Details dialog of the Query Log and the dashboard's Top
  // Blocked list: `entry` is the blocked query-log row being explained, or
  // null when none was found for `domain` (`note` says why).
  let { entry = null, domain = '', note = '', onClose } = $props();
  const name = $derived(entry?.qname || domain);
</script>

<Modal labelledBy="block-details-title" width={900} onDismiss={onClose}>
  <div class="head">
    <div class="titles">
      <h3 id="block-details-title">Block Details</h3>
      <code class="domain">{name}</code>
    </div>
    <button class="secondary close" onclick={onClose} aria-label="Close">✕</button>
  </div>
  <DomainCheck {entry} {domain} {note} />
</Modal>

<style>
  .head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 12px; }
  .titles { min-width: 0; }
  h3 { margin: 0 0 2px; }
  .domain { display: block; font-size: 1rem; overflow-wrap: anywhere; }
  .close { padding: 2px 10px; flex: 0 0 auto; }
</style>
