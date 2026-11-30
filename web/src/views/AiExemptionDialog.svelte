<script>
  import Modal from '../Modal.svelte';

  const REASONS = [
    'False Positive',
    'Required Service',
    'Trusted Domain',
    'Testing',
    'Other',
  ];

  let { domain, onCancel, onConfirm } = $props();
  let reason = $state('');
</script>

<Modal labelledBy="exemption-title" describedBy="exemption-desc" width={520} onDismiss={() => onCancel()}>
  <div class="spread modal-title">
    <h3 id="exemption-title" style="margin: 0">Exempt Domain</h3>
    <button class="secondary" style="padding: 2px 10px" onclick={onCancel} aria-label="Close">✕</button>
  </div>
  <p class="muted" id="exemption-desc">The AI will never block {domain} or its subdomains.</p>
  <label class="reason-label">
    <span>Reason</span>
    <select bind:value={reason} required>
      <option value="" disabled>Select a reason</option>
      {#each REASONS as option (option)}
        <option value={option}>{option}</option>
      {/each}
    </select>
  </label>
  <div class="actions">
    <button class="secondary" onclick={onCancel}>Cancel</button>
    <button onclick={() => onConfirm(reason)} disabled={!reason}>Exempt Domain</button>
  </div>
</Modal>

<style>
  .modal-title { margin-bottom: 12px; }
  .reason-label { display: flex; flex-direction: column; gap: 5px; color: var(--muted); font-size: 0.85rem; }
  .reason-label select { width: 100%; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 18px; }
</style>
