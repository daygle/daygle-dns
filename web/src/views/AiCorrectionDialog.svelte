<script>
  import Modal from '../Modal.svelte';
  import { titleCase } from '../aiLabels.js';

  const REASONS = [
    'Misclassified',
    'Wrong Domain',
    'Trusted Domain',
    'Testing',
    'Other',
  ];

  let { domain, categories = [], busy = false, onCancel, onConfirm } = $props();
  let reason = $state('');
  let category = $state('');
</script>

<Modal labelledBy="correction-title" describedBy="correction-desc" width={520} onDismiss={() => { if (!busy) onCancel(); }}>
  <div class="spread modal-title">
    <h3 id="correction-title" style="margin: 0">Mark as Not a Threat</h3>
    <button class="secondary" style="padding: 2px 10px" onclick={onCancel} disabled={busy} aria-label="Close">✕</button>
  </div>
  <p class="muted" id="correction-desc">
    {domain} will stop being auto-blocked by this threat detection. Other DNS rules may still block it. You can restore the detection later.
  </p>
  <label class="field">
    <span>Reason</span>
    <select aria-label="Reason" bind:value={reason} required disabled={busy}>
      <option value="" disabled>Select a reason</option>
      {#each REASONS as option (option)}
        <option value={option}>{option}</option>
      {/each}
    </select>
  </label>
  <label class="field">
    <span>Relabel As (optional)</span>
    <select aria-label="Relabel As (optional)" bind:value={category} disabled={busy}>
      <option value="">Keep the scanner's label</option>
      {#each categories as option (option)}
        <option value={option}>{titleCase(option)}</option>
      {/each}
    </select>
  </label>
  <div class="actions">
    <button class="secondary" onclick={onCancel} disabled={busy}>Cancel</button>
    <button onclick={() => onConfirm(reason, category)} disabled={!reason || busy}>{busy ? "Saving..." : "Mark Not a Threat"}</button>
  </div>
</Modal>

<style>
  .modal-title { margin-bottom: 12px; }
  .field { display: flex; flex-direction: column; gap: 5px; color: var(--muted); font-size: 0.85rem; margin-top: 10px; }
  .field select { width: 100%; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 18px; }
</style>
