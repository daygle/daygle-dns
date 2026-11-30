<script>
  import { onMount } from 'svelte';

  let { labelledBy, describedBy, width = 640, onDismiss, children } = $props();
  let dialog = $state();

  onMount(() => {
    const opener = document.activeElement;
    dialog.showModal();
    return () => {
      dialog.close();
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  });

  function cancel(event) {
    event.preventDefault();
    onDismiss();
  }

  let pointerOnBackdrop = false;
</script>

<dialog
  class="card modal"
  bind:this={dialog}
  aria-labelledby={labelledBy}
  aria-describedby={describedBy}
  style:--modal-width={`${width}px`}
  oncancel={cancel}
  onpointerdown={(event) => (pointerOnBackdrop = event.target === dialog)}
  onclick={(event) => {
    if (pointerOnBackdrop && event.target === dialog) onDismiss();
    pointerOnBackdrop = false;
  }}
>
  <div class="content">
    {@render children()}
  </div>
</dialog>

<style>
  .modal {
    width: min(var(--modal-width), calc(100% - 24px));
    max-height: calc(100dvh - 24px);
    padding: 0;
    color: var(--text);
    overflow: auto;
    overscroll-behavior: contain;
    box-shadow: var(--shadow);
  }
  .modal::backdrop { background: rgb(0 0 0 / 0.65); }
  .content { padding: var(--card-padding); }
</style>
