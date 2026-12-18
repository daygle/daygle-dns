<script>
  let { notice = null, error = null } = $props();
</script>

{#if notice}<p role="status" class="notice">{notice}</p>{/if}
{#if error}<p role="alert" class="error">{error}</p>{/if}

<style>
  p { margin: 8px 0; overflow-wrap: anywhere; }
  .notice { color: var(--ok); }
  .error { color: var(--danger); }
</style>
