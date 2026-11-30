<script>
  let { icon, title, lead, tagline } = $props();
</script>

<header class="hero card">
  {#if icon}
    <span class="hero-mark" aria-hidden="true">
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="2"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <path d={icon} />
      </svg>
    </span>
  {/if}

  <div class="copy">
    <h1>{title}</h1>
    {#if lead}
      {#if typeof lead === 'function'}
        <div class="lead">{@render lead()}</div>
      {:else}
        <p class="lead">{lead}</p>
      {/if}
    {/if}
    {#if tagline}
      {#if typeof tagline === 'function'}
        <p class="muted">{@render tagline()}</p>
      {:else}
        <p class="muted">{tagline}</p>
      {/if}
    {/if}
  </div>
</header>

<style>
  .hero {
    display: flex;
    gap: 16px;
    align-items: flex-start;
    margin-bottom: 18px;
  }
  .hero-mark {
    flex: 0 0 auto;
    width: 52px;
    height: 52px;
    border-radius: 12px;
    background: var(--accent-subtle);
    color: var(--accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .hero-mark svg {
    width: 28px;
    height: 28px;
  }
  .copy { min-width: 0; max-width: 85ch; overflow-wrap: anywhere; }
  .hero h1 {
    margin: 0;
    font-size: clamp(1.25rem, 1rem + 1vw, 1.55rem);
    line-height: 1.2;
  }
  .lead {
    font-size: 1.02rem;
    line-height: 1.5;
    margin: 6px 0 0;
  }
  .hero .muted {
    margin: 4px 0 0;
    font-size: 0.9rem;
    line-height: 1.5;
  }
  @media (max-width: 600px) {
    .hero { gap: 10px; }
    .hero-mark { width: 36px; height: 36px; border-radius: 8px; }
    .hero-mark svg { width: 22px; height: 22px; }
  }
</style>
