<script>
  import PageTabs from '../PageTabs.svelte';
  import PageHeader from '../PageHeader.svelte';
  import { icons } from '../icons.svelte.js';
  import AiStatus from './AiStatus.svelte';
  import AiThreats from './AiThreats.svelte';
  import AiTuning from './AiTuning.svelte';
  import AiVerdicts from './AiVerdicts.svelte';
  import AiSettings from './AiSettings.svelte';
  import AiLlm from './AiLlm.svelte';
  import AiSynced from './AiSynced.svelte';
  import { ha, isBackup } from '../ha.svelte.js';

  // `canEdit` is false for read-only accounts, who get no Settings tab.
  let { canEdit = true } = $props();

  // The AI page groups the scanner overview and the per-domain verdicts as
  // tabs (same pattern as Settings and Logs).
  const TABS = [
    {
      id: 'scanner',
      label: 'Scanner',
      tagline:
        'Sorts the domains your network looks up into categories and spots threats, in the background. Train mode only records; Enforce mode also blocks threats.',
    },
    {
      id: 'classifications',
      label: 'Classifications',
      tagline:
        'Every domain the scanner has categorized, newest first. Pick a different category to relabel one; your label sticks, and a threat label makes it a threat.',
    },
    {
      id: 'threats',
      label: 'Threats',
      tagline:
        'Domains flagged as threats, most confident first. Choose which labels count as threats, check why a domain is or is not blocked, correct mistakes, and manage the domains the AI never blocks.',
    },
    {
      id: 'tuning',
      label: 'Tuning',
      tagline:
        'How the scanner judges: the block threshold, what the model learns from, the evidence it checks against, and the model files. Nothing here changes enforcement until you apply it.',
    },
    {
      id: 'llm',
      label: 'Language Model',
      tagline:
        'An optional local language model (Ollama) that reads the pages the AI fetched, for the domains it is least sure of. Install it, pick and update models, and update Ollama here.',
    },
    {
      id: 'settings',
      label: 'Settings',
      tagline:
        'How often the scanner runs, and how confident it must be before it blocks.',
      edit: true,
    },
  ];
  const tabs = $derived(TABS.filter((t) => canEdit || !t.edit));

  let tab = $state('scanner');
  const current = $derived(tabs.find((t) => t.id === tab) || tabs[0]);

  let pageTabs = $state();
  function selectTab(id) {
    tab = id;
    pageTabs?.focusTab(id);
  }
</script>

<PageHeader icon={icons.ai} title="AI" tagline={current.tagline} />

<PageTabs label="AI" tabs={tabs} active={current.id} onSelect={(id) => (tab = id)} bind:this={pageTabs}>
  {#if current.id === 'scanner'}
    <AiStatus onOpenThreats={() => selectTab('threats')} />
  {:else if current.id === 'settings'}
    <AiSettings />
  {:else if current.id === 'threats'}
    {#if isBackup(ha.status)}<AiSynced />{/if}
    <AiThreats />
  {:else if current.id === 'tuning'}
    <AiTuning />
  {:else if current.id === 'llm'}
    <AiLlm />
  {:else}
    <AiVerdicts />
  {/if}
</PageTabs>
