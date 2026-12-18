<script>
  import PageTabs from '../PageTabs.svelte';
  import PageHeader from '../PageHeader.svelte';
  import { icons } from '../icons.svelte.js';
  import AiStatus from './AiStatus.svelte';
  import AiThreats from './AiThreats.svelte';
  import AiTuning from './AiTuning.svelte';
  import AiVerdicts from './AiVerdicts.svelte';
  import AiSettings from './AiSettings.svelte';
  import AiSynced from './AiSynced.svelte';
  import { ha, isBackup } from '../ha.svelte.js';

  // `canEdit` is false for read-only accounts, who get no Settings tab.
  let { canEdit = true, onShowQueries = null } = $props();
  let settingsPage = $state();
  let threatsPage = $state();
  let tuningPage = $state();
  let engineeringTab = $state("threshold");
  export function allowNavigation() {
    return (settingsPage?.allowNavigation() ?? true) && (threatsPage?.allowNavigation() ?? true) && (tuningPage?.allowNavigation() ?? true);
  }

  // The AI page groups the scanner overview and the per-domain verdicts as
  // tabs (same pattern as Settings and Logs).
  const TABS = [
    {
      id: 'scanner',
      label: 'Overview',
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
      label: 'Engineering',
      tagline: 'Evaluate thresholds and calibration, manage the primary AI models, review outside evidence, and configure optional Ollama.',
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
    if (id !== tab && !allowNavigation()) return;
    tab = id;
    pageTabs?.focusTab(id);
  }
</script>

<PageHeader icon={icons.ai} title="AI" tagline={current.tagline} />

<PageTabs label="AI" tabs={tabs} active={current.id} onSelect={selectTab} bind:this={pageTabs}>
  {#if current.id === 'scanner'}
    <AiStatus onOpenThreats={() => selectTab('threats')} onOpenThreshold={() => { engineeringTab = 'threshold'; selectTab('tuning'); }} />
  {:else if current.id === 'settings'}
    <AiSettings bind:this={settingsPage} onOpenThreshold={() => { engineeringTab = 'threshold'; selectTab('tuning'); }} />
  {:else if current.id === 'threats'}
    {#if isBackup(ha.status)}<AiSynced />{/if}
    <AiThreats bind:this={threatsPage} {canEdit} {onShowQueries} />
  {:else if current.id === 'tuning'}
    <AiTuning bind:this={tuningPage} bind:tab={engineeringTab} onOpenSettings={canEdit ? () => selectTab('settings') : null} />
  {:else}
    <AiVerdicts />
  {/if}
</PageTabs>
