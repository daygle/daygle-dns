<script>
  import PageTabs from '../PageTabs.svelte';
  import AiThresholdTrials from './AiThresholdTrials.svelte';
  import AiCalibration from './AiCalibration.svelte';
  import AiModelMaintenance from './AiModelMaintenance.svelte';
  import AiOutsideEvidence from './AiOutsideEvidence.svelte';
  import AiModels from './AiModels.svelte';
  import AiLlm from './AiLlm.svelte';
  let { tab = $bindable('threshold'), onOpenSettings = null } = $props();
  let llmPage = $state();
  let trials = $state();
  let calibration = $state();
  export function allowNavigation() {
    return llmPage?.allowNavigation() ?? true;
  }
  function selectTab(id) {
    if (id === tab || allowNavigation()) tab = id;
  }
  const tabs = [
    { id: 'threshold', label: 'Threshold & Calibration' },
    { id: 'models', label: 'Primary Models' },
    { id: 'evidence', label: 'Outside Evidence' },
    { id: 'llm', label: 'Ollama (Optional)' },
  ];
</script>

<PageTabs label="AI engineering" {tabs} active={tab} onSelect={selectTab}>
  {#if tab === 'threshold'}
    {#if onOpenSettings}<p class="muted small">Trials propose a threshold; <button class="link" onclick={onOpenSettings}>AI Settings</button> lets you set it manually.</p>{/if}
    <AiThresholdTrials bind:this={trials} onchanged={() => calibration?.loadCalibration()} />
    <AiCalibration bind:this={calibration} onchanged={() => trials?.loadThreshold()} />
  {:else if tab === 'models'}
    <p class="muted small">These are the primary domain classification and threat detection models, not Ollama.</p>
    <AiModelMaintenance />
    <AiModels />
  {:else if tab === 'evidence'}
    <AiOutsideEvidence />
  {:else}
    <p class="muted small">Ollama is optional page-reading assistance, not the primary domain model.</p>
    <AiLlm bind:this={llmPage} />
  {/if}
</PageTabs>
