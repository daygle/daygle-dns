<script>
  import AiThresholdTrials from './AiThresholdTrials.svelte';
  import AiModelMaintenance from './AiModelMaintenance.svelte';
  import AiOutsideEvidence from './AiOutsideEvidence.svelte';
  import AiModels from './AiModels.svelte';

  // Everything that changes how the scanner judges: the block threshold, what
  // it learns from, the evidence it checks against, and the model files. None
  // of these changes enforcement on its own.
</script>

<AiThresholdTrials />
<AiModelMaintenance />
<AiOutsideEvidence />
<AiModels />
