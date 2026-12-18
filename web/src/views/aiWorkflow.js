// Shared async and presentation rules for the AI console. Each mounted view
// owns its own request gate; closing a view invalidates all outstanding reads.
export function latestRequest() {
  let serial = 0;
  let closed = false;
  return {
    begin() {
      const id = ++serial;
      return () => !closed && id === serial;
    },
    invalidate() { ++serial; },
    close() { closed = true; ++serial; },
  };
}

export function canManageAi(user) {
  return user?.role !== 'viewer';
}

export function activeThreatLabels(status) {
  const labels = status?.active_threat_labels ?? status?.threat_labels;
  if (Array.isArray(labels)) return [...labels];
  const removed = new Set((status?.auto_block_removals || []).map(l => l.toLowerCase()));
  return (status?.auto_block_categories || []).filter(l => !removed.has(l.toLowerCase()));
}

export const binaryLabel = 'binary-threat';

// An implicit opt-in must survive a detector restart without becoming an
// explicit category just because an unrelated checkbox was saved.
export function binaryPreference(status) {
  const includesBinary = labels => labels?.some(l => l.toLowerCase() === binaryLabel) ?? false;
  const active = status.binary_detector_active ?? /^fasttext-binary(?:\+|$)/.test(status.threat_backend);
  const authority = status.authority;
  const stage = authority?.effective_stages?.model ?? authority?.model_stage;
  return {
    active,
    allowed: !includesBinary(status.auto_block_removals),
    listed: includesBinary(status.auto_block_categories),
    starter: active && status.binary_backend_can_block === false,
    restricted: authority?.enabled && ['monitor', 'propose'].includes(stage),
  };
}

// The correction and optional relabel are two distinct API writes. Never
// present a partial success as a failed correction, or retry the first write.
export async function correctFinding(override, domain, reason, category) {
  await override(domain, 'not_threat', reason);
  if (category) {
    try {
      await override(domain, 'category', '', category);
    } catch (error) {
      return { partial: true, error };
    }
  }
  return { partial: false };
}

export function explainEligibility(result) {
  if (result.blocked === true) return 'Threat Block Eligible';
  if (result.category_blocking_groups?.length) return 'Category Block Eligible';
  if (result.blocked === false) return 'No Global AI Block Match';
  return 'Eligibility Unknown';
}


// The log endpoint accepts substring filters. Pick only an exact normalized
// hostname from the newest-first results; never attribute a subdomain's or
// unrelated suffix's DNS outcome to the requested name.
export function latestExactQuery(entries, domain) {
  const normalize = name => String(name || '').toLowerCase().replace(/\.$/, '');
  return (entries || []).find(row => normalize(row.qname) === normalize(domain)) ?? null;
}
