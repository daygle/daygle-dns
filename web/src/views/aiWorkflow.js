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
