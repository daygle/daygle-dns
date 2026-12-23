import { markAsShown } from '../shownItems.js';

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

// The label settings to save: `saved` (the settings as they are now) with
// the labels ticked and unticked since the page showed `loaded`. An unticked
// label becomes a removal as well, because leaving it off the list does not
// turn a built-in family off. Labels nobody touched are left alone, so an
// implicit one (binary-threat, a built-in family) is not made explicit.
export function changedThreatLabels(saved, loaded, form) {
  const lower = labels => (labels || []).map(l => l.toLowerCase());
  const [was, now] = [lower(loaded), lower(form)];
  const added = now.filter(l => !was.includes(l));
  const withdrawn = was.filter(l => !now.includes(l));
  const kept = lower(activeThreatLabels(saved)).filter(l => !withdrawn.includes(l));
  const removals = lower(saved?.auto_block_removals).filter(l => !added.includes(l));
  return {
    auto_block_categories: [...new Set([...kept, ...added])],
    auto_block_removals: [...new Set([...removals, ...withdrawn])],
  };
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
    starter: active && status.binary_backend_can_block === false,
    restricted: authority?.enabled && ['monitor', 'propose'].includes(stage),
  };
}

// The evidence in `saved` that adding `names` with this label would give the
// other one. Names are compared as the server stores them.
export function relabelled(saved, names, threat) {
  const stored = (name) => {
    const bare = name.trim().replace(/\.+$/, '').toLowerCase();
    try { return new URL(`http://${bare}`).hostname; } catch { return bare; }
  };
  const typed = new Set(names.map(stored));
  return saved.filter((e) => e.threat !== threat && typed.has(e.domain)).map((e) => e.domain);
}

// The correction and optional relabel are two distinct API writes. Never
// present a partial success as a failed correction, or retry the first write.
// `check` (see `api.aiOverride`) is for the first of the two changes; the
// second goes ahead only on top of it.
export async function correctFinding(override, domain, reason, category, check) {
  await override(domain, 'not_threat', { reason, check });
  if (category) {
    try {
      await override(domain, 'category', { category, check: markAsShown({ not_threat: true }) });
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
