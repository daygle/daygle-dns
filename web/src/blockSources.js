import { titleCase } from './aiLabels.js';

// What can block a query, as the query log and the Domain Check tool name
// it (the server's `block.source` / check `source` values).
export const BLOCK_SOURCES = [
  ['blocklist_source', 'Blocklists'],
  ['blocklist', 'Custom Block'],
  ['allowlist', 'Custom Allow'],
  ['group', 'Filtering Group'],
  ['service', 'Blocked Service'],
  ['security', 'Security Category'],
  ['privacy', 'Privacy'],
  ['tld', 'Blocked TLD'],
  ['local_address', 'Local Network Address'],
  ['payload', 'DNS Payload Limit'],
  ['group_blocklist', 'Group Blocklist'],
  ['ai', 'AI Scanner'],
  ['rpz', 'Response Policy Zone'],
  ['cname', 'CNAME Inspection'],
  ['denied_network', 'Denied Network'],
  ['listener', 'Listener Access'],
  ['aaaa_filter', 'Filter AAAA'],
  ['client_rule', 'Client Rule'],
  ['safe_search', 'Safe Search'],
  ['plugin', 'Plugin'],
];

const LABELS = Object.fromEntries(BLOCK_SOURCES);

export function blockSourceLabel(source) {
  return LABELS[source] || (source ? source.replaceAll('_', ' ') : '-');
}

// What a block's `matched` value is, by source, so it reads as
// "category ads" or "list OISD" rather than a bare word.
const MATCHED_KINDS = {
  ai: 'category',
  security: 'category',
  privacy: 'category',
  service: 'service',
  blocklist_source: 'list',
  group_blocklist: 'list',
  rpz: 'zone',
  cname: 'via',
  tld: 'TLD',
  group: 'entry',
  blocklist: 'entry',
  local_address: 'address',
};

// What matched, as shown: AI categories in the category lists' casing.
export function matchedValue(source, matched) {
  return source === 'ai' && matched ? titleCase(matched) : matched;
}

// "category ads", "list OISD", or the bare value when the kind is unknown.
export function matchedLabel(source, matched) {
  if (!matched) return '';
  // AI categories are stored lower-case ("ads", "real-estate"); show them
  // as the category lists name them ("Ads", "Real Estate").
  const value = matchedValue(source, matched);
  const kind = MATCHED_KINDS[source];
  return kind ? `${kind} ${value}` : value;
}

// The filtering group a block names. AI blocks logged by earlier versions
// carry the placeholder group "ai"; their real group is only in the reason.
export function blockGroup(block) {
  if (!block) return null;
  if (block.source === 'ai' && block.group === 'ai') {
    return /group '([^']+)'\)\s*$/.exec(block.reason || '')?.[1] ?? null;
  }
  return block.group || null;
}

// A reason or check detail without the domain it is about, for places that
// already show the domain: "'x.com' blocked by ..." reads "Blocked by ...".
export function withoutDomain(text, domain) {
  if (!text || !domain) return text || '';
  const lower = text.toLowerCase();
  const name = domain.toLowerCase();
  for (const prefix of [`'${name}'`, name]) {
    if (!lower.startsWith(prefix)) continue;
    const rest = text.slice(prefix.length);
    const out = rest.trimStart();
    // Only a whole name followed by a space: not a longer name it begins.
    if (out === rest || !out) continue;
    return out.charAt(0).toUpperCase() + out.slice(1);
  }
  return text;
}
