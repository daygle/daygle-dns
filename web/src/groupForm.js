// The filtering group dialog's form: from a group as the API gives it, back
// to what the API takes, and on top of what was saved elsewhere meanwhile.
import { conflictOf, keepTogether, withChanges } from './savedForms.js';

export const DEFAULT_ID = 'default';

// The sections a group can take from the Default group, in the editor's
// order. List sections can also add their own entries to the Default's.
export const SECTIONS = [
  { key: 'response', label: 'Blocked Response', list: false, fields: ['response'] },
  {
    key: 'security', label: 'Security', list: true,
    fields: ['blocked_security', 'blocked_tlds', 'block_local_addresses', 'limit_payloads'],
  },
  { key: 'privacy', label: 'Privacy', list: true, fields: ['blocked_security'] },
  { key: 'services', label: 'Blocked Services', list: true, fields: ['blocked_services'] },
  { key: 'categories', label: 'Blocked Categories', list: true, fields: ['blocked_categories'] },
  { key: 'blocklists', label: 'Blocklists', list: true, fields: ['blocklists'] },
  { key: 'ai', label: 'AI Threat Blocking', list: false, fields: ['ai_mode'] },
  { key: 'safe_search', label: 'Safe Search', list: false, fields: ['safe_search', 'youtube_restricted'] },
  { key: 'rules', label: 'Custom Rules', list: true, fields: ['allow', 'block', 'allow_regex', 'block_regex'] },
];

// How a stored group uses a section (the API spells every mode out).
export function groupMode(g, key) {
  if (g.id === DEFAULT_ID) return 'override';
  const m = g.sections?.[key] || 'default';
  const list = SECTIONS.find((s) => s.key === key)?.list;
  return m === 'add' && !list ? 'override' : m;
}

// Split a textarea into a trimmed list on newlines or commas.
function parseList(text) {
  return (text || '')
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// Split a regex textarea on newlines only: a comma is part of a pattern
// (`\d{1,3}`), not a separator.
function parseLines(text) {
  return (text || '')
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function formOf(group) {
  return {
    id: group.id,
    name: group.name,
    enabled: group.enabled,
    clients: [...group.clients],
    allow: group.allow.join('\n'),
    block: group.block.join('\n'),
    allow_regex: group.allow_regex.join('\n'),
    block_regex: group.block_regex.join('\n'),
    blocklists: [...(group.blocklists || [])],
    responseKind: group.response?.kind || 'nx_domain',
    redirectAddr: group.response?.address || '0.0.0.0',
    ai_mode: group.ai_mode || 'inherit',
    safe_search: !!group.safe_search,
    youtube_restricted: !!group.youtube_restricted,
    schedule: (group.schedule || []).map((w) => ({ ...w, days: [...(w.days || [])] })),
    blocked_services: [...(group.blocked_services || [])],
    blocked_categories: [...(group.blocked_categories || [])],
    blocked_security: [...(group.blocked_security || [])],
    blocked_tlds: (group.blocked_tlds || []).map((t) => `.${t.replace(/^\./, '')}`).join('\n'),
    block_local_addresses: !!group.block_local_addresses,
    limit_payloads: !!group.limit_payloads,
    isDefault: group.id === DEFAULT_ID,
    sections: Object.fromEntries(SECTIONS.map((s) => [s.key, groupMode(group, s.key)])),
  };
}

export function bodyOf(form) {
  return {
    // The id makes this an edit of that group, so renaming it works.
    id: form.id,
    name: form.name.trim(),
    enabled: form.enabled,
    clients: [...form.clients],
    allow: parseList(form.allow),
    block: parseList(form.block),
    allow_regex: parseLines(form.allow_regex),
    block_regex: parseLines(form.block_regex),
    blocklists: form.blocklists,
    response: form.responseKind === 'redirect'
      ? { kind: 'redirect', address: form.redirectAddr.trim() }
      : { kind: form.responseKind },
    ai_mode: form.ai_mode === 'inherit' ? null : form.ai_mode,
    safe_search: form.safe_search,
    youtube_restricted: form.youtube_restricted,
    schedule: form.schedule,
    blocked_services: form.blocked_services,
    blocked_categories: form.blocked_categories,
    blocked_security: form.blocked_security,
    blocked_tlds: parseList(form.blocked_tlds),
    block_local_addresses: form.block_local_addresses,
    limit_payloads: form.limit_payloads,
    sections: form.isDefault ? null : form.sections,
  };
}

// The changes `mine` made to `was`, on top of `saved` (all three as the API
// takes them): `next` to save, unless there is a `conflict`.
export function onTopOf(saved, was, mine) {
  // Each section's mode as a field of its own beside the section's settings.
  const modeKey = (key) => `${key}_section`;
  const flat = ({ sections, ...body }) => ({
    ...body,
    ...Object.fromEntries(Object.entries(sections || {}).map(([key, m]) => [modeKey(key), m])),
  });
  const [s, w, m] = [saved, was, mine].map(flat);
  const together = [
    // An empty client list covers every client, so two people each taking
    // one out must not add up to that.
    ['clients'],
    // What a section holds only counts in some modes: once either side
    // changed the mode, neither's settings are mixed with the other's.
    ...SECTIONS
      .filter(({ key, list }) => !list || [s, m].some((x) => x[modeKey(key)] !== w[modeKey(key)]))
      .map(({ key, fields }) => [modeKey(key), ...fields]),
  ];
  const conflict = conflictOf(s, w, m, ...together);
  const next = keepTogether(withChanges(s, w, m), w, m, ...together);
  const sections = mine.sections
    && Object.fromEntries(Object.keys(mine.sections).map((key) => [key, next[modeKey(key)]]));
  return { conflict, next: { ...Object.fromEntries(Object.keys(mine).map((k) => [k, next[k]])), sections } };
}
