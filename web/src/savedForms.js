// Forms over the settings. Each remembers what it was filled in from, and a
// save puts only what was changed in it on top of the settings as saved now,
// so that a change made elsewhere in between survives. Where both changed the
// same setting, the save stops and says so.
const plain = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

// `saved` with what `form` changed since it was filled in from `loaded`.
// `form` may leave fields out: they stay as saved.
export function withChanges(saved, loaded, form) {
  const next = { ...saved };
  for (const [k, now] of Object.entries(form)) next[k] = merged(saved[k], loaded[k], now);
  return next;
}

function merged(saved, loaded, form) {
  if (same(form, loaded)) return plain(saved);
  if (same(saved, loaded)) return plain(form);
  if ([saved, loaded, form].every(hasKeys)) return mergedList(saved, loaded, form);
  if ([saved, loaded, form].every(isObject)) return withChanges(saved, loaded, form);
  return form;
}

// An error naming what was changed both in `form` and elsewhere, and not
// alike, or null. A form that throws it has taken in the settings as saved
// now, so saving again goes through. In `groups` are fields that only make
// sense together (see `keepTogether`).
export function conflictOf(saved, loaded, form, ...groups) {
  return conflictError(conflicting(saved, loaded, form, groups));
}

function conflictError(names) {
  if (names.length === 0) return null;
  return new Error(`Changed elsewhere too since you opened this page: ${names.join(', ').replaceAll('_', ' ')}. `
    + 'Your changes are still here and not saved yet: save again to keep yours, or reload the page to see the others.');
}

function conflicting(saved, loaded, form, groups) {
  const tied = groups.flatMap((fields) => {
    const differing = (a, b) => fields.filter((f) => !same(a[f], b[f]));
    const mine = differing(form, loaded).length > 0 && differing(form, saved).length > 0;
    return mine ? differing(saved, loaded) : [];
  });
  const single = Object.keys(form).filter((k) => !groups.flat().includes(k))
    .flatMap((k) => clashes(saved[k], loaded[k], form[k], k));
  return [...new Set([...tied, ...single])];
}

function clashes(saved, loaded, form, name) {
  if (same(form, loaded) || same(saved, loaded) || same(form, saved)) return [];
  const all = [saved, loaded, form];
  if (all.every(isObject)) {
    return Object.keys(form).flatMap((k) => clashes(saved[k], loaded[k], form[k], `${name} ${k}`));
  }
  if (all.every(hasKeys)) {
    // Entries are merged by name: only one that both changed is in the way.
    const names = new Set([...loaded, ...form].map(entryKey));
    return [...names].flatMap((n) => clashes(...all.map((list) => list.find((x) => entryKey(x) === n)), `${name} ${n}`));
  }
  return [name];
}

const entryKey = (x) => (isObject(x) ? (x.name ?? x.domain).toLowerCase() : x);

// Whether `list` can be merged entry by entry. One of objects without a name
// (schedule windows, answers) is taken as a whole.
const hasKeys = (list) => Array.isArray(list) && list.every((x) => !isObject(x) || (x.name ?? x.domain) !== undefined);

// Entries added, removed and (when they are objects with a name) edited in
// `form`, applied to `saved`.
function mergedList(saved, loaded, form) {
  const find = (list, x) => list.find((y) => entryKey(y) === entryKey(x));
  const kept = saved.flatMap((entry) => {
    const [was, now] = [find(loaded, entry), find(form, entry)];
    if (now === undefined) return was === undefined ? [entry] : [];
    if (!isObject(now) || was === undefined) return [now];
    // A field cleared in the form is left out of it.
    const cleared = Object.fromEntries(Object.keys(was).map((k) => [k, undefined]));
    return [withChanges(entry, was, { ...cleared, ...now })];
  });
  const added = form.filter((x) => find(saved, x) === undefined && !same(find(loaded, x), x));
  return [...kept, ...added];
}

// Fields that only make sense together: when `form` changed one of a group,
// all of the group is taken from it. Updates and returns `next`.
export function keepTogether(next, loaded, form, ...groups) {
  for (const fields of groups) {
    if (fields.every((f) => same(form[f], loaded[f]))) continue;
    for (const f of fields) next[f] = plain(form[f]);
  }
  return next;
}

// Such groups on the Settings page, by section.
const TIED = [
  ...['dot', 'doh', 'doq'].map((l) => [l, 'self_signed', 'certificate', 'cert_path', 'key_path']),
  ['web', 'http_enabled', 'https_enabled', 'redirect_http'],
  ['alerts', 'smtp_server', 'smtp_port', 'smtp_security', 'smtp_username', 'smtp_password'],
  ['log_export', 'url', 'format', 'authorization'],
  ['telemetry', 'endpoint', 'headers'],
];

export function settingsConflict(saved, loaded, form) {
  return conflictError(Object.keys(form).flatMap((section) => {
    const groups = TIED.filter(([s]) => s === section).map(([, ...fields]) => fields);
    return conflicting(saved[section], loaded[section], form[section], groups).map((name) => `${section} ${name}`);
  }));
}

export function withSettingsChanges(saved, loaded, form) {
  const next = withChanges(saved, loaded, form);
  for (const [section, ...fields] of TIED) {
    keepTogether(next[section], loaded[section], form[section], fields);
  }
  return next;
}

// A stored secret reads back as this, whichever it is. The settings come with
// a version of each one (`secret_versions`), so that a form can tell that it
// was replaced: secrets are compared with their version, and shown and saved
// without it.
export const REDACTED = '[redacted]';

export function withVersions(fields, versions) {
  return Object.fromEntries(Object.entries(fields)
    .map(([k, v]) => [k, v === REDACTED ? REDACTED + (versions?.[k] || '') : v]));
}

export function withoutVersions(fields) {
  return Object.fromEntries(Object.entries(fields)
    .map(([k, v]) => [k, typeof v === 'string' && v.startsWith(REDACTED) ? REDACTED : v]));
}

// The versions of the secrets in one section of the settings, by field.
export function versionsIn(config, section) {
  return Object.fromEntries(Object.entries(config.secret_versions || {})
    .filter(([name]) => name.startsWith(`${section}.`))
    .map(([name, version]) => [name.slice(section.length + 1), version]));
}

const bySection = (sections, change) => Object.fromEntries(Object.entries(sections)
  .map(([name, fields]) => [name, change(fields, name)]));

// The fields (or sections) of `edited` that differ from `saved`.
export function changedFields(saved, edited) {
  return Object.fromEntries(Object.entries(edited).filter(([k, v]) => !same(v, saved[k])));
}

// Bring a form up to the settings as saved now (`config`), keeping what was
// changed in it. `read` gives its content by section, as the API takes it,
// and `fill` puts settings in it; it was last filled from `loadedConfig`,
// when `read` gave `loaded`. Returns the same for now: `saved`, and `next`
// with the changes, to be saved unless there is a `conflict`.
export function rebase({ read, fill, merge = withChanges, conflictIn = conflictOf }, loadedConfig, loaded, config) {
  const mine = plain(read());
  const sections = Object.keys(mine);
  // Nothing changed elsewhere: leave the form just as it was typed.
  const unchanged = (s) => same(config[s], loadedConfig[s]) && same(versionsIn(config, s), versionsIn(loadedConfig, s));
  if (sections.every(unchanged)) return { saved: loaded, next: mine, conflict: null };
  fill(config);
  const saved = plain(read());
  const versionsOf = (from) => (fields, s) => withVersions(fields, versionsIn(from, s));
  const [theirs, was, edited] = [[saved, config], [loaded, loadedConfig], [mine, loadedConfig]]
    .map(([content, from]) => bySection(content, versionsOf(from)));
  const next = bySection(merge(theirs, was, edited), withoutVersions);
  const conflict = conflictIn(theirs, was, edited);
  fill({ ...config, ...Object.fromEntries(sections.map((s) => [s, { ...config[s], ...next[s] }])) });
  return { saved, next, conflict };
}
