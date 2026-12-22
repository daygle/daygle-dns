// Forms over the settings. Each remembers what it was filled in from, and a
// save puts only what was changed in it on top of the settings as saved now,
// so that a change made elsewhere in between survives.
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
  if (Array.isArray(form)) return mergedList(saved, loaded, form);
  if (isObject(form)) return withChanges(saved, loaded, form);
  return form;
}

// Entries added, removed and (when they are objects with a name) edited in
// `form`, applied to `saved`.
function mergedList(saved, loaded, form) {
  const key = (x) => (isObject(x) ? (x.name ?? x.domain).toLowerCase() : x);
  const find = (list, x) => list.find((y) => key(y) === key(x));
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

export function withSettingsChanges(saved, loaded, form) {
  const next = withChanges(saved, loaded, form);
  for (const [section, ...fields] of TIED) {
    keepTogether(next[section], loaded[section], form[section], fields);
  }
  return next;
}

// The fields (or sections) of `edited` that differ from `saved`.
export function changedFields(saved, edited) {
  return Object.fromEntries(Object.entries(edited).filter(([k, v]) => !same(v, saved[k])));
}

// Bring a form up to the settings as saved now (`config`), keeping what was
// changed in it. `read` gives its content by section, as the API takes it,
// and `fill` puts settings in it; it was last filled from `loadedConfig`,
// when `read` gave `loaded`. Returns the same for now: `saved`, and `next`
// with the changes, to be saved.
export function rebase({ read, fill, merge = withChanges }, loadedConfig, loaded, config) {
  const mine = plain(read());
  const sections = Object.keys(mine);
  // Nothing changed elsewhere: leave the form just as it was typed.
  if (sections.every((s) => same(config[s], loadedConfig[s]))) return { saved: loaded, next: mine };
  fill(config);
  const saved = plain(read());
  const next = merge(saved, loaded, mine);
  fill({ ...config, ...Object.fromEntries(sections.map((s) => [s, { ...config[s], ...next[s] }])) });
  return { saved, next };
}
