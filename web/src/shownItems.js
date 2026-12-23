// Actions that take effect at once, such as deleting an item: they are for
// the item as the list shows it, not for what it became in the meantime.
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// What changes by itself, or says how an item is used, and not what it is.
const PASSING = new Set([
  'expires', 'in_use', 'last_attempt', 'last_error', 'last_login_at', 'last_modified_at',
  'last_seen_at', 'last_used_at', 'position', 'preferences', 'serial', 'state', 'status', 'updated_at', 'used_by',
]);

// The rest as text, the same in whichever order the server gave the fields:
// a list and the item on its own may differ in that.
const lasting = (value) => JSON.stringify(value, (key, v) => {
  if (PASSING.has(key)) return undefined;
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return v;
  return Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)));
});

// Returns a check for `api.js`: it throws when `now`, the item as just read,
// is no longer what the list shows (`shown`). The fields they both have
// count.
export function asShown(what, shown) {
  return (now) => {
    const changed = Object.keys(shown)
      .filter((k) => k in now && !PASSING.has(k) && lasting(now[k]) !== lasting(shown[k]));
    if (changed.length === 0) return;
    throw new Error(`The ${what} was changed elsewhere in the meantime (${changed.join(', ').replaceAll('_', ' ')}). `
      + 'It is shown here as it is now and nothing was done: try again to go ahead.');
  };
}

// `asShown` for what the operator said about a domain, by its row in one of the
// AI's lists. Without a row there is nothing to compare with.
export function markAsShown(row) {
  const shown = {};
  // Only the list of decisions has theirs: `reason` in the others is the model's.
  const fields = row && 'action' in row ? ['action', 'reason', 'created_at'] : ['overridden', 'not_threat'];
  for (const key of fields) {
    if (row && key in row) shown[key] = row[key];
  }
  if (row && 'category_override' in row) shown.category = row.category_override ?? null;
  else if (row && 'category_overridden' in row) shown.category = row.category_overridden ? row.category : null;
  const check = asShown('decision on this domain', shown);
  return (now) => check({ ...now, overridden: now.action === 'allow', not_threat: now.action === 'not_threat' });
}

// Throws when the item with this `id` does not have the same neighbour in
// `now` as in `shown`, on the side it is to be moved to.
export function sameNeighbour(shown, now, id, direction) {
  const beside = (list) => {
    const i = list.findIndex((x) => x.id === id);
    return i < 0 ? null : (list[i + (direction === 'up' ? -1 : 1)]?.id ?? '');
  };
  if (same(beside(shown), beside(now))) return;
  throw new Error('The order was changed elsewhere in the meantime. '
    + 'It is shown here as it is now and nothing was moved: move it again to go ahead.');
}
