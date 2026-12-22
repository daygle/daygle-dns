// Lists kept in the settings and saved whole. A page applies its one change
// to the list as saved now, not as it was when the page opened, so a change
// made elsewhere in between survives. Each function returns a new list, or
// throws what to tell the user.
const same = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();

function indexOf(list, name) {
  const at = list.findIndex((x) => x.name === name);
  if (at < 0) throw new Error(`"${name}" is no longer in the list: it was renamed or deleted elsewhere.`);
  return at;
}

// `list` with `item` in place of `original` (as it was when editing began).
// With no `original` it is added: below the one called `below`, or last.
export function withItem(list, item, original = null, below = null) {
  const at = original ? indexOf(list, original.name) : -1;
  if (original && JSON.stringify(list[at]) !== JSON.stringify(original)) {
    throw new Error(`"${original.name}" was changed elsewhere since you opened it. Close this and open it again to see the change.`);
  }
  if (list.some((x, i) => i !== at && same(x.name, item.name))) {
    throw new Error(`"${item.name}" already exists.`);
  }
  const next = [...list];
  const above = list.findIndex((x) => x.name === below);
  if (original) next[at] = item;
  else next.splice(above < 0 ? list.length : above + 1, 0, item);
  return next;
}

export function withoutItem(list, name) {
  return list.filter((x) => x.name !== name);
}

// The item called `name` moved `by` places, staying within the list.
export function movedItem(list, name, by) {
  const from = indexOf(list, name);
  const next = [...list];
  const [item] = next.splice(from, 1);
  next.splice(Math.max(0, from + by), 0, item);
  return next;
}

// `saved` with what `form` changed since it was filled in from `loaded`: the
// fields that differ and, in a list, the entries added and removed.
export function withChanges(saved, loaded, form) {
  const next = { ...saved };
  for (const [k, now] of Object.entries(form)) {
    if (!Array.isArray(now)) {
      if (now !== loaded[k]) next[k] = now;
      continue;
    }
    const kept = saved[k].filter((x) => now.includes(x) || !loaded[k].includes(x));
    const added = now.filter((x) => !loaded[k].includes(x) && !kept.includes(x));
    next[k] = [...kept, ...added];
  }
  return next;
}

// A domain as the lists compare it.
export const domainKey = (d) => d.trim().toLowerCase().replace(/\.$/, '');

// The domains in `wanted` that are not in `list`, each once.
export function newDomains(list, wanted) {
  const have = new Set(list.map(domainKey));
  return [...new Map(wanted.map((d) => [domainKey(d), d])).values()].filter((d) => !have.has(domainKey(d)));
}
