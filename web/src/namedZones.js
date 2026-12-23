// The stub zones and conditional forwarders of the Zones page: lists kept in
// the settings and saved whole.
const key = (name) => name.trim().replace(/\.$/, '').toLowerCase();

// `list` with `zone` in it: in place of `editing` (the zone as it was when
// editing began), or added when that is null. Null when another zone already
// has that name.
export function withNamedZone(list, zone, editing = null) {
  if (editing !== null) {
    const now = list.find((z) => key(z.name) === key(editing.name));
    if (JSON.stringify(now) !== JSON.stringify(editing)) {
      throw new Error(`${editing.name} was ${now ? 'changed' : 'deleted'} elsewhere since you opened it. Close this and open it again to see the change.`);
    }
  }
  const others = editing === null ? [...list] : list.filter((z) => key(z.name) !== key(editing.name));
  if (others.some((z) => key(z.name) === key(zone.name))) return null;
  return [...others, zone];
}
