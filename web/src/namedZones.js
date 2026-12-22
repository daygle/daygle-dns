// The stub zones and conditional forwarders of the Zones page: lists kept in
// the settings and saved whole.
const key = (name) => name.trim().replace(/\.$/, '').toLowerCase();

// `list` with `zone` in it: in place of the zone called `editing`, or added
// when `editing` is null. Null when another zone already has that name.
export function withNamedZone(list, zone, editing = null) {
  const others = editing === null ? [...list] : list.filter((z) => key(z.name) !== key(editing));
  if (others.some((z) => key(z.name) === key(zone.name))) return null;
  return [...others, zone];
}
