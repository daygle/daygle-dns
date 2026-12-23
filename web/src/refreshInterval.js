// How often a blocklist source is fetched, in seconds.
const PRESETS = [3600, 6 * 3600, 12 * 3600, 24 * 3600, 3 * 86400, 7 * 86400];

const count = (n, unit) => `${n} ${unit}${n === 1 ? '' : 's'}`;

// 86400 -> "24 Hours", 259200 -> "3 Days", 900 -> "15 Minutes".
export function intervalLabel(secs) {
  if (secs % 86400 === 0 && secs > 86400) return count(secs / 86400, 'Day');
  if (secs % 3600 === 0) return count(secs / 3600, 'Hour');
  if (secs % 60 === 0) return count(secs / 60, 'Minute');
  return count(secs, 'Second');
}

// The choices for a source now fetched every `secs`: the usual ones, and its
// own (set in the config file or through the API) so that saving keeps it.
export function intervalOptions(secs) {
  return [...new Set([...PRESETS, secs])].sort((a, b) => a - b);
}
