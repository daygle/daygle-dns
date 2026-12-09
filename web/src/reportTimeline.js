const HOUR = 3600 * 1000;

// The server reports a rolling window, not a set of whole UTC hours.
// Keep the partial first bucket and aggregate using the displayed date.
export function reportBuckets(report, hours, { date, time, dateTime }) {
  const start = Date.parse(report.since);
  if (!Number.isFinite(start) || !Number.isFinite(hours) || hours < 1) return [];

  const timeline = report.timeline || [];
  const byHour = new Map(timeline.map((h) => [Date.parse(h.hour), h]));
  const first = Math.floor(start / HOUR) * HOUR;
  const snapshotEnd = Math.floor((start + hours * HOUR) / HOUR) * HOUR;
  // Rows can arrive between computing the cutoff and reading the log.
  const lastHour = Date.parse(timeline.at(-1)?.hour);
  const end = Number.isFinite(lastHour) ? Math.max(snapshotEnd, lastHour) : snapshotEnd;
  const daily = hours > 48;
  const out = [];
  for (let t = first; t <= end; t += HOUR) {
    const h = byHour.get(t);
    const label = daily ? date(t) : time(t);
    const last = out.at(-1);
    if (daily && last?.label === label) {
      last.queries += h?.queries || 0;
      last.blocked += h?.blocked || 0;
    } else {
      out.push({ key: t, label, title: daily ? label : dateTime(t), queries: h?.queries || 0, blocked: h?.blocked || 0 });
    }
  }
  return out;
}
