// Display helpers shared by the AI pages.

// The classification pipeline as the server names it ("heuristic",
// "fasttext", "fasttext+minilm-onnx") in plain words.
const BACKENDS = {
  heuristic: 'Built-In Heuristic Rules',
  fasttext: 'fastText Model',
  'fasttext-binary': 'Binary Name Model',
  starter: 'Starter (Monitor Only)',
  'minilm-onnx': 'MiniLM Verifier',
};

export function backendLabel(name) {
  if (!name) return '-';
  return name
    .split('+')
    .map((part) => BACKENDS[part] || part)
    .join(' + ');
}

// Which model found a threat, from the pipeline its verdict recorded: the
// binary threat detector, or the category model.
export function foundBy(name) {
  if (!name) return '-';
  if (name.startsWith('fasttext-binary')) {
    return name.split('+').includes('starter')
      ? 'Binary Threat Detector (Starter)'
      : 'Binary Threat Detector';
  }
  return 'Category Model';
}

// Category labels that are acronyms or have fixed casing, so they read
// "AI" and "CDN" rather than "Ai" and "Cdn".
const SPECIAL_CASE = {
  ai: 'AI',
  api: 'API',
  c2: 'C2',
  cdn: 'CDN',
  dns: 'DNS',
  iot: 'IoT',
  p2p: 'P2P',
  tld: 'TLD',
  url: 'URL',
  vpn: 'VPN',
};

// "phishing" -> "Phishing", "real-estate" -> "Real Estate", "ai" -> "AI".
export function titleCase(s) {
  if (!s) return s;
  // Split on the separators category labels use, never on spaces: this also
  // runs over free-text evidence, where only the first letter should change.
  return String(s)
    .split(/[-_]/)
    .map((w) => {
      const word = w.toLowerCase();
      if (SPECIAL_CASE[word]) return SPECIAL_CASE[word];
      // Plural acronyms keep the acronym's casing: "tlds" -> "TLDs".
      const singular = word.endsWith('s') ? SPECIAL_CASE[word.slice(0, -1)] : undefined;
      if (singular) return `${singular}s`;
      return w.charAt(0).toUpperCase() + w.slice(1);
    })
    .join(' ');
}

// A message the server wrote as a fragment ("the new model flagged ..."),
// shown as a sentence: first letter capitalized, ending in a full stop.
export function sentence(s) {
  const text = String(s ?? '').trim();
  if (!text) return text;
  const capitalized = text.charAt(0).toUpperCase() + text.slice(1);
  return /[.!?]$/.test(capitalized) ? capitalized : `${capitalized}.`;
}

// 0.995 -> "99.5%", 0.3 -> "30%". Rounded to one decimal first: values
// arrive as 32-bit floats (0.3 is 0.30000001), which showed as "30.0%".
export function percent(value) {
  const pct = Math.round(Number(value || 0) * 1000) / 10;
  return `${Number.isInteger(pct) ? pct : pct.toFixed(1)}%`;
}

// 604800 -> "7 Days", 300 -> "5 Minutes".
export function duration(secs) {
  // A setting the server did not send (older server, scanner off) would
  // otherwise read "undefined Seconds".
  if (typeof secs !== 'number' || !Number.isFinite(secs)) return '-';
  const units = [
    [86400, 'Day'],
    [3600, 'Hour'],
    [60, 'Minute'],
  ];
  for (const [size, unit] of units) {
    if (secs >= size && secs % size === 0) {
      const n = secs / size;
      return `${n} ${unit}${n === 1 ? '' : 's'}`;
    }
  }
  return `${secs} Second${secs === 1 ? '' : 's'}`;
}

// Scanner row statuses as the console names them.
export const STATUS_LABELS = {
  pending: 'Waiting',
  classified: 'Classified',
  skipped: 'Skipped',
};

// The rules the page reader may follow (ai.page_rule), as the console shows
// them in the Scanner and Threats tabs.
const PAGE_RULE_LABELS = {
  evidence: 'Evidence only',
  corroborate: 'Corroborate',
  decide: 'Decide',
};

export function pageRuleLabel(rule) {
  return PAGE_RULE_LABELS[rule] || rule;
}

// The phases of an update run (must match UpdateState::is_running on the
// server). Shared by the Scanner and Language Model tabs, which both follow
// an operation through the same state.
const RUNNING_PHASES = [
  'preparing',
  'downloading',
  'cloning',
  'building',
  'installing',
  'applying',
  'restarting',
  'rolling_back',
];

export function isRunning(phase) {
  return RUNNING_PHASES.includes(phase);
}

// Bytes as "1.2 GB", "48.1 MB", "12 KB", "512 B". One implementation for
// the model files, the model sizes and the download progress, which used to
// round differently from each other.
export function formatBytes(bytes) {
  if (bytes == null) return '-';
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${bytes} B`;
}

// A server timestamp (RFC 3339) as `format(ms)`, or "-" when it is unset:
// the API sends the UNIX epoch for a time that never happened.
export function stampTime(value, format) {
  if (!value) return '-';
  const ms = Date.parse(value);
  return Number.isNaN(ms) || ms <= 0 ? '-' : format(ms);
}

// A retrain the server declined (nothing new to learn from, or the new model
// failed its checks) is an outcome, not a fault: the server answers 400 with
// "Configuration error: <why>". Returns the note to show instead, or null for
// any other error.
export function retrainDeclined(e, kept) {
  const prefix = 'Configuration error: ';
  const message = String(e?.message || '');
  if (e?.status !== 400 || !message.startsWith(prefix)) return null;
  const why = message.slice(prefix.length).trim().replace(/\.$/, '');
  if (!why) return null;
  return `Not retrained: ${why}. The current ${kept} stays in use.`;
}

// One of the checks a binary threat detector retrain passed, in plain words.
// The server records them as terse notes shared with the category model's
// trials ("163 of 300 held-out threat-feed names detected (live 12)"); for
// the detector, "established domains" are the ordinary names it is checked
// on (this network's established domains and popular sites), and "live" is
// the detector it replaced. Older records carry the same notes, so they are
// reworded here rather than on the server. Anything else reads as a sentence.
export function detectorCheck(note) {
  const text = String(note ?? '').trim();
  const n = (v) => Number(v).toLocaleString();
  let m = /^(\d+)% of training data reproduced$/.exec(text);
  if (m) return `It got ${m[1]}% of its own training examples right.`;
  m = /^(\d+) of (\d+) held-out threat-feed names detected \(live (\d+)\)$/.exec(text);
  if (m) {
    return `It caught ${n(m[1])} of ${n(m[2])} threat-feed domains it had never seen (the detector it replaced caught ${n(m[3])}).`;
  }
  m = /^(\d+) of (\d+) established domains flagged \(live (\d+)\)$/.exec(text);
  if (m) {
    return `It wrongly flagged ${n(m[1])} of ${n(m[2])} ordinary domains it had never seen (the detector it replaced flagged ${n(m[3])}).`;
  }
  // Records written before the flag-limit note stopped repeating the counts
  // of the note above it: say only the rule it met.
  m = /^it wrongly flagged \d+ of those \d+ ordinary domains, over the 3% target \((\d+)\) but at least a quarter fewer than the (\d+) the detector it replaced flagged$/.exec(text);
  if (m) {
    return `That is over the 3% target (${n(m[1])}) but at least a quarter fewer than the detector it replaced (${n(m[2])}), so it went live.`;
  }
  m = /^it had to wrongly flag no more than (\d+) of those (\d+) ordinary domains \(3%\), whatever the detector it replaced did$/.exec(text);
  if (m) return `That is within the 3% target (at most ${n(m[1])} of ${n(m[2])}).`;
  return sentence(text);
}

// A threat verdict's evidence as short items for the Detected Threats
// and Classifications tables: the server joins notes with new lines, and
// clauses with "; " (a feed listing with ", listed by "), which a table cell runs together into one paragraph.
// Each item keeps its whole text for a tooltip.
export function evidenceItems(text) {
  if (!text) return [];
  return String(text)
    .split(/\n+/)
    .flatMap((note) => note.split(/; |, (?=listed by )/))
    .map((note) => note.trim())
    .filter(Boolean)
    .map((full) => ({ short: shortEvidence(full), full }));
}

function shortEvidence(note) {
  const pageError = /^page not read:\s*(.*)$/i.exec(note);
  if (pageError) {
    const why = pageError[1];
    if (/cannot resolve|lookup address|name or service not known|nxdomain|no answer/i.test(why)) {
      return 'Page not read: the name does not resolve';
    }
    return `Page not read: ${clip(why.split(/:\s/)[0])}`;
  }
  return clip(note.charAt(0).toUpperCase() + note.slice(1));
}

function clip(s, max = 70) {
  return s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s;
}

// The one-line verdict above the evidence: "Judged a Phishing threat".
export function threatVerdict(row) {
  const label = titleCase(row.category || '');
  if (row.severity === 'disputed') return `Judged a ${label} threat, disputed`;
  if (row.label_role && row.label_role !== 'threat') return `Scored ${label}, a ${row.label_role} label`;
  return `Judged a ${label} threat`;
}
