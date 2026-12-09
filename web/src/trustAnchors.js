// Negative trust anchors (RFC 7646) as the Settings page edits them: one
// per line, `domain [end] [reason]`, where `end` is a date (YYYY-MM-DD,
// midnight UTC) or a full RFC 3339 time, and the reason is free text.

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\S+$/;

/** Parse the text box into the API's `negative_trust_anchors` list. */
export function parseTrustAnchors(text) {
  return String(text || '')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
    .map((line) => {
      const [domain, ...rest] = line.split(/\s+/);
      let expires;
      if (rest.length && (DATE.test(rest[0]) || TIME.test(rest[0]))) {
        const end = rest.shift();
        expires = DATE.test(end) ? `${end}T00:00:00Z` : end;
      }
      const anchor = { domain };
      if (expires) anchor.expires = expires;
      const reason = rest.join(' ');
      if (reason) anchor.reason = reason;
      return anchor;
    });
}

/** The text box for a list from the API. */
export function formatTrustAnchors(list) {
  return (list || [])
    .map((a) => {
      const end = a.expires ? a.expires.replace(/T00:00:00(\.0+)?(Z|\+00:00)$/, '') : '';
      return [a.domain, end, a.reason || ''].filter(Boolean).join(' ');
    })
    .join('\n');
}

/** The anchors whose end has passed at `now`: they no longer apply. */
export function lapsedTrustAnchors(list, now = Date.now()) {
  return (list || []).filter((a) => a.expires && Date.parse(a.expires) <= now);
}
