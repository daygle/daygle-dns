// Thin API client for the Daygle DNS REST API.
//
// Auth: signing in sets the session as an HttpOnly cookie, which the
// browser sends with every call; page script never sees the token, so
// injected script cannot steal it. Every request carries the console's
// header, which the server requires on cookie-authenticated changes (CSRF).
// A 401 response with `login: true` raises `onUnauthorized` so the shell can
// switch to the login screen. Only the signed-in user's name and role are
// kept in local storage, to draw the shell.

const BASE = '/api';
const USER_KEY = 'daygle_user';
// Where earlier versions kept the session token itself: no longer used.
const LEGACY_TOKEN_KEY = 'daygle_token';
try { localStorage.removeItem(LEGACY_TOKEN_KEY); } catch (_) { /* storage blocked */ }

// Sent on every request; see the note above.
export const CONSOLE_HEADERS = { 'X-Daygle-Console': '1' };

export function getStoredUser() {
  try {
    return JSON.parse(localStorage.getItem(USER_KEY) || 'null');
  } catch (_) {
    return null;
  }
}

// Forget the signed-in user drawn in the shell (the session itself is an
// HttpOnly cookie the server ends).
export function clearLocalSession() {
  try { localStorage.removeItem(USER_KEY); } catch (_) { /* storage blocked */ }
}

// The version of the settings each answer carried, by the answer.
const versions = new WeakMap();

// Options for a save that only goes ahead if `answer` is still current.
function ifStill(answer) {
  const version = versions.get(answer);
  return version ? { headers: { 'If-Match': version } } : {};
}

// Sends the requests that make up one save, in turn:
// `{method, path, query, body, done}`, with `path` below the item's own
// (`base`). `done` gets each answer. When someone else gets in between,
// `onTop` works out again those not sent yet.
function inTurn(base) {
  return async (steps, opts) => {
    for (const { method = 'PUT', path = '', query = '', body, done = () => {} } of steps) {
      const answer = await request(method, `${base}${path}${query ? `?${query}` : ''}`, body, opts);
      opts = ifStill(answer);
      done(answer);
    }
  };
}

// Save settings on top of the ones saved now: `change` gets them, just read,
// and returns what to save, or null for nothing. When someone else saves in
// between, the server refuses this save, and it starts over from theirs.
async function onTop(read, write, change) {
  for (let left = 4; ; left -= 1) {
    const saved = await read();
    const body = await change(saved);
    if (body == null) return null;
    try {
      return await write(body, ifStill(saved));
    } catch (e) {
      if (e.status !== 412 || left === 0) throw e;
    }
  }
}

// Do something at once, such as deleting an item: `check` gets what is at
// `path` as it is now, and throws to leave it be. The server refuses when it
// is changed after that.
function ifAsShown(path, check, act) {
  return onTop(() => request('GET', path), (_, opts) => act(opts), (now) => {
    check(now);
    return {};
  });
}

const deleteAsShown = (path, check, query = '') => ifAsShown(
  path,
  check,
  (opts) => request('DELETE', `${path}${query ? `?${query}` : ''}`, undefined, opts),
);

// Do something at once for what the page shows: `seen` is the answer it shows,
// as `api` returned it (a `$state` copy has no version). The server refuses
// when that changed since.
async function ifStillSeen(what, seen, act) {
  try {
    return await act(ifStill(seen));
  } catch (e) {
    if (e.status !== 412) throw e;
    throw Object.assign(new Error(`${what} changed elsewhere in the meantime. `
      + 'The page now shows what is there and nothing was done: try again to go ahead.'), { status: 412 });
  }
}

const onHaPage = (path, seen, body = {}) => ifStillSeen(
  'High Availability was',
  seen,
  (opts) => request('POST', `/ha${path}`, body, opts),
);

// Replace what the AI scores with.
const onScoring = (path, seen, body) => ifStillSeen(
  'The model, calibration or threshold in use was',
  seen,
  (opts) => request('POST', `/ai${path}`, body, opts),
);

const onOllama = (path, seen, body) => ifStillSeen(
  'The Ollama address or model was',
  seen,
  (opts) => request('POST', `/ai/llm${path}`, body, opts),
);

// Only add an item: the server refuses to replace one of the same name.
const ONLY_NEW = { headers: { 'If-None-Match': '*' } };

let onUnauthorized = null;
export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

async function request(method, path, body, opts = {}) {
  const init = { method, headers: { ...CONSOLE_HEADERS, ...opts.headers }, credentials: 'same-origin' };
  if (opts.raw) {
    // A file or blob sent as-is (e.g. a backup to restore).
    init.headers['Content-Type'] = 'application/octet-stream';
    init.body = body;
  } else if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(BASE + path, init);
  if (!res.ok) {
    let detail = res.statusText;
    let needsLogin = false;
    let data = null;
    try {
      data = await res.json();
      detail = data.error || detail;
      needsLogin = res.status === 401 && data.login === true;
    } catch (_) { /* ignore */ }
    // Present errors sentence-cased: backend messages often start lowercase
    // (e.g. "not found: zone ...", "failed to persist ..."). A proxy can
    // answer with a body whose `error` is not text.
    detail = String(detail || `HTTP ${res.status}`);
    detail = detail.charAt(0).toUpperCase() + detail.slice(1);
    if (needsLogin && onUnauthorized && !opts.noLoginRedirect) {
      onUnauthorized();
    }
    const err = new Error(detail);
    err.status = res.status;
    err.needsLogin = needsLogin;
    err.data = data;
    throw err;
  }
  if (res.status === 204) return null;
  if (opts.blob) {
    const match = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '');
    return { blob: await res.blob(), filename: match ? match[1] : 'download' };
  }
  if (opts.text) return res.text();
  // Some calls answer with no body at all, such as 202 Accepted for work
  // started in the background (an ACME certificate request or renewal):
  // that is no data, not malformed JSON.
  const text = await res.text();
  if (text.trim() === '') return null;
  const data = JSON.parse(text);
  const version = res.headers.get('ETag');
  if (version) versions.set(data, version);
  return data;
}

export function formatApiError(e) {
  // Views currently use `String(e.message || e)` in many places; centralize
  // here so the display shape is consistent and easy to audit/change later.
  if (e instanceof Error) return e.message;
  if (typeof e === 'string') return e;
  try {
    return JSON.stringify(e);
  } catch (_) {
    return String(e);
  }
}

// Render a seconds count as a compact duration (e.g. 7325 -> "2h 2m 5s",
// 65 -> "1m 5s", 3600 -> "1h"). Days are included once the server has been
// up for more than a day.
export function formatUptime(totalSecs) {
  if (totalSecs === null || totalSecs === undefined || Number.isNaN(totalSecs)) return '-';
  const secs = Math.max(0, Math.floor(totalSecs));
  const units = [
    ['d', Math.floor(secs / 86400)],
    ['h', Math.floor((secs % 86400) / 3600)],
    ['m', Math.floor((secs % 3600) / 60)],
    ['s', secs % 60],
  ];
  // Skip leading zero units, then trim a tail of zeros ("1h 0m 0s" -> "1h").
  const first = units.findIndex(([, v]) => v > 0);
  const kept = first === -1 ? [units[3]] : units.slice(first);
  let end = kept.length;
  while (end > 1 && kept[end - 1][1] === 0) end -= 1;
  return kept.slice(0, end).map(([label, v]) => `${v}${label}`).join(' ');
}

export const api = {
  // Public liveness endpoint (no auth): the app shell also uses its
  // `console_build` field to detect that the server was updated while a page
  // stayed open.
  health: () => request('GET', '/health', undefined, { noLoginRedirect: true }),
  // ---- auth ----
  // `code`: the authenticator app's code (or a recovery code) when the
  // account uses two-factor login. Without one, such an account fails with
  // `err.data.two_factor` set.
  login: async (username, password, code = '') => {
    const data = await request('POST', '/auth/login', { username, password, code }, { noLoginRedirect: true });
    // The stored user, not the token, is what the shell reads as signed in
    // (the token is for clients that cannot hold the session cookie).
    if (data?.username) {
      localStorage.setItem(
        USER_KEY,
        JSON.stringify({ username: data.username, role: data.role || 'admin' }),
      );
    }
    return data;
  },
  auditLog: ({ before_id, user, q, limit = 100 } = {}) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (before_id) params.set('before_id', String(before_id));
    if (user) params.set('user', user);
    if (q) params.set('q', q);
    return request('GET', `/audit?${params}`);
  },
  apiTokens: () => request('GET', '/auth/tokens'),
  createApiToken: (body) => request('POST', '/auth/tokens', body),
  deleteApiToken: (id) => request('DELETE', `/auth/tokens/${encodeURIComponent(id)}`),
  twoFactorStatus: () => request('GET', '/auth/two-factor'),
  twoFactorSetup: (password) => request('POST', '/auth/two-factor/setup', { password }),
  twoFactorEnable: (code) => request('POST', '/auth/two-factor/enable', { code }),
  twoFactorRecoveryCodes: (password) => request('POST', '/auth/two-factor/recovery-codes', { password }),
  twoFactorDisable: (password) => request('POST', '/auth/two-factor/disable', { password }),
  logout: async () => {
    try {
      await request('POST', '/auth/logout', {}, { noLoginRedirect: true });
    } catch (e) {
      // A session that already ended is signed out all the same.
      if (!e.needsLogin) throw e;
    }
    clearLocalSession();
  },
  me: () => request('GET', '/auth/me'),
  changePreferences: (change) => onTop(
    () => request('GET', '/auth/preferences'),
    (body, opts) => request('PUT', '/auth/preferences', body, opts),
    ({ preferences }) => change(preferences),
  ),
  columns: () => request('GET', '/auth/columns'),
  // `change` gets the columns of `table` hidden now and returns those to hide.
  changeColumns: (table, change) => onTop(
    api.columns,
    (hidden, opts) => request('PUT', '/auth/columns', { table, hidden }, opts),
    ({ columns }) => change(columns[table] || []),
  ),
  // Self-service password rotation (keeps the current session, signs out others).
  changePassword: (currentPassword, newPassword) =>
    request('POST', '/auth/password', { current_password: currentPassword, new_password: newPassword }),
  users: () => request('GET', '/users'),
  createUser: (payload) => request('POST', '/users', payload),
  user: (username) => request('GET', `/users/${encodeURIComponent(username)}`),
  // For the account as last read (`seen`): refused (412) when it was changed
  // since, its password and its two-factor login included.
  resetUserPassword: (seen, password) =>
    request('PATCH', `/users/${encodeURIComponent(seen.username)}`, { password }, ifStill(seen)),
  resetUserTwoFactor: (seen) =>
    request('DELETE', `/users/${encodeURIComponent(seen.username)}/two-factor`, undefined, ifStill(seen)),
  // `change` gets the account as it is now and returns the fields to change.
  changeUser: (username, change) => {
    const path = `/users/${encodeURIComponent(username)}`;
    return onTop(() => request('GET', path), (body, opts) => request('PATCH', path, body, opts), change);
  },
  deleteUser: (username, check) => deleteAsShown(`/users/${encodeURIComponent(username)}`, check),
  // Console-managed TLS certificates (create self-signed or upload PEM pairs).
  certificates: () => request('GET', '/certificates'),
  createCertificate: (payload) => request('POST', '/certificates', payload, ONLY_NEW),
  replaceCertificate: (payload, check) => ifAsShown(
    `/certificates/${encodeURIComponent(payload.name)}`,
    check,
    (opts) => request('POST', '/certificates', payload, opts),
  ),
  deleteCertificate: (name, check) => deleteAsShown(`/certificates/${encodeURIComponent(name)}`, check),
  // First-run setup: whether the one-time admin account still needs creating.
  setupStatus: () => request('GET', '/auth/setup', undefined, { noLoginRedirect: true }),
  setup: (username, password, firstName, lastName, email) =>
    request(
      'POST',
      '/auth/setup',
      { username, password, first_name: firstName, last_name: lastName, email },
      { noLoginRedirect: true },
    )
      .then((data) => {
        if (data?.username) {
          localStorage.setItem(
            USER_KEY,
            JSON.stringify({ username: data.username, name: data.name, email: data.email, role: data.role || 'admin' }),
          );
        }
        return data;
      }),

  // ---- data ----
  status: () => request('GET', '/status'),
  // Host CPU/load/memory/disk readings (Linux hosts; `supported: false` elsewhere).
  hostStats: () => request('GET', '/host-stats'),
  metrics: () => request('GET', '/metrics'),
  stats: (window) => request('GET', `/stats?window=${window || '1h'}`),
  config: () => request('GET', '/config'),
  configDefaults: () => request('GET', '/config/defaults'),
  // `change` gets the settings as saved now and returns the sections to save.
  changeSettings: (change) => onTop(api.config, (body, opts) => request('PUT', '/config', body, opts), change),
  // Turn a switch among the AI settings: nothing to save when it is already so.
  changeAiSwitch: (key, value) => api.changeSettings(({ ai }) => (ai[key] === value ? null : { ai: { [key]: value } })),
  logs: (n) => request('GET', `/logs?limit=${n || 200}`),
  // Searchable per-query history (SQLite-backed). `qs` is a raw query string.
  queryLogs: (qs) => request('GET', `/querylogs?${qs}`),
  // Every query the filters match, as a CSV download (`qs` carries format=csv).
  queryLogsCsv: (qs) => request('GET', `/querylogs?${qs}`, undefined, { blob: true }),
  clearQueryLogs: () => request('DELETE', '/querylogs'),
  zones: () => request('GET', '/zones'),
  zoneDefaults: () => request('GET', '/zones/defaults'),
  createZone: (body) => request('POST', '/zones', body),
  deleteZone: (id, check) => deleteAsShown(`/zones/${encodeURIComponent(id)}`, check),
  // `change` gets the zone as it is now, with its `aliases`, and returns the
  // requests to send for it (see `inTurn`).
  changeZone: (id, change) => {
    const base = `/zones/${encodeURIComponent(id)}`;
    return onTop(() => request('GET', base), inTurn(base), change);
  },
  records: (zoneId) => request('GET', `/zones/${encodeURIComponent(zoneId)}/records`),
  // `query` (optional) is e.g. "update_ptr=true&create_reverse_zone=true".
  upsertRecord: (zoneId, body, query = '') =>
    request('PUT', `/zones/${encodeURIComponent(zoneId)}/records${query ? `?${query}` : ''}`, body),
  // `change` gets the record as it is now, with its `weight` and
  // `health_check`, and returns the requests to send for it (see `inTurn`).
  changeRecord: (zoneId, recordId, change) => {
    const base = `/zones/${encodeURIComponent(zoneId)}/records/${encodeURIComponent(recordId)}`;
    return onTop(() => request('GET', base), inTurn(base), change);
  },
  deleteRecord: (zoneId, recordId, check, query = '') =>
    deleteAsShown(`/zones/${encodeURIComponent(zoneId)}/records/${encodeURIComponent(recordId)}`, check, query),
  healthChecks: () => request('GET', '/health-checks'),
  recordWeights: () => request('GET', '/record-weights'),
  zoneAliases: () => request('GET', '/zone-aliases'),
  downloadBackup: (queryLogs) =>
    request('GET', `/backup${queryLogs ? '?query_logs=true' : ''}`, undefined, { blob: true }),
  pendingRestore: () => request('GET', '/backup/restore'),
  // Both only while the staged restore is the one last read (`seen`).
  stageRestore: (file, seen) => request('POST', '/backup/restore', file, { raw: true, ...ifStill(seen) }),
  cancelRestore: (seen) => request('DELETE', '/backup/restore', undefined, ifStill(seen)),
  acmeSettings: () => request('GET', '/acme'),
  changeAcmeSettings: (change) => onTop(api.acmeSettings, (body, opts) => request('PUT', '/acme', body, opts), change),
  requestAcmeCertificate: (body) => request('POST', '/certificates/acme', body),
  renewCertificate: (name) => request('POST', `/certificates/${encodeURIComponent(name)}/renew`),
  exportZone: (zoneId) => request('GET', `/zones/${encodeURIComponent(zoneId)}/export`, undefined, { text: true }),
  signZone: (zoneId, check, body) => {
    const path = `/zones/${encodeURIComponent(zoneId)}`;
    return ifAsShown(path, check, (opts) => request('POST', `${path}/sign`, body, opts));
  },
  unsignZone: (zoneId, check) => {
    const path = `/zones/${encodeURIComponent(zoneId)}`;
    return ifAsShown(path, check, (opts) => request('POST', `${path}/unsign`, undefined, opts));
  },
  cache: () => request('GET', '/cache'),
  clearCache: () => request('POST', '/cache/clear'),
  flushCacheName: (name, type) => request('POST', '/cache/flush', type ? { name, type } : { name }),
  localRoot: () => request('GET', '/local-root'),
  resolver: () => request('GET', '/resolver'),
  resolverLookup: (name, type, fresh) => request('POST', '/resolver/lookup', { name, type, fresh }),
  refreshLocalRoot: () => request('POST', '/local-root/refresh'),
  trustAnchors: () => request('GET', '/trust-anchors'),
  blocklistSources: () => request('GET', '/policy/blocklist/sources'),
  refreshBlocklistSources: () => request('POST', '/policy/blocklist/sources'),
  // `change` gets the sources as saved now and returns `{sources, renames}`.
  changeBlocklistSources: (change) => onTop(
    api.config,
    ({ sources, renames = {} }, opts) => request('PUT', '/policy/blocklist/sources', { sources, renames }, opts),
    (config) => change(config.policy?.blocklist_sources || []),
  ),
  validateBlocklistSource: (url, format) =>
    request(
      'GET',
      `/policy/blocklist/sources/validate?url=${encodeURIComponent(url)}&format=${encodeURIComponent(format || 'auto')}`
    ),
  updateInfo: () => request('GET', '/update'),
  updateStatus: () => request('GET', '/update/status'),
  updateStart: () => request('POST', '/update/start'),
  // One release fetch against GitHub now (throttled server-side to one per
  // minute): a request inside the window returns the cached value with a
  // retry hint instead.
  updateCheck: () => request('POST', '/update/check', {}),
  updateDismiss: () => request('POST', '/update/dismiss'),
  updatePreflight: () => request('GET', '/update/preflight'),
  blockingGroups: () => request('GET', '/policy/blocking'),
  addBlockingGroup: (body) => request('POST', '/policy/blocking', body, ONLY_NEW),
  changeBlockingGroup: (id, change) => onTop(
    () => request('GET', `/policy/blocking/${encodeURIComponent(id)}`),
    (body, opts) => request('POST', '/policy/blocking', body, opts),
    change,
  ),
  deleteBlockingGroup: (id, check) => deleteAsShown(`/policy/blocking/${encodeURIComponent(id)}`, check),
  // `check` gets the groups in their order now.
  moveBlockingGroup: (id, direction, check) => ifAsShown(
    '/policy/blocking',
    check,
    (opts) => request('POST', `/policy/blocking/${encodeURIComponent(id)}/move`, { direction }, opts),
  ),
  allowInBlockingGroup: (id, domain) => request('POST', `/policy/blocking/${encodeURIComponent(id)}/allow`, { domain }),
  testAlert: (alerts) => request('POST', '/alerts/test', { alerts }),
  logExportStatus: () => request('GET', '/log-export'),
  // OpenTelemetry export: { spans_sent, spans_dropped, metric_exports, last_error }.
  telemetryStatus: () => request('GET', '/telemetry'),
  // Query log size: { rows, oldest, database_bytes }.
  queryLogStats: () => request('GET', '/querylogs/stats'),
  testLogExport: (log_export) => request('POST', '/log-export/test', { log_export }),
  // Connects to the dnstap collector, handshakes and sends one sample event.
  testDnstap: (dnstap) => request('POST', '/dnstap/test', { dnstap }),
  rpzStatus: () => request('GET', '/rpz'),
  dhcp: () => request('GET', '/dhcp'),
  // High availability (docs/HA.md): settings, status, pairing and sync.
  ha: () => request('GET', '/ha'),
  haStatus: () => request('GET', '/ha/status'),
  // A backup's AI results copied from the primary (query: kind, q, limit).
  haSyncedAi: (query) => request('GET', `/ha/synced-ai?${query}`),
  changeHa: (change) => onTop(api.ha, (body, opts) => request('PUT', '/ha', body, opts), change),
  // `seen` is the page's answer of `ha()`: a new token ends the one before.
  haPairingToken: (seen) => onHaPage('/pairing-token', seen),
  haProbe: (url) => request('POST', '/ha/pair/probe', { url }),
  haPair: (seen, url, token, fingerprint) => onHaPage('/pair', seen, { url, token, fingerprint }),
  haSyncNow: () => request('POST', '/ha/sync/now', {}),
  haSetupZones: (seen, catalog_zone) => onHaPage('/zones', seen, catalog_zone ? { catalog_zone } : {}),
  haPromote: (seen) => onHaPage('/promote', seen),
  haShareCertificate: (name, shared, check) => ifAsShown(
    `/certificates/${encodeURIComponent(name)}`,
    check,
    (opts) => request('PUT', `/ha/certificates/${encodeURIComponent(name)}/shared`, { shared }, opts),
  ),
  haLocalizeCertificate: (name, check) => ifAsShown(
    `/certificates/${encodeURIComponent(name)}`,
    check,
    (opts) => request('POST', `/ha/certificates/${encodeURIComponent(name)}/localize`, {}, opts),
  ),
  devices: (hours) => request('GET', `/devices?hours=${hours}`),
  // `change` gets the name given by hand now ('' when none) and returns the
  // new one.
  changeDeviceName: (address, mac, change) => onTop(
    () => request('GET', `/devices/name?${new URLSearchParams({ address, mac })}`),
    (name, opts) => request('PUT', '/devices/name', { address, mac, name }, opts),
    (now) => change(now.name),
  ),
  // DNS accounts: devices recognised by the client ID in their DoT/DoQ host
  // name or DoH path. `{ settings, accounts }`.
  accounts: () => request('GET', '/accounts'),
  createAccount: (body) => request('POST', '/accounts', body),
  changeAccount: (id, change) => {
    const path = `/accounts/${encodeURIComponent(id)}`;
    return onTop(() => request('GET', path), (body, opts) => request('PUT', path, body, opts), change);
  },
  newAccountClientId: (id, check) => {
    const path = `/accounts/${encodeURIComponent(id)}`;
    return ifAsShown(path, check, (opts) => request('POST', `${path}/new-id`, {}, opts));
  },
  deleteAccount: (id, check) => deleteAsShown(`/accounts/${encodeURIComponent(id)}`, check),
  deleteDhcpLease: (address, check) => deleteAsShown(`/dhcp/leases/${encodeURIComponent(address)}`, check),
  blockableServices: () => request('GET', '/policy/services'),
  securityCategories: () => request('GET', '/policy/security'),
  report: (hours, client) =>
    request('GET', `/reports?hours=${hours}${client ? `&client=${encodeURIComponent(client)}` : ''}`),
  sendReport: (reports) => request('POST', '/reports/send', { reports }),
  rpzRefresh: () => request('POST', '/rpz'),
  rpzTest: (client, domain) => request('POST', '/rpz/test', { client, domain }),
  explainBlocking: (params) => request('GET', `/policy/explain?${new URLSearchParams(params)}`),
  testBlocking: (client, domain, listener, account) =>
    request('POST', '/policy/blocking/test', { client, domain, listener, account }),
  networks: () => request('GET', '/networks'),
  createNetwork: (body) => request('POST', '/networks', body, ONLY_NEW),
  // `name`: what the network is called now.
  changeNetwork: (name, change) => onTop(
    () => request('GET', `/networks/${encodeURIComponent(name)}`),
    (body, opts) => request('POST', '/networks', { original_name: name, ...body }, opts),
    change,
  ),
  deleteNetwork: (name, check) => deleteAsShown(`/networks/${encodeURIComponent(name)}`, check),
  splitHorizon: () => request('GET', '/split-horizon'),
  createSplitHorizonEntry: (body) => request('POST', '/split-horizon/entries', body),
  changeSplitHorizonEntry: (id, change) => {
    const path = `/split-horizon/entries/${encodeURIComponent(id)}`;
    return onTop(() => request('GET', path), (body, opts) => request('PUT', path, body, opts), change);
  },
  deleteSplitHorizonEntry: (id, check) => deleteAsShown(`/split-horizon/entries/${encodeURIComponent(id)}`, check),
  // `check` gets the entries in their order now.
  moveSplitHorizonEntry: (id, direction, check) => ifAsShown(
    '/split-horizon',
    ({ entries }) => check(entries),
    (opts) => request('POST', `/split-horizon/entries/${encodeURIComponent(id)}/move`, { direction }, opts),
  ),
  // ---- AI subsystem (404 = the [ai] section is disabled) ----
  aiStatus: () => request('GET', '/ai/status'),
  aiVerdicts: (qs) => request('GET', `/ai/verdicts${qs ? `?${qs}` : ''}`),
  aiThreats: (qs) => request('GET', `/ai/threats${qs ? `?${qs}` : ''}`),
  // Every row the list's filters match, as CSV text (`qs` carries format=csv).
  aiVerdictsCsv: (qs) => request('GET', `/ai/verdicts?${qs}`, undefined, { text: true }),
  aiThreatsCsv: (qs) => request('GET', `/ai/threats?${qs}`, undefined, { text: true }),
  // `check` gets what was said about the domain so far.
  aiOverride: (domain, action, { reason = '', category = '', check = () => {} } = {}) => ifAsShown(
    `/ai/overrides/${encodeURIComponent(domain)}`,
    check,
    (opts) => request('POST', '/ai/override', { domain, action, reason, category }, opts),
  ),
  aiOverrides: () => request('GET', '/ai/overrides'),
  aiExplain: (domain) => request('GET', `/ai/explain?domain=${encodeURIComponent(domain)}`),
  aiThreatsExport: (format) =>
    request('GET', `/ai/threats/export?format=${encodeURIComponent(format)}`, undefined, { text: true }),
  aiCorrections: (format) =>
    request(
      'GET',
      `/ai/corrections${format ? `?format=${encodeURIComponent(format)}` : ''}`,
      undefined,
      format === 'csv' ? { text: true } : undefined,
    ),
  aiRescan: () => request('POST', '/ai/rescan'),
  aiUpdateThreatFeeds: () => request('POST', '/ai/threat-feeds/update'),
  aiRetrain: () => request('POST', '/ai/retrain'),
  // In what follows, `seen` is the answer of the GET that the page shows.
  aiThreshold: () => request('GET', '/ai/threshold'),
  // `check` gets the evidence as it is now, and returns whether to go ahead.
  // Resolves to null when it says not to.
  aiThresholdAddEvidence: (domains, threat, check) => onTop(
    api.aiThreshold,
    (body, opts) => request('POST', '/ai/threshold/evidence', body, opts).then(() => true),
    ({ verified_domains }) => (check(verified_domains) ? { domains, threat } : null),
  ),
  // `check` gets the evidence as it is now.
  aiThresholdRemoveEvidence: (domain, check) => onTop(
    api.aiThreshold,
    (_, opts) => request('DELETE', `/ai/threshold/evidence/${encodeURIComponent(domain)}`, undefined, opts),
    ({ verified_domains }) => {
      check(verified_domains.find((e) => e.domain === domain) || {});
      return {};
    },
  ),
  aiThresholdTrial: () => request('POST', '/ai/threshold/trial'),
  aiThresholdApply: (seen, id) => onScoring('/threshold/apply', seen, { id }),
  aiThresholdRollback: (seen, id) => onScoring('/threshold/rollback', seen, { id }),
  aiThresholdDeleteTrial: (id) => request('DELETE', `/ai/threshold/trials/${id}`),
  aiThresholdDeleteUnsuccessful: (seen) => ifStillSeen(
    'The list of trials or evidence was',
    seen,
    (opts) => request('DELETE', '/ai/threshold/trials', undefined, opts),
  ),
  aiCalibration: () => request('GET', '/ai/calibration'),
  aiCalibrationFit: () => request('POST', '/ai/calibration/fit'),
  aiCalibrationApply: (seen, version) => onScoring('/calibration/apply', seen, { version }),
  aiCalibrationDisable: (seen) => onScoring('/calibration/disable', seen),
  // Both swap two models, so doing it twice brings back the one replaced.
  aiRollback: (seen) => onScoring('/rollback', seen),
  aiDetectorRetrain: () => request('POST', '/ai/detector/retrain'),
  aiDetectorRollback: (seen) => onScoring('/detector/rollback', seen),
  aiModelStatus: () => request('GET', '/ai/model-status'),
  aiUpdateModels: () => request('POST', '/ai/update-models'),
  aiLlm: () => request('GET', '/ai/llm'),
  aiLlmTest: (body) => request('POST', '/ai/llm/test', body),
  aiLlmPull: (seen, model) => onOllama('/pull', seen, { model }),
  aiLlmDelete: (seen, model) => onOllama('/delete', seen, { model }),
  aiLlmService: (seen, action) => onOllama('/service', seen, { action }),
};

 