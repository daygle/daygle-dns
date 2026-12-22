// The table columns each user has hidden (the Columns menu on data tables).
// Kept on the signed-in user's account so the choice follows them to other
// browsers; with sign-in off there is no account, so this browser keeps it.
import { api, getStoredUser } from './api.js';

const LOCAL_KEY = 'daygle_hidden_columns';

export const hiddenColumns = $state({ map: {} });

// Whose choices are loaded ('' with sign-in off), so a different sign-in
// loads its own.
let loadedFor = null;
let pending = null;

// What this browser keeps, or null when it keeps nothing.
function readLocal() {
  try {
    return JSON.parse(localStorage.getItem(LOCAL_KEY));
  } catch {
    return null;
  }
}

/** Load the hidden columns (once per signed-in user). */
export function loadColumns() {
  const who = getStoredUser()?.username || '';
  if (loadedFor === who && pending) return pending;
  loadedFor = who;
  pending = (async () => {
    if (!who) {
      hiddenColumns.map = readLocal() || {};
      return;
    }
    try {
      hiddenColumns.map = (await api.columns()).columns || {};
    } catch {
      hiddenColumns.map = {};
    }
  })();
  return pending;
}

/** Whether `column` of `table` is hidden. */
export function isHidden(table, column) {
  return (hiddenColumns.map[table] || []).includes(column);
}

/** Show the column again when it is hidden in `table`, else hide it. */
export function toggleColumn(table, column) {
  const hide = !isHidden(table, column);
  return change(table, (hidden) => (hide ? [...new Set([...hidden, column])] : hidden.filter((c) => c !== column)));
}

/** Show every column of `table`. */
export function showAllColumns(table) {
  return change(table, () => []);
}

function changed(map, table, edit) {
  const { [table]: hidden = [], ...others } = map;
  const next = edit(hidden);
  return next.length ? { ...others, [table]: next } : others;
}

// One save at a time, so that an earlier answer never undoes a later click.
let saving = Promise.resolve();
let waiting = 0;

// Shown at once, and saved on top of what was chosen in another tab or
// browser since this page was loaded.
function change(table, edit) {
  const who = getStoredUser()?.username || '';
  if (!who) {
    hiddenColumns.map = changed(readLocal() || hiddenColumns.map, table, edit);
    try {
      localStorage.setItem(LOCAL_KEY, JSON.stringify(hiddenColumns.map));
    } catch {
      // Storage unavailable: the choice lasts for this page.
    }
    return saving;
  }
  hiddenColumns.map = changed(hiddenColumns.map, table, edit);
  waiting += 1;
  saving = saving.then(async () => {
    try {
      const { columns } = await api.changeColumns(table, edit);
      if (waiting === 1 && loadedFor === who) hiddenColumns.map = columns;
    } catch {
      // Not saved: the choice still holds until the page is reloaded.
    } finally {
      waiting -= 1;
    }
  });
  return saving;
}
