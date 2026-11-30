// Wide tables become one labelled block per row when the card they sit in is
// narrower than the table needs, and go back to being a table when it fits.
//
// The decision is measured from the table itself rather than guessed from the
// viewport, so a phone, a tablet, a docked nav or a window at some awkward in
// between width all reach the right answer, and none of them can leave a table
// scrolling sideways in a card too small for its columns.
//
// Why not CSS container queries (@container (max-width: ...))? They compare a
// container to a fixed length, never to the width this table's own content
// needs, so a single threshold has to serve every table at once. Measured with
// stub data at 1254px, the query log needs 1352px and the accounts list 1102px
// in cards of 1097 and 929, while the zones list, the detected threats and the
// certificate list fit those same cards. A threshold wide enough to keep the
// log from scrolling therefore stacks all 16 tables that otherwise fit at
// 1254px, plus 10 that fit at 900px and 6 that fit at 700px. A narrower one
// leaves the log, the accounts and the blocklists scrolling again at 1254px -
// exactly the regression this module exists to prevent. Per-table thresholds
// would mean one constant per table: the magic number this replaced, 23 times.
//
// Every pass runs synchronously in the task that caused it: the first one while
// the app is still being mounted, later ones from MutationObserver and
// ResizeObserver callbacks, which the browser runs before it paints. A table
// therefore never appears as a wide table and then becomes blocks.
//
// Measuring means laying the tables out as tables for the read, then putting
// the classes back before anything is painted, and doing all the reads together
// so the pass costs one layout rather than one per table.

const CLASS = 'is-stacked';

const tracked = new Set();
const observedBoxes = new Set();
// The width each card had at the last look, so a card whose height alone
// changed (because a table just became blocks) does not start another pass.
const cardWidths = new WeakMap();

// The card the table is expected to fit into: its scroll container when it has
// one, otherwise whatever it sits in.
function box(table) {
  return table.closest('.table-wrap') ?? table.parentElement;
}

function refresh() {
  const list = [];
  for (const table of tracked) {
    if (table.isConnected) list.push(table);
    else tracked.delete(table);
  }
  if (!list.length) return;

  const stacked = list.map((table) => table.classList.contains(CLASS));
  list.forEach((table, i) => {
    if (stacked[i]) table.classList.remove(CLASS);
  });
  const needed = list.map((table) => table.scrollWidth);
  const available = list.map((table) => box(table)?.clientWidth ?? 0);
  list.forEach((table, i) => {
    if (stacked[i]) table.classList.add(CLASS);
    // A table in a closed dialog or a hidden tab has no width to measure
    // against; the pass after it is shown decides.
    if (!available[i]) return;
    // One pixel of slack: sub-pixel rounding should not flip a table that fits.
    const wants = needed[i] > available[i] + 1;
    if (wants !== table.classList.contains(CLASS)) table.classList.toggle(CLASS, wants);
  });
}

function collect() {
  const boxes = new Set();
  for (const table of document.querySelectorAll('table.stacked-rows')) {
    tracked.add(table);
    const card = box(table);
    if (card) boxes.add(card);
  }
  for (const card of observedBoxes) {
    if (boxes.has(card)) continue;
    resize.unobserve(card);
    observedBoxes.delete(card);
    cardWidths.delete(card);
  }
  for (const card of boxes) {
    if (observedBoxes.has(card)) continue;
    observedBoxes.add(card);
    resize.observe(card);
  }
  refresh();
}

// Cards change width when the nav docks, the window is dragged or a column is
// hidden - not only when the window resizes.
let settling = false;
function settle() {
  if (settling) return;
  settling = true;
  requestAnimationFrame(() => {
    settling = false;
    refresh();
  });
}

// A width can change over several frames - the nav rail collapsing, a window
// being dragged - so one confirming pass follows the change, after the frame
// that moved the card. This is a resize path, never a DOM-mutation path.
const resize = new ResizeObserver((entries) => {
  let changed = false;
  for (const entry of entries) {
    const width = entry.contentRect.width;
    if (cardWidths.get(entry.target) !== width) {
      cardWidths.set(entry.target, width);
      changed = true;
    }
  }
  if (!changed) return;
  refresh();
  settle();
});

// Pages like Status and Logs rewrite parts of the DOM all the time - counters,
// charts, live rows elsewhere on the page. Measuring once per mutation would
// mean a forced layout per change, so a batch is only measured when it can
// change an answer: a table was added or removed, or something inside a
// measured table changed. Everything else is ignored without touching layout.
function relevant(records) {
  for (const record of records) {
    for (const node of record.addedNodes) {
      if (node.nodeType !== 1) continue;
      if (node.matches('table.stacked-rows') || node.querySelector('table.stacked-rows')) return true;
    }
    for (const node of record.removedNodes) {
      if (node.nodeType !== 1) continue;
      if (node.matches('table.stacked-rows') || node.querySelector('table.stacked-rows')) return true;
    }
    const target = record.target.nodeType === 1 ? record.target : record.target.parentElement;
    const table = target?.closest?.('table');
    if (table && tracked.has(table)) return true;
  }
  return false;
}

// Tables come and go with the page being viewed and with filters, columns and
// rows changing; the callback runs before the paint that would show them.
const mutations = new MutationObserver((records) => {
  if (relevant(records)) collect();
});

export function autoStackTables() {
  const root = document.getElementById('app') ?? document.body;
  collect();
  // characterData too: a counter or a resolved device name changes the text of
  // a cell without adding or removing a node, and that can widen it.
  mutations.observe(root, { childList: true, characterData: true, subtree: true });
  window.addEventListener('resize', refresh);
  // A web font finishing late changes column widths without any DOM change to
  // notice.
  document.fonts?.ready.then(refresh);
}
