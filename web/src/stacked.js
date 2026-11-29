// Wide tables become one labelled block per row when the card they sit in is
// narrower than the table needs, and go back to being a table when it fits.
//
// The decision is measured from the table itself rather than guessed from the
// viewport, so a phone, a tablet, a docked nav or a window at some awkward in
// between width all reach the right answer, and none of them can leave a table
// scrolling sideways in a card too small for its columns.
//
// Measuring means briefly laying the table out as a table: the stacked rules
// are removed for the read and put straight back, in the same frame, so the
// browser never paints the intermediate layout.

const CLASS = 'is-stacked';

const tracked = new Set();
// Wraps whose width decides the answer, so a card that changes size (the nav
// docking, a window drag, a column being hidden) is noticed even when the
// window itself does not resize.
const resize = new ResizeObserver(() => schedule());
const queued = { collect: false, update: false };

// The card the table is expected to fit into: its scroll container when it has
// one, otherwise whatever it sits in.
function box(table) {
  return table.closest('.table-wrap') ?? table.parentElement;
}

// The width the table needs with its own layout in force.
function needed(table) {
  const stacked = table.classList.contains(CLASS);
  if (stacked) table.classList.remove(CLASS);
  const width = table.scrollWidth;
  if (stacked) table.classList.add(CLASS);
  return width;
}

function update(table) {
  const card = box(table);
  const available = card?.clientWidth ?? 0;
  // A table in a closed dialog or a hidden tab has no width to measure
  // against; the next pass after it is shown decides.
  if (!available) return;
  // One pixel of slack: sub-pixel rounding should not flip a table that fits.
  const wants = needed(table) > available + 1;
  if (wants !== table.classList.contains(CLASS)) table.classList.toggle(CLASS, wants);
}

function run() {
  queued.update = false;
  for (const table of tracked) {
    if (!table.isConnected) {
      tracked.delete(table);
      continue;
    }
    update(table);
  }
}

function schedule() {
  if (queued.update) return;
  queued.update = true;
  requestAnimationFrame(run);
}

function collect() {
  queued.collect = false;
  for (const table of document.querySelectorAll('table.stacked-rows')) {
    if (tracked.has(table)) continue;
    tracked.add(table);
    const card = box(table);
    if (card) resize.observe(card);
  }
  schedule();
}

function scheduleCollect() {
  if (queued.collect) return;
  queued.collect = true;
  requestAnimationFrame(collect);
}

// Tables come and go with the page being viewed and with filters, columns and
// rows changing, so the set is kept current rather than gathered once.
export function autoStackTables() {
  const root = document.getElementById('app') ?? document.body;
  new MutationObserver(scheduleCollect).observe(root, { childList: true, subtree: true });
  window.addEventListener('resize', schedule);
  collect();
}
