// Which sidebar tabs a role may see.
//
// Administrators see every tab; a read-only account sees only the tabs that
// are not marked `adminOnly`. This is a display rule only: the server refuses
// an admin-only read or write for a viewer, so a hidden tab is not what keeps
// the data back.

export function canSeeTab(tab, role) {
  return role !== 'viewer' || !tab.adminOnly;
}

export function visibleTabs(tabs, role) {
  return tabs.filter((tab) => canSeeTab(tab, role));
}
