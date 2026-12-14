// The sidebar entries and the rule that decides which of them a role may see.
//
// Administrators see every tab; a read-only account sees only the tabs that
// are not marked `adminOnly`. This is a display rule only: the server refuses
// an admin-only read or write for a viewer, so a hidden tab is not what keeps
// the data back.

import { icons } from './icons.svelte.js';

// `section` names the block the tab sits in; `label: null` marks a section
// with no heading.
export const SECTIONS = [
  { id: 'monitor', label: 'Monitor' },
  { id: 'dns', label: 'DNS' },
  { id: 'server', label: 'Server' },
  { id: 'info', label: null },
];

export const TABS = [
  { id: 'status', label: 'Status', icon: icons.status, section: 'monitor' },
  { id: 'reports', label: 'Reports', icon: icons.reports, section: 'monitor' },
  { id: 'logs', label: 'Logs', icon: icons.logs, section: 'monitor' },
  { id: 'zones', label: 'Zones', icon: icons.zones, adminOnly: true, section: 'dns' },
  { id: 'filtering', label: 'Filtering', icon: icons.filtering, adminOnly: true, section: 'dns' },
  { id: 'clients', label: 'Clients', icon: icons.clients, adminOnly: true, section: 'dns' },
  { id: 'dhcp', label: 'DHCP', icon: icons.dhcp, section: 'dns' },
  { id: 'ai', label: 'AI', icon: icons.ai, adminOnly: true, section: 'dns' },
  { id: 'cache', label: 'Cache', icon: icons.cache, section: 'dns' },
  { id: 'lookup', label: 'Lookup', icon: icons.lookup, adminOnly: true, section: 'dns' },
  { id: 'settings', label: 'Settings', icon: icons.settings, adminOnly: true, section: 'server' },
  { id: 'certificates', label: 'Certificates', icon: icons.certificates, section: 'server' },
  { id: 'users', label: 'Users', icon: icons.users, adminOnly: true, section: 'server' },
  { id: 'ha', label: 'High Availability', icon: icons.ha, adminOnly: true, section: 'server' },
  { id: 'update', label: 'Update', icon: icons.update, section: 'server' },
  { id: 'about', label: 'About', icon: icons.about, section: 'info' },
  { id: 'donate', label: 'Donate', icon: icons.heart, section: 'info' },
];

export function canSeeTab(tab, role) {
  return role !== 'viewer' || !tab.adminOnly;
}

export function visibleTabs(tabs, role) {
  return tabs.filter((tab) => canSeeTab(tab, role));
}
