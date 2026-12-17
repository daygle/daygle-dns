// Pure helpers for the High Availability banner (tested in haBanner.test.js).

/** The banner text on a backup, or '' elsewhere. */
export function backupBanner(status) {
  if (!status?.enabled || status.role !== 'backup') return '';
  const primary = status.sync?.primary_node || 'the primary';
  return `This is the backup (${status.node_name}). Settings are managed on ${primary} and copied here; changes made here are overwritten.`;
}

/** The primary's name, for messages on a backup. */
export function primaryName(status) {
  return status?.sync?.primary_node || 'the primary';
}

/** Whether this node is an HA backup (synced sections are read-only). */
export function isBackup(status) {
  return !!(status?.enabled && status.role === 'backup');
}

/** The message on a section a backup takes from its primary, or '' when
 *  this node edits it itself. */
export function syncedReadOnly(status) {
  return isBackup(status)
    ? `Managed on ${primaryName(status)} and copied to this backup: read-only here.`
    : '';
}

/** The same, for console users, which sync only when the primary sends them. */
export function usersReadOnly(status) {
  return isBackup(status) && status.sync?.users_synced ? syncedReadOnly(status) : '';
}

/** The same, for the Let's Encrypt settings, which sync only when the
 *  primary has saved some (an older primary never sends them). */
export function acmeReadOnly(status) {
  return isBackup(status) && status.sync?.acme_synced ? syncedReadOnly(status) : '';
}

/** The note on a page that mixes this node's own values with synced ones. */
export function mixedNotice(status, own) {
  return isBackup(status)
    ? `On this backup only ${own} can be changed here; the rest is managed on ${primaryName(status)}.`
    : '';
}
