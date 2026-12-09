// Pure helpers for the High Availability banner (tested in haBanner.test.js).

/** The banner text on a backup, or '' elsewhere. */
export function backupBanner(status) {
  if (!status?.enabled || status.role !== 'backup') return '';
  const primary = status.sync?.primary_node || 'the primary';
  return `This is the backup (${status.node_name}). Settings are managed on ${primary} and copied here; changes to them are made on ${primary}.`;
}
