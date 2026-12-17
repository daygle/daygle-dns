// The node's High Availability status, shared by the shell (the backup
// banner) and the dashboard badge. Loaded once after sign-in and again
// whenever the HA page changes something.

import { api } from './api.js';

export {
  backupBanner,
  syncedReadOnly,
  usersReadOnly,
  acmeReadOnly,
  mixedNotice,
  isBackup,
  primaryName,
} from './haBanner.js';

export const ha = $state({ status: null });

export async function refreshHa() {
  try {
    ha.status = await api.haStatus();
  } catch (_) {
    // An older server, or a viewer without access: no banner, no badge.
    ha.status = null;
  }
}
