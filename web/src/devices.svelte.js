// Device names (Clients -> Devices), shared by every page that shows a
// client: the address -> name map is fetched once a minute at most.
import { api } from './api.js';

export const deviceNames = $state({ map: {} });

let loadedAt = 0;
let inFlight = null;

/** Fetch the names, unless a good answer is fresh (`force` fetches anyway). */
export function loadDeviceNames(force = false) {
  // One request at a time: every caller waits for the load already running.
  if (inFlight) return inFlight;
  // A success stands for a minute; a failure leaves the map as it was and
  // the next call tries again.
  if (!force && loadedAt && Date.now() - loadedAt < 60_000) {
    return Promise.resolve();
  }
  inFlight = api
    .devices(24 * 30)
    .then((data) => {
      const map = {};
      for (const d of data.devices || []) if (d.name) map[d.address] = d.name;
      deviceNames.map = map;
      loadedAt = Date.now();
    })
    .catch(() => {})
    .finally(() => {
      inFlight = null;
    });
  return inFlight;
}

/** The name of the device at `address`, or ''. */
export function deviceName(address) {
  return deviceNames.map[address] || '';
}

/** The address of the device named `text` (any case), else `text`. */
export function addressFor(text) {
  const wanted = String(text).trim().toLowerCase();
  if (!wanted) return text;
  for (const [address, name] of Object.entries(deviceNames.map)) {
    if (name.toLowerCase() === wanted) return address;
  }
  return text;
}
