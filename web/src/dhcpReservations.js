// DHCP reservations as the text of a scope's form: one `client, address,
// hostname` line each; lines starting with # are left out.
export function reservationsText(reservations) {
  return (reservations || []).map((r) => [r.client, r.address, r.hostname].filter(Boolean).join(', ')).join('\n');
}

// The form has no field for descriptions, so each comes from the reservation
// `existing` holds for the same client.
export function parseReservations(text, existing) {
  const descriptions = new Map((existing || []).map((r) => [r.client.toLowerCase(), r.description || '']));
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
    .map((line) => {
      const [client = '', address = '', hostname = ''] = line.split(/[,\s]+/);
      return { client, address, hostname, description: descriptions.get(client.toLowerCase()) || '' };
    });
}
