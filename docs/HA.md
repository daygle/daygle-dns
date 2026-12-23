# High availability

Two Daygle DNS servers, a **primary** and a **backup**, share one floating
address that clients use as their DNS server. Whichever node is healthy holds
it. The backup copies the primary's configuration, so a change is made once,
on the primary.

```
                clients ask 192.168.20.5
                          │
            ┌─────────────┴─────────────┐
     dns1 (primary)               dns2 (backup)
     192.168.20.6                 192.168.20.7
     keepalived priority 150      keepalived priority 100
     console: the one to edit ──► pulls settings every 60 s
```

There are two parts, and both are set up on the **High Availability** page
(`/api/ha`):

1. **The floating address** (keepalived and VRRP) moves the address to the
   backup within a few seconds of the primary failing, and back when it
   recovers.
2. **Configuration sync** copies settings, accounts, groups, users,
   AI results and shared certificates from the primary to the backup.

Each part works on its own, but they are meant to be used together.

## Requirements

- Two Linux hosts installed with `install.sh` (the installer provisions the
  root helper described below). Both on the same layer-2 network: VRRP
  adverts are unicast to the peer, but the floating address is announced by
  gratuitous ARP on the LAN.
- The same Daygle DNS version on both. A backup refuses a snapshot from a
  newer schema and says so; upgrade the backup first.
- The primary's console served over **HTTPS**. The backup pins the
  certificate's SHA-256 fingerprint, so a self-signed certificate is fine.
  A publicly trusted one (Let's Encrypt) is followed through its renewals
  (see Pairing).
- `keepalived` 2.x. Daygle installs it with `apt-get` or `dnf` when the
  "install keepalived" option is on (the default).

## Part 1: the floating address

### Settings

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Manage keepalived on this node. |
| `role` | `primary` | `primary` (priority 150) or `backup` (priority 100). |
| `node_name` | host name | Shown in the console, the audit log and block reasons ("blocked by dns1's AI (synced)"). |
| `interface` | detected | The interface the floating address lives on. |
| `virtual_address` | | The floating address with its prefix, e.g. `192.168.20.5/24`. |
| `virtual_router_id` | `53` | VRRP router id, 1-255. Must match on both nodes and be unique on the LAN. |
| `peer_address` | | The other node's own address. VRRP is unicast to it, and only it may call the sync endpoints. |
| `peer_url` | | HTTPS console base URL. A path prefix is allowed. Omit credentials, query strings and fragments. |
| `sync_interval_secs` | `60` | Backup polling interval, from 10 to 86400 seconds. |
| `vrrp_password` | | Optional VRRP authentication. keepalived only uses the first 8 characters; the console warns when it is longer. An IPv6 floating address uses VRRP version 3, which has no authentication, so keepalived ignores the password (the console warns); restrict protocol 112 to the two nodes with a firewall instead. |
| `preempt_delay_secs` | `60` | How long a recovered primary waits before taking the address back, so a flapping primary does not bounce clients. |
| `install_keepalived` | `true` | Let the root helper install keepalived if it is missing. |
| `witness_address` | | Optional [witness](#witness): `IP` or `IP:port` (port 5399 by default). The same on both nodes. |
| `witness_secret` | | The secret shared by both nodes and the witness, at least 16 characters. |

### Health check

keepalived runs `daygle-dns ha-check` every 2 seconds as the service account.
The probe uses UDP when enabled and TCP otherwise. It prefers loopback for
wildcard listeners and excludes the floating address saved in the console
(or the TOML value if no override is available). It asks for the SOA of a
local primary zone or a transferred secondary. With neither, it asks for
`. NS` with recursion. A reply must match the query ID, opcode and question
and return `NOERROR` or `NXDOMAIN` within 1 second. The probe works with
the console offline.

Two failures in a row (`fall 2`) take 60 off the node's priority, which
drops a failing primary (150 - 60 = 90) below a healthy backup (100); two
passes (`rise 2`) restore it.

```
daygle-dns ha-check [--config PATH] [--timeout-ms 1000] [--verbose]
```

Exit status: `0` healthy, `1` unhealthy, `2` configuration error.

### How the console changes keepalived (no sudo)

The service account never gains root rights, sudo, setuid or capabilities.
Saving the settings writes two files into `$DATA_DIR/ha` (by default
`/var/lib/daygle-dns/ha`):

- `keepalived.conf.staged` - the rendering, for people to read;
- `request` - the validated fields, one `key=value` per line.

`daygle-dns-ha.path` notices the request and starts `daygle-dns-ha.service`,
a root oneshot running `/usr/local/lib/daygle-dns/ha-apply.sh`. The helper:

1. reads and removes the request (as the service account);
2. validates every field again and **renders the configuration itself** -
   the staged file is never installed, so nothing the service account writes
   can add a directive or a script to a root configuration;
3. installs keepalived if it is missing and allowed to;
4. checks the configuration with `keepalived -t`;
5. installs it as `/etc/keepalived/keepalived.conf` (root, 0600), keeping a
   hand-written file as `keepalived.conf.before-daygle-dns`;
6. sets `net.ipv4.ip_nonlocal_bind = 1` (and the IPv6 equivalent) in
   `/etc/sysctl.d/90-daygle-dns-ha.conf`, so the DNS server can bind the
   floating address on the node that does not hold it;
7. enables and reloads (or starts) keepalived.

Any refusal or keepalived error is written to `$DATA_DIR/ha/last-error`,
which the HA page shows. Turning HA off stops and disables keepalived, and
removes `/etc/keepalived/keepalived.conf` and the sysctl file only when they
carry Daygle's header line (restoring the earlier hand-written file).

keepalived records each VRRP state change through
`/usr/local/lib/daygle-dns/ha-notify.sh`, which writes `MASTER`, `BACKUP` or
`FAULT` and a timestamp to `$DATA_DIR/ha/state`. The dashboard badge reads
it: "Primary · Holding 192.168.20.5".

### Witness

Two nodes alone cannot tell "the other node died" from "I cannot reach the
other node". VRRP assumes the first, so a network split leaves both nodes
holding the floating address. A **witness** on a third host settles it.

With a witness, a node may keep or take the floating address only while
**either** it reaches the other node (it asks the other node's DNS server
every half second) **or** it holds the witness's **lease**, which only one
node holds at a time. The node holding the address keeps the lease renewed.
A node that has neither is put into keepalived's FAULT state, which releases
the address straight away.

| Situation | Result |
|---|---|
| Both nodes and the witness reach each other | Normal VRRP: the primary holds the address. |
| The nodes cannot see each other; both reach the witness | Only the lease holder (normally the node that already had the address) keeps it. The other goes to FAULT. |
| One node is cut off from everything | It goes to FAULT. The other node takes the lease and the address. |
| The witness is down; the nodes see each other | Nothing changes. The HA page warns, and an alert is raised after 30 seconds. |
| The witness is down **and** the nodes cannot see each other | Neither node holds the address. This is deliberate: there is no safe way to choose one. |
| A node dies | The other takes over once the dead node's lease lapses: about 10 seconds, instead of about 4 without a witness. |
| A node's DNS server stops answering but the node stays up | It gives the lease up (after two failed health checks, about a second), so the other node, which no longer hears it, takes the lease and the address. |

Run the witness on a host other than the two nodes, ideally with its own
network path to each (another rack, room or site):

```
DAYGLE_DNS_WITNESS_SECRET=... daygle-dns witness --listen 0.0.0.0:5399
# or: daygle-dns witness --listen 0.0.0.0:5399 --secret-file /etc/daygle-dns/witness.key
```

It uses UDP port 5399, keeps no files, and can serve several pairs that
share its secret. Requests and answers are signed with the shared secret
and cannot be replayed. After a restart, the witness grants no lease for
7 seconds, so it cannot grant a lease that it forgot it had already
granted. A systemd unit for it:

```ini
[Unit]
Description=Daygle DNS HA witness
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
LoadCredential=witness.key:/etc/daygle-dns/witness.key
ExecStart=/usr/local/bin/daygle-dns witness --listen 0.0.0.0:5399 --secret-file ${CREDENTIALS_DIRECTORY}/witness.key
Restart=always

[Install]
WantedBy=multi-user.target
```

Keep `/etc/daygle-dns/witness.key` readable by root only; systemd hands
it to the witness.

Then set **Witness Address** and **Witness Secret** on both nodes' High
Availability pages. Saving renders a second keepalived check,
`daygle-dns ha-check --witness`, which fails while the node may not hold
the address. It reads a small status file the server keeps in the HA
directory; a file from an earlier boot, or one the server stopped
updating, fails the check. Requirements:

- Both nodes use the same DNS port (`server.port`), and each node's DNS
  server answers queries from the other node's own address (any answer
  counts, `REFUSED` included).
- UDP 5399 is open from both nodes to the witness.
- Each node's peer address names the other node. The witness tells the
  two nodes apart by name and peer address together, so two nodes with the
  same name (a cloned host, say) are still two nodes to it.
- The HA page shows the witness, who holds the lease, and whether this
  node may hold the address. The Prometheus gauges
  `daygle_dns_ha_witness_reachable` and `daygle_dns_ha_witness_lease`
  report the same.

### Listening on the floating address

The DNS listeners must accept queries sent to the floating address. Listening
on `0.0.0.0`/`::` covers it. When `server.listen` names specific addresses,
add the floating address to the list (the sysctl above makes that bind work
on the node that does not hold it); the HA page warns when a listener would
miss it.

## Part 2: configuration sync

### Pairing

1. On **dns1**: turn HA on as the primary and turn on HTTPS for the console
   (Settings → General). Click **New pairing token**. The token
   (`dgl_ha_...`) is shown once, with the console certificate's fingerprint.
2. On **dns2**: turn HA on as the backup, with the primary's console URL
   (`https://192.168.20.6:8443`). Click **Pair**, paste the token, and
   compare the fingerprint the backup sees with the one dns1 showed.
3. The backup pulls everything once, and follows dns1's catalog zone so the
   primary's zones appear on it as secondaries.

The token can only call `/api/ha/sync/*`, only from `peer_address`, and only
over HTTPS to a pinned certificate. The primary stores only its hash. A new
token replaces the old one; the backup must then pair again.

**Certificate renewals.** When the primary presents a certificate other
than the pinned one, the backup accepts it only if the public certificate
authorities (the Mozilla roots Daygle ships) trust it for the host name in
the primary's console URL, as a browser would. The backup then pins the
new fingerprint once the primary has accepted its token, and records
"Pinned dns1's renewed console certificate ..." in the audit log. So a
primary with a Let's Encrypt certificate keeps syncing through its
renewals. Use the name the certificate covers in the console URL (for
example `https://dns1.example.net:8443`, not an IP address). A
self-signed certificate, or one from a private CA, cannot be checked that
way: when it changes, pair again.

### How it syncs

The primary keeps a **revision**, a number that goes up whenever the
synced data changes (it is derived from a digest of the snapshot, so no
write path can forget to bump it). The backup asks for the revision every
`sync_interval_secs` (60) and normally pulls a snapshot when it changes. A forced sync or missing local AI state also triggers a pull. When the
primary has a `peer_url` (the backup's console URL), it also sends a notify
after each change, so the backup pulls straight away.

Each sync is applied live, without a restart, and recorded in the audit log
as "Synced revision N from dns1". The HA page shows sync errors. A failed
transfer of AI labels stops before applying the snapshot. The backup commits settings,
tables, shared certificates, ACME settings, zone extras, AI results and the
revision in one SQLite transaction. A failure in that transaction rolls it
back and the next poll retries. Live changes follow the commit. Listener
changes, catalog reloads, zone transfers, DHCP lease exchange and optional
model downloads are outside this transaction.

### Runtime recovery

The backup waits for the DNS supervisor to finish rebinding. If binding
fails it attempts to restore the previous listeners. A failed catalog build
keeps the serving indexes. A failed policy or resolver build keeps the
previous engine. These operations recover independently. The saved
revision stays committed and other successful changes remain active.

Check **High Availability** for pending runtime changes. Fix the reported
cause (for example a port already in use), then choose **Sync Now** or wait
for the next poll. The backup retries failed listener, catalog, network,
policy, resolver and IXFR changes using the latest local settings, even
when the revision is unchanged or the primary cannot be contacted.
A listener retry can briefly interrupt service. A failed restore can leave
the node without working listeners. Verify DNS after recovery. Restarting
loads the saved configuration, so resolve binding conflicts before restarting.
Zone transfers, external lease exchanges and model downloads remain separate.

### Alerts and independent monitoring

Under **Settings → Notifications**, enable alerts and configure a webhook
or email. The High Availability event covers observed dual ownership and
pending runtime changes. Queuing an alert suppresses repeats of that
event for six hours while it persists. Recovery re-arms the alert.

For an independent view, scrape both fixed management addresses from a
third host with a separate network path. Use the [Prometheus setup](API.md)
with HTTPS and read-only credentials. Add a unique shared label to the
two targets of each pair, for example

```yaml
static_configs:
  - targets: ["dns1.example.com:5443", "dns2.example.com:5443"]
    labels:
      ha_pair: office
```

Run `promtool test rules docs/ha-alerts.test.yml` from the repository root.
Load [ha-alerts.yml](ha-alerts.yml) through Prometheus `rule_files`. A
15-second scrape and evaluation interval works with the example delays.
Keep both targets configured. The rules cannot detect a pair removed from
discovery altogether. Confirm both nodes are configured for the same VIP.
This monitor can report dual ownership during a peer partition if both
management paths still work. It has no authority to force an election or
shut down a node. Never infer that a missing target is safely fenced.

### What syncs

| Synced from the primary | Never synced (each node's own) |
|---|---|
| Recursion, encrypted DNS, policy and blocklists, RPZ, DNS64, ECS, RRL, rate limits, DDR, block page, alerts, reports, syslog, log export, OpenTelemetry export, dnstap, display, networks | `[ha]` itself |
| DNS accounts, blocking groups, split horizon, device names | `[ai]` (each node runs its own model, or none) |
| Console users, two-factor, API tokens (`sync_users`, on by default) | `[web]`, `[updates]`, `[logging]` |
| AI results (see below) | Ports, certificate file paths and anything else only in the TOML file |
| Certificates marked **Shared with backup** | Query logs, statistics |
| Let's Encrypt settings: CA, email, Cloudflare token (once saved on the primary) | Each node's ACME account (the backup registers its own) |
| `[dhcp]` and the DHCP leases, with **DHCP failover** on (see DHCP) | `[dhcp]` and the leases otherwise |
| Record weights, failover priorities, health checks, zone aliases (see Zones) | Zone records (replicated by catalog zone and zone transfer instead) |

On the backup, synced sections are read-only: the console shows a banner
("This is the backup (dns2). Settings are managed on dns1 and copied
here") and the API answers `409 Conflict` with the primary's name for any
write to them.

### Zones

Zone records are not part of the snapshot; DNS already has a way to copy
them. **Set up zone replication** on the primary creates a catalog zone
(`catalog.ha.invalid` by default), allows zone transfers to the backup
(`axfr_networks`) and sends it NOTIFY (`notify_targets`). Pairing makes the
backup a consumer of that catalog zone, so every primary zone appears on the
backup as a secondary and stays current. A zone the backup already has
(for example from before pairing) is left alone: delete it there to let the
catalog zone take it over. Turning NOTIFY on for the first time
needs a restart of the primary, and the page says so.

A zone transfer carries DNS records only. What the primary keeps beside a
zone's records comes with the sync instead, and the backup applies it to
its copy of the zone, so it answers as the primary does:

- **Load-balancing weights** on A/AAAA records;
- **Failover priorities and health checks**: the backup runs the checks
  itself, so it leaves a failing address out of its answers even while the
  primary is down;
- **Zone aliases**.

They are matched to the backup's copy by owner name, type and content, so
the backup's own zones, and any zone it hosts itself under the same name,
are never touched. As on the primary, weights and failover apply only to
unsigned zones: a signed zone is served exactly as the primary signed it.
A promoted backup makes them its own along with the unsigned zones it takes over (see Promoting the backup).

### AI results

On the primary, open **High Availability → AI Sync**. Leave **Sync AI
results to the backup** and all three result types selected for consistent
filtering. These are also the defaults for existing installations.
Select **Save AI Sync** after changing a selection.

On the backup, the same tab shows the last applied selection, the primary's
scanner mode and model backend, stored counts, and the time of last contact.
Use **Sync Now** to pull immediately or **Reload** to refresh the display.
Contact is marked overdue after two polling intervals plus one minute.
A deselected result type is cleared on the next successful sync, including
from the backup's database. A disconnected backup keeps its previous
results until they expire or sync resumes. Other HA data still syncs.

The backup can enforce the following results even with its own scanner off.

- **Threat blocks**, only while the primary's AI is in *enforce* mode, with
  their expiry times;
- **Category labels**, paged (`/api/ha/sync/ai-labels`) and only when they
  changed, up to 500 000 entries;
- **Exemptions** (explicit allow rules), which win over the synced blocks.

Marking a detection as **Not a Threat** withdraws the corresponding block.
It does not create an allow rule. Disabling exemption sync can cause a local
scanner on the backup to block domains exempted on the primary.

The equivalent startup configuration in `[ha]` is
`sync_ai = { enabled = true, threats = true, labels = true, exemptions = true }`.
Training data, scanner settings and Ollama stay local. By default the local
scanner operates independently and model files stay on their original node.

#### Optional recovery settings

Under **High Availability → AI Sync → Recovery** choose either option
independently. Save on each affected node.

- **Scanner takeover delay** on the backup corresponds to
  `ha.ai_failover_delay_secs`. Zero leaves the local AI independent. For
  automatic standby, set 30–86400 seconds (for example 300), enable the
  backup's local AI and autonomy, and restart if the AI engine is absent.
  Confirm standby on the HA page. Synced decisions still apply. Scheduled
  scans and local AI enforcement resume only after an initial sync and
  failed connection polls spanning the delay while the backup owns the
  floating address. Poll timing adds latency. Authentication failures
  don't qualify. A response from the primary or loss of the address
  returns the scanner to standby. A running scan may finish. Local
  decisions stay local. Disabling standby restores independent operation.
- **Stage trained models** requires `ha.sync_models = true` on both nodes.
  After a revision check, the paired backup checks up to hourly or on
  **Sync Now**, using the pinned HA connection. The primary's AI engine
  must be available. Changed copies of `learned.bin` and
  `learned-detector.bin` (up to 128 MiB each) are SHA-256 checked and
  individually replaced in `daygle-dns.ha-models/` beside `daygle-dns.db`
  (the directory follows the database stem). Reload the page for results.
  A missing file, an error or disabling sync leaves the previous copy.
  These are inactive recovery copies. Verify provenance, freshness and
  compatibility before manual use. Takeover uses the backup's local models.

Label pages must match the snapshot digest, count and expected offsets.
The primary reuses the sorted labels for the transfer. The backup saves
changed AI results together in one database transaction before publishing
them to the live filters.

The block reason and **Explain** say "blocked by dns1's AI (synced)". Expired entries
stop matching on their own.

### Certificates

A certificate syncs only when it is marked **Shared with backup** on the
primary (for example the DoT/DoH certificate for `dns.example.com`, when
clients use the floating address under one name). On the backup a shared
certificate is read-only, is never renewed by ACME there, and is reloaded by
the listeners using it without a restart. When a synced certificate expires
within 14 days and no sync succeeded for 24 hours, the HA page warns and
offers **Make local**, which turns it into the backup's own certificate.

The primary's **Let's Encrypt settings** (the CA, the contact email and the
Cloudflare API token for the DNS challenge) are copied too, once they have
been saved on the primary, and are read-only on the backup. So a promoted
backup, a certificate made local, or a certificate the backup requests for
its own console (for example `dns2.lan.example.net`) renews with them. A
primary on an older version sends none, and the backup keeps its own.

### DHCP

Without DHCP failover, DHCP is each node's own: run it on one node only, or
on both with split, non-overlapping pools. The HA page warns when both nodes
serve DHCP.

With **DHCP failover** (a checkbox on the primary's HA page,
`ha.dhcp_failover`):

- The backup copies the primary's `[dhcp]` section (scopes, reservations,
  options, the DNS zone for lease names); on the backup the DHCP settings
  are read-only. Each node keeps its own test ports (`port_v4`, `port_v6`).
- The backup copies the primary's bound leases on every poll
  (`ha.sync_interval_secs`), so after a takeover it renews devices' leases
  and does not hand their addresses to others (and sends its own back; see
  below).
- Only the node holding the floating address serves DHCP; the other is on
  **Standby** (DHCP page and HA page). keepalived moving the address moves
  DHCP with it within about two seconds.
- For 30 minutes after taking over, a node pings an address before offering
  it (an ICMP echo for DHCPv4, ICMPv6 for DHCPv6): a device may hold one the
  other node handed out after the last lease sync. An address that answers
  is skipped for an hour.
- A scope with no DNS servers hands out each node's own address; the HA page
  warns. List the floating address instead.
- Leave a scope's interface empty (matched by subnet) unless both nodes use
  the same interface names.
- Leases go both ways on every poll: the backup sends the primary the
  leases it handed out while it held the address (until the primary holds
  them; never copies of the primary's own, so a lease released or deleted
  on the primary stays gone), so the primary knows them when it takes the
  address back. Each side keeps whichever lease of an
  address runs longer. Leases given out between the last poll and a
  switchover are covered by the ping check.
- A lease that ends on the primary (released or declined by the device,
  expired, or deleted on the DHCP page) ends on the backup at the next poll,
  unless the backup gave that device the address again itself since.
- Turning DHCP failover off turns DHCP off on the backup (two servers with
  the same scopes and no shared leases would hand addresses out twice).
- A promoted backup serves DHCP with the settings and leases it copied,
  and keeps DHCP failover on, so a new backup paired with it takes them over
  again.

### Promoting the backup

If the primary is gone for good, **Promote to primary** on the backup: it
stops pulling, the synced certificates become its own (with their ACME
settings and the primary's Let's Encrypt settings, so it renews them), the synced AI results are dropped, and the
sync token is forgotten. Its settings stay as they were synced, DHCP
failover included.

It also takes over the zones it copied through the old primary's catalog
zone, and stops following that catalog (which deletes none of them):

- An **unsigned** zone becomes the node's own zone, with the primary's
  weights, failover priorities, health checks and aliases. It can be
  edited, and it is published to a new backup.
- A **signed** zone keeps answering exactly as the old primary signed it,
  read-only. The node has no keys to sign it again, so its signatures
  expire, and the HA page warns until it is dealt with. For each one:
  export the zone, delete it, import the exported file, sign it, and give
  the parent zone the new DS record.

Set up a new backup by pairing it with the promoted node, after
**Set up zone replication** on the promoted node.

## API

See [API.md](API.md#high-availability).

## Troubleshooting

- **"the HA helper is not installed"**: re-run `install.sh`; it creates
  `$DATA_DIR/ha` and the `daygle-dns-ha.path` unit.
- **keepalived errors** are shown on the HA page from `last-error`; the full
  log is `journalctl -u daygle-dns-ha -u keepalived`.
- **Both nodes hold the address** (split brain): VRRP adverts are not
  reaching the peer. A [witness](#witness) prevents this. Check `peer_address` on both nodes, that protocol 112
  (VRRP) is allowed between them, and that `virtual_router_id` and
  `vrrp_password` match. The backup warns if both nodes report ownership
  during a successful revision poll. This requires both nodes to be upgraded.
  Without a witness, full isolation leaves no way to observe the peer.
  Both nodes may then serve DNS or DHCP and run local AI. Isolate one
  owner before reconnecting and check lease conflicts. Configure a
  [witness](#witness) so that only one node holds the address.
- **"The witness check is failing"** on the HA page: the node reaches
  neither its peer's DNS server nor the witness's lease. Check that the DNS
  port is the same on both nodes, that each answers the other, and that
  UDP 5399 reaches the witness. `daygle-dns ha-check --witness --verbose`
  says why.
- **The backup cannot sync**: the HA page shows the last error. "the
  primary's certificate changed ... not publicly trusted for this address"
  means the primary's console certificate was replaced by one the backup
  cannot check (self-signed, a private CA, or a name other than the one in
  the console URL): pair again with the new fingerprint. A `403` means the
  request did not come from `peer_address`.

## Reproducing the VRRP lab

CI runs the lab on one Linux runner after the workspace tests.
On a disposable Linux test machine with unprivileged user and network
namespaces, install keepalived, iproute2, util-linux, curl and Python 3.
Build `daygle-dns` and run `scripts/test-ha-vrrp.sh` from the repository
root. Set `DAYGLE_BIN` to an absolute binary path for a non-default build.
The script creates two network namespaces, uses real DNS processes and
keepalived, and feeds `ha-check` results through a tracked health file.
It tests DNS replies across failover and failback, reproduces dual
ownership during isolation, then checks convergence after repair. It
then starts a witness and checks that the same split leaves the address on
one node only, and that with the witness also gone neither node keeps it.
It does not exercise systemd, native keepalived script execution or two
physical machines. Verify those on your staging pair before deployment.
