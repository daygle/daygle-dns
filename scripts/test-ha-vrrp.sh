#!/usr/bin/env bash
# Two real DNS and VRRP processes in disposable Linux network namespaces.
# Never change a host interface. CI can start as root in a private network.
set -euo pipefail
if [[ ${1:-} != --inside ]]; then
    export DAYGLE_BIN=${DAYGLE_BIN:-"$PWD/target/debug/daygle-dns"}
    export HA_PARENT_NS
    HA_PARENT_NS=$(readlink /proc/self/ns/net)
    if (( EUID == 0 )); then
        exec unshare --net bash "$0" --inside
    fi
    exec unshare --user --map-root-user --net bash "$0" --inside
fi
[[ $(readlink /proc/self/ns/net) != "${HA_PARENT_NS:?}" && $(id -u) == 0 ]]
work=$(mktemp -d)
echo "Lab logs: $work"
cd "$work"
cleanup() {
    for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
    wait || true
    if [[ -e 1.log && -e 2.log && ! -f passed ]]; then
        tail -n 25 1.log 2.log >&2
    fi
}
trap cleanup EXIT
unshare --net sleep 180 &
peer=$!
sleep .3
remote() { nsenter -t "$peer" -n "$@"; }
[[ $(remote readlink /proc/self/ns/net) != "$(readlink /proc/self/ns/net)" ]]
ip link add dns1 type veth peer name dns2
ip link set dns2 netns "$peer"
ip link set lo up
remote ip link set lo up
ip addr add 192.0.2.1/24 dev dns1
remote ip addr add 192.0.2.2/24 dev dns2
ip link set dns1 up
remote ip link set dns2 up
export DAYGLE_DNS_WITNESS_SECRET=lab-witness-shared-secret
for n in 1 2; do
    # Each node's HA directory is beside its database.
    mkdir -p "$work/node$n/ha"
    role=primary
    if [[ $n == 2 ]]; then role=backup; fi
    cat >"$n.toml" <<CONFIG
[server]
listen = "0.0.0.0"
port = 5300
[recursive]
enabled = false
[authoritative]
database = "$work/node$n/$n.db"
[api]
enabled = true
auth_required = false
listen = "127.0.0.1"
port = 5380
[ha]
enabled = true
role = "$role"
node_name = "dns$n"
interface = "dns$n"
virtual_address = "192.0.2.5/24"
peer_address = "192.0.2.$((3-n))"
peer_url = "https://192.0.2.$((3-n)):8443"
witness_address = "192.0.2.1:5399"
witness_secret = "$DAYGLE_DNS_WITNESS_SECRET"
CONFIG
    # An unprivileged user namespace denies setgroups, which keepalived
    # calls before running scripts. Feed the real probe through track_file.
    echo 0 >"$n.health"
    # The witness gate, as track_file with no weight: non-zero means FAULT.
    echo 0 >"$n.witness"
    cat >"$n.conf" <<CONFIG
track_file health {
    file $work/$n.health
    weight 1
}
track_file witness {
    file $work/$n.witness
    weight 0
}
vrrp_instance DAYGLE_DNS {
    state BACKUP
    interface dns$n
    virtual_router_id 53
    priority $((200 - 50*n))
    advert_int 1
    preempt_delay 1
    unicast_peer {
        192.0.2.$((3-n))
    }
    virtual_ipaddress {
        192.0.2.5/24 dev dns$n
    }
    track_file {
        health
        witness
    }
}
CONFIG
    run=()
    if [[ $n == 2 ]]; then run=(nsenter -t "$peer" -n); fi
    "${run[@]}" "$DAYGLE_BIN" --config "$n.toml" >"$n.dns" 2>&1 &
    if [[ $n == 1 ]]; then primary=$!; fi
    "${run[@]}" curl --noproxy '*' -fsS --retry 6 --retry-connrefused --retry-delay 1 \
        -H 'Content-Type: application/json' -d '{"name":"lab.test"}' http://127.0.0.1:5380/api/zones >/dev/null
    "${run[@]}" "$DAYGLE_BIN" ha-check --config "$n.toml" --verbose
    (
        failures=0
        passes=0
        while true; do
            if "${run[@]}" "$DAYGLE_BIN" ha-check --config "$n.toml" 2>/dev/null; then
                failures=0
                passes=$((passes+1))
                if (( passes == 2 )); then echo 0 >"$n.health"; fi
            else
                passes=0
                failures=$((failures+1))
                if (( failures == 2 )); then echo -60 >"$n.health"; fi
            fi
            sleep 2
        done
    ) &
    # The witness gate, once the lab turns the witness on.
    (
        while true; do
            if [[ ! -e witness-on ]] || "${run[@]}" "$DAYGLE_BIN" ha-check --config "$n.toml" --witness 2>/dev/null; then
                state=0
            else
                state=1
            fi
            if [[ $(cat "$n.witness") != "$state" ]]; then echo "$state" >"$n.witness"; fi
            sleep 1
        done
    ) &
    "${run[@]}" keepalived -n -P -l -f "$work/$n.conf" -p "$work/$n.pid" -r "$work/$n.vrrp" >"$n.log" 2>&1 &
done
owners() {
    if ip -4 addr show dev dns1 | grep -q '192.0.2.5/'; then printf 1; fi
    if remote ip -4 addr show dev dns2 | grep -q '192.0.2.5/'; then printf 2; fi
    return 0
}
expect() {
    for _ in {1..20}; do
        sleep 1
        if [[ $(owners) == "$1" ]]; then echo "$2: VIP on $1"; return; fi
    done
    echo "$2 failed, VIP on $(owners)" >&2
    tail -n 25 1.log 2.log
    exit 1
}
probe() {
    python3 - <<'PROBE'
import socket
query = bytes.fromhex("432100000001000000000000036c616204746573740000060001")
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.settimeout(2)
    sock.connect(("192.0.2.5",5300))
    sock.send(query)
    reply = sock.recv(4096)
    assert reply[:2] == query[:2] and reply[2] & 128 and not reply[3] & 15 and reply[6:8] == bytes([0,1])
PROBE
}
expect 1 startup
probe
kill "$primary"
wait "$primary" || true
expect 2 failover
probe
"$DAYGLE_BIN" --config 1.toml >>1.dns 2>&1 &
expect 1 failback
probe
# Both hosts keep their own working link but cannot hear the peer.
ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:ff nud permanent dev dns1
remote ip neigh replace 192.0.2.1 lladdr 02:00:00:00:00:ff nud permanent dev dns2
expect 12 partition
ip neigh del 192.0.2.2 dev dns1
remote ip neigh del 192.0.2.1 dev dns2
expect 1 recovery
sleep 4
probe
[[ $(owners) == 1 ]]

# With a witness, the same partition leaves the address on one node only.
"$DAYGLE_BIN" witness --listen 192.0.2.1:5399 >witness.log 2>&1 &
witness=$!
touch witness-on
# A witness that just started grants nothing until earlier leases lapsed.
sleep 9
expect 1 witness
stays() {
    for _ in {1..12}; do
        sleep 1
        if [[ $(owners) != "$1" ]]; then
            echo "$2 failed, VIP on $(owners)" >&2
            tail -n 25 1.log 2.log
            exit 1
        fi
    done
    echo "$2: VIP stays on ${1:-neither}"
}
partition() {
    ip neigh replace 192.0.2.2 lladdr 02:00:00:00:00:ff nud permanent dev dns1
    remote ip neigh replace 192.0.2.1 lladdr 02:00:00:00:00:ff nud permanent dev dns2
}
heal() {
    ip neigh del 192.0.2.2 dev dns1
    remote ip neigh del 192.0.2.1 dev dns2
}
partition
stays 1 "partition with witness"
probe
heal
expect 1 "recovery with witness"
probe
# Node 1's server stops answering DNS while it keeps running: it gives the
# lease up, so the backup, which no longer hears it, can take over.
iptables -I INPUT -p udp --dport 5300 -j DROP
expect 2 "primary DNS down with witness"
probe
iptables -D INPUT -p udp --dport 5300 -j DROP
expect 1 "primary DNS back with witness"
sleep 4
probe
# The witness gone as well: neither node may keep the address.
kill "$witness"
wait "$witness" || true
partition
expect "" "partition without the witness"
stays "" "partition without the witness"
heal
expect 1 "recovery without the witness"
sleep 4
probe
touch passed
