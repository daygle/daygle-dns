#!/usr/bin/env sh
# Daygle DNS - keepalived notify script.
#
# keepalived runs this (as the service account, via script_user) on every
# VRRP state change with: TYPE NAME STATE PRIORITY. It records the state and
# the time in <data>/ha/state, which the console reads for its HA badge.
# install.sh bakes in the directory (__DAYGLE_DNS_HA_DIR__); the script is
# root-owned and read-only, as keepalived's script security requires.

set -eu

HA_DIR="__DAYGLE_DNS_HA_DIR__"

case "${3:-}" in
  MASTER | BACKUP | FAULT | STOP) state=$3 ;;
  *) exit 0 ;;
esac

[ -d "$HA_DIR" ] && [ ! -L "$HA_DIR" ] || exit 0
tmp=$(mktemp "$HA_DIR/.state.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT HUP INT TERM
printf '%s %s\n' "$state" "$(date +%s)" >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$HA_DIR/state"
