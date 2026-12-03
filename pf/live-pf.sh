#!/bin/sh
# Cloud Pavilion: open, for one live session only, its sandbox's way to this Mac's LiveKit media ports (docs/LIVE.md §11).
# Installed root-owned at /Library/PrivilegedHelperTools/pavilion-live-pf by `sudo node/pf/install.sh live`, with one sudoers line
# so pavilion-node may run it, and nothing else, without a password.
#
#   pavilion-live-pf add lv_<20 hex> 10.89.<n>.0/24     pass TCP 7881 and UDP 7882 from that network to its gateway only
#   pavilion-live-pf remove lv_<20 hex>                  flush that session's rules
#   pavilion-live-pf flush-stale [lv_<20 hex> …]         flush every session's rules but those named (the sessions running);
#                                                        at most 8 named. pavilion-node calls it at its start, so a node
#                                                        that crashed mid-session leaves no rule behind.
#
# The rules are written here, never taken from the caller: the caller only names sessions and a network, and each is
# checked against fixed patterns. Rules go in com.apple/pavilion/live/<session>, which node/pf/pavilion.conf evaluates
# before its block rule; everything else from a job VM stays dropped. flush-stale touches only anchors whose whole name
# is com.apple/pavilion/live/lv_<20 hex>, as pfctl lists them; anything else it reads is left alone.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

die() { echo "pavilion-live-pf: $*" >&2; exit 2; }

# A session id, exactly: lv_ and 20 lower-case hex digits.
is_session() {
  case "$1" in
    lv_[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) return 0 ;;
    *) return 1 ;;
  esac
}
flush() {
  pfctl -q -a "com.apple/pavilion/live/$1" -F rules 2>/dev/null || true
  pfctl -q -a "com.apple/pavilion/live/$1" -F states 2>/dev/null || true
}

cmd=${1:-}
case "$cmd" in
  add)
    [ $# -eq 3 ] || die "usage: add <session> 10.89.<n>.0/24"
    session=$2
    is_session "$session" || die "the session is lv_ and 20 hex digits"
    net=$3
    case "$net" in
      10.89.[0-9].0/24|10.89.[0-9][0-9].0/24|10.89.[0-9][0-9][0-9].0/24) ;;
      *) die "the network is 10.89.<n>.0/24" ;;
    esac
    n=${net#10.89.}; n=${n%.0/24}
    case "$n" in 0?*) die "no leading zeros" ;; esac
    [ "$n" -le 255 ] || die "the network is 10.89.<0-255>.0/24"
    gw="10.89.$n.1"
    printf 'pass in quick inet proto tcp from %s to %s port 7881 keep state\npass in quick inet proto udp from %s to %s port 7882 keep state\n' \
      "$net" "$gw" "$net" "$gw" | pfctl -q -a "com.apple/pavilion/live/$session" -f -
    ;;
  remove)
    [ $# -eq 2 ] || die "usage: remove <session>"
    is_session "$2" || die "the session is lv_ and 20 hex digits"
    flush "$2"
    ;;
  flush-stale)
    shift
    [ $# -le 8 ] || die "flush-stale keeps at most 8 sessions"
    for k in "$@"; do is_session "$k" || die "a session to keep is lv_ and 20 hex digits"; done
    keep=" $* "
    # Each listed anchor whose whole name is ours; anything else in the listing is ignored.
    pfctl -a com.apple/pavilion/live -s Anchors 2>/dev/null | while read -r line; do
      case "$line" in
        com.apple/pavilion/live/*) s=${line#com.apple/pavilion/live/} ;;
        *) continue ;;
      esac
      is_session "$s" || continue
      case "$keep" in *" $s "*) continue ;; esac
      flush "$s"
    done
    ;;
  *) die "usage: add <session> 10.89.<n>.0/24 | remove <session> | flush-stale [<session> …]" ;;
esac
