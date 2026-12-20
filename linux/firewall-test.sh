#!/bin/sh
# Tries pavilion.nft for real, in a throwaway container: its own network namespace stands in for the machine, others for
# a job's sandbox, your own container and a computer on the LAN. Never run it on a machine itself (it refuses).
#
#   docker run --rm --privileged -v "$PWD/node/linux:/t:ro" alpine:3.22 sh -c 'apk add -q nftables iproute2 python3 && sh /t/firewall-test.sh'
set -eu
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || { echo "only in a throwaway container"; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
ns() { ip netns add "$1"; ip link add "$2" type bridge; ip addr add "$3/24" dev "$2"; ip link set "$2" up
  ip link add "v$1" type veth peer name eth0 netns "$1"; ip link set "v$1" master "$2" up
  ip -n "$1" addr add "$4/24" dev eth0; ip -n "$1" link set eth0 up; ip -n "$1" link set lo up; ip -n "$1" route add default via "$3"; }
ns job podman1 10.89.7.1 10.89.7.2
ns job2 podman2 10.89.8.1 10.89.8.2
ns own podman0 10.88.0.1 10.88.0.2
ns lan lan0 192.0.2.1 192.0.2.9
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0
for i in podman1 podman2 podman0 lan0; do sysctl -qw "net.ipv4.conf.$i.rp_filter=0"; done
# What a spoofed packet does is seen by who hears it: UDP listeners that write down every sender.
cat > /tmp/hear.py <<'P'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", int(sys.argv[1])))
while True:
    d, a = s.recvfrom(99); open(sys.argv[2], "a").write(d.decode() + "\n")
P
cat > /tmp/say.py <<'P'
import socket, sys
src, dst, port, word = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4].encode()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((src, 0)); s.sendto(word, (dst, port))
P
cat > /tmp/tcp.py <<'P'
import socket, sys
s = socket.socket(); s.settimeout(1)
try: s.connect((sys.argv[1], int(sys.argv[2]))); print("open")
except OSError: print("shut")
P
python3 /tmp/hear.py 22 /tmp/heard & python3 -m http.server 47100 >/dev/null 2>&1 & python3 -m http.server 8080 >/dev/null 2>&1 &
ip netns exec lan python3 /tmp/hear.py 22 /tmp/heard-lan &
: > /tmp/heard; : > /tmp/heard-lan; sleep 1
# Any sender: root in a sandbox gives itself the address it wants to be.
for a in 203.0.113.5 192.0.2.8 10.88.0.2 10.89.8.2; do ip -n job addr add "$a/32" dev lo; done
say() { ip netns exec "$1" python3 /tmp/say.py "$2" "$3" 22 "$4"; sleep 0.2; }
tcp() { ip netns exec "$1" python3 /tmp/tcp.py "$2" "$3"; }
bad=0
check() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "WRONG $1: $2, not $3"; bad=1; fi; }
heard() { grep -qx "$2" "/tmp/$1" && echo heard || echo nothing; }
[ -z "${BEFORE:-}" ] || nft -f "$BEFORE"
[ -n "${BEFORE:-}" ] || nft -f "$HERE/pavilion.nft"
check "a job reaches its broker" "$(tcp job 10.89.7.1 47100)" open
check "a job can't reach a broker port on the machine's other addresses" "$(tcp job 192.0.2.1 47100)" shut
check "a job can't reach another service" "$(tcp job 10.89.7.1 8080)" shut
say job 10.89.7.2 10.89.7.1 honest;       check "a job's own address to a service" "$(heard heard honest)" nothing
say job 203.0.113.5 10.89.7.1 stranger;   check "a job as a stranger's address to a service" "$(heard heard stranger)" nothing
say job 192.0.2.8 10.89.7.1 lanface;      check "a job as a LAN computer to a service" "$(heard heard lanface)" nothing
say job 10.88.0.2 10.89.7.1 ownface;      check "a job as your own container to a service" "$(heard heard ownface)" nothing
say job 203.0.113.5 192.0.2.9 out;        check "a job as a stranger's address to the LAN" "$(heard heard-lan out)" nothing
say job 10.88.0.2 192.0.2.9 outown;       check "a job as your own container to the LAN" "$(heard heard-lan outown)" nothing
say job 10.89.8.2 10.89.7.1 otherjob;     check "a job as another job" "$(heard heard otherjob)" nothing
say own 10.88.0.2 10.88.0.1 mine;         check "your own container to this machine" "$(heard heard mine)" heard
say own 10.88.0.2 192.0.2.9 mineout;      check "your own container to the LAN" "$(heard heard-lan mineout)" heard
check "your own container to a service" "$(tcp own 10.88.0.1 8080)" open
check "your own container to a broker port" "$(tcp own 10.88.0.1 47100)" shut
check "a LAN computer to a broker port" "$(tcp lan 192.0.2.1 47100)" shut
check "a LAN computer to another service" "$(tcp lan 192.0.2.1 8080)" open
check "this machine to a broker port" "$(python3 /tmp/tcp.py 127.0.0.1 47100)" open
check "this machine to a broker port on its own LAN address" "$(python3 /tmp/tcp.py 192.0.2.1 47100)" open
say lan 192.0.2.9 192.0.2.1 lan;          check "a LAN computer to this machine" "$(heard heard lan)" heard
kill $(jobs -p) 2>/dev/null || true
exit $bad
