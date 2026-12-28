#!/bin/bash
# Real kernel test (root, Linux): a NAS 192.168.1.11 with two LANs, a tunnel and a Docker bridge sends Wake-on-LAN. The
# computers are switched off, so their cards have no address; a raw socket sees what arrives on the cable.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); all="nas switch pc odd tv box router far"
clean() { for n in $all; do ip netns del w$n 2>/dev/null || true; done; rm -rf "$work"; }
trap clean EXIT
for n in $all; do ip netns add w$n; ip -n w$n link set lo up; done
cable() { ip link add "$2" netns w$1 type veth peer name "$4" netns w$3; ip -n w$1 link set "$2" up; ip -n w$3 link set "$4" up; }
ip -n wswitch link add lan type bridge; ip -n wswitch link set lan up
cable nas eth0 switch p1; cable pc eth0 switch p2; cable odd eth0 switch p3; cable router lan0 switch p4
for p in p1 p2 p3 p4; do ip -n wswitch link set $p master lan; done
cable nas eth1 tv eth0
ip -n wnas link add docker0 type bridge; ip -n wnas link set docker0 up
cable nas veth0a1b box eth0; ip -n wnas link set veth0a1b master docker0
cable router net1 far eth0
ip -n wnas addr add 192.168.1.11/24 dev eth0; ip -n wnas addr add 192.168.7.1/24 dev eth1; ip -n wnas addr add 172.17.0.1/16 dev docker0
ip -n wrouter addr add 192.168.1.1/24 dev lan0; ip -n wrouter addr add 99.99.99.1/24 dev net1
ip netns exec wrouter sysctl -qw net.ipv4.ip_forward=1
ip -n wnas route add default via 192.168.1.1
ip -n wodd addr add 99.99.99.9/24 dev eth0  # Another address than its LAN, on the same cable.
ip -n wnas link add wgs0 type wireguard; ip -n wnas addr add 10.9.9.2/24 dev wgs0; ip -n wnas link set wgs0 up
cat > "$work/card.py" <<'PY'
import socket, sys
mac = bytes.fromhex(sys.argv[2].replace(':', ''))
card = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
card.bind((sys.argv[1], 0)); card.settimeout(6)
open(sys.argv[3] + '.ready', 'w').close()
found = 0
try:
    while True:
        frame = card.recv(2048)
        if frame[:6] == b'\xff' * 6 and b'\xff' * 6 + mac * 16 in frame:  # Sent to everybody on this cable, and meant for this card.
            found += 1
except TimeoutError:
    pass
open(sys.argv[3], 'w').write(str(found))
PY
try() {  # name, MAC that is sent for, who must get it
  local who mac=$2
  rm -f "$work"/got.*
  for who in pc odd tv box far; do ip netns exec w$who python3 "$work/card.py" eth0 "$mac" "$work/got.$who" & done
  ip netns exec wnas python3 "$work/card.py" wgs0 "$mac" "$work/got.tunnel" &
  for who in pc odd tv box far tunnel; do until [ -e "$work/got.$who.ready" ]; do sleep 0.1; done; done
  ip netns exec wnas env NAS_STATE_DIR="$work" PYTHONPATH="$here/app/common:$here/app/next/agent" python3 -B -c "import nas_wake; problem = nas_wake.send('$mac', {'wgs0'}); assert problem == '', problem"
  wait
  for who in pc odd tv; do [ "$(cat "$work/got.$who")" = 6 ] || { echo "$1: $who got $(cat "$work/got.$who") packets, not 6"; exit 1; }; done
  for who in box far tunnel; do [ "$(cat "$work/got.$who")" = 0 ] || { echo "$1: $who must not get it"; exit 1; }; done
  echo "$1: OK"
}
try 'LAN, address 99.99.99.9 on the same cable, second LAN' aa:bb:cc:dd:ee:02
ip netns exec wnas iptables -P FORWARD DROP; ip netns exec wnas iptables -P INPUT DROP
try 'with a firewall that lets nothing in' aa:bb:cc:dd:ee:03
ip -n wnas link set eth0 down
ip netns exec wnas env NAS_STATE_DIR="$work" PYTHONPATH="$here/app/common:$here/app/next/agent" python3 -B -c "import nas_wake; assert nas_wake.send('aa:bb:cc:dd:ee:02', {'wgs0'}) == ''"
ip -n wnas addr flush dev eth0; ip -n wnas addr flush dev eth1
ip netns exec wnas env NAS_STATE_DIR="$work" PYTHONPATH="$here/app/common:$here/app/next/agent" python3 -B -c "import nas_wake; assert 'LAN' in nas_wake.send('aa:bb:cc:dd:ee:02', {'wgs0'})"
echo 'wake: OK'
