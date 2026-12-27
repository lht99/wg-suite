#!/bin/bash
# Real kernel test (root, Linux): laptop .9 and PC .5 both have the gateway .2 and each other as peers, but their
# direct way is dead. Without the relay the PC drops what comes from .9 through the gateway; with it both ways work.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); net=10.9.9.0/24
clean() { for n in hub lap pc; do ip netns del t$n 2>/dev/null || true; done; rm -rf "$work"; }
trap clean EXIT
tool="$work/wg"; cp "$(command -v wg)" "$tool"  # Ubuntu lets the installed one read /etc/wireguard only.
for n in hub lap pc; do
  ip netns add t$n; ip -n t$n link set lo up
  "$tool" genkey | tee "$work/$n.key" | "$tool" pubkey > "$work/$n.pub"
done
link() {  # name, number: a cable between the gateway and one device
  ip link add v$1 netns thub type veth peer name eth0 netns t$1
  ip -n thub addr add 192.168.$2.1/24 dev v$1; ip -n thub link set v$1 up
  ip -n t$1 addr add 192.168.$2.2/24 dev eth0; ip -n t$1 link set eth0 up
}
link lap 81; link pc 82
wire() { ip -n t$1 link add wgs0 type wireguard; ip netns exec t$1 "$tool" set wgs0 private-key "$work/$1.key" listen-port 51820; ip -n t$1 addr add $2 dev wgs0; ip -n t$1 link set wgs0 up; }
wire hub 10.9.9.2/24; wire lap 10.9.9.9/24; wire pc 10.9.9.5/24
peer() { ip netns exec t$1 "$tool" set wgs0 peer "$(cat "$work/$2.pub")" allowed-ips "$3" ${4:+endpoint $4} persistent-keepalive 1; }
peer hub lap 10.9.9.9/32; peer hub pc 10.9.9.5/32
peer lap hub 10.9.9.0/24 192.168.81.1:51820              # The configuration with "through this gateway".
peer pc hub 10.9.9.2/32 192.168.82.1:51820
peer pc lap 10.9.9.9/32                                  # No way there: the direct connection is dead.
ip netns exec thub sysctl -qw net.ipv4.ip_forward=1
ip netns exec thub iptables -P FORWARD DROP
rules() { ip netns exec thub env PYTHONPATH="$here/app/common" python3 -B -c "import wg_forward as f; $1"; }
reach() { ip netns exec t$1 ping -c 3 -i 0.3 -W 2 $2 > /dev/null; }
rules "f.ensure('wgs0', '$net')"
sleep 2
reach lap 10.9.9.2 || { echo 'the gateway itself is not reached'; exit 1; }
if reach lap 10.9.9.5; then echo 'worked without the relay: this test proves nothing'; exit 1; fi
rules "f.ensure('wgs0', '$net', True); assert f.complete('wgs0', '$net', True)"
reach lap 10.9.9.5 || { echo 'the PC is not reached through the relay'; exit 1; }
ip netns exec tpc python3 -m http.server 3389 --bind 10.9.9.5 --directory "$work" > /dev/null 2>&1 & server=$!
sleep 1
ip netns exec tlap curl -sf -m 5 http://10.9.9.5:3389/pc.pub | cmp - "$work/pc.pub" || { kill $server; echo 'TCP does not pass'; exit 1; }
kill $server
rules "f.remove('wgs0', '$net', only_relay=True); assert f.complete('wgs0', '$net')"
sleep 1
if ip netns exec tlap curl -sf -m 3 http://10.9.9.5:3389/pc.pub; then echo 'still open after switching it off'; exit 1; fi
echo 'relay: OK'
# The gateway gets another address while it runs, also where Linux drops the second address together with the first.
move() { ip netns exec thub env PYTHONPATH="$here/app/common" python3 -B -c "import ipaddress, wg_tunnel as t; t.set_address('', 'wgs0', ipaddress.ip_interface('$1/24'))"; }
for keep in 0 1; do
  ip netns exec thub sysctl -qw net.ipv4.conf.all.promote_secondaries=$keep net.ipv4.conf.wgs0.promote_secondaries=$keep
  move 10.9.9.7$keep
  [ "$(ip -n thub -4 -o addr show dev wgs0 | awk '{print $4}')" = "10.9.9.7$keep/24" ] || { echo 'wrong addresses'; exit 1; }
  reach lap 10.9.9.7$keep || { echo 'the gateway is not reached at its new address'; exit 1; }
  if reach lap 10.9.9.2; then echo 'the earlier address still answers'; exit 1; fi
done
echo 'address: OK'
