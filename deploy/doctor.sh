#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C WG_COLOR_MODE=never
/usr/local/bin/awg3setup verify >/dev/null
source /etc/awg3panel/bootstrap.env
systemctl is-active --quiet awgtop.service
systemctl is-active --quiet awg3panel.service
IFACE=${AWG_IFACE:-awgtop}
[[ $(/opt/awgtop/bin/awg show "$IFACE" listen-port) == 3478 ]]
[[ $(cat "/sys/class/net/${IFACE}/mtu") == 1280 ]]
[[ $(sysctl -n net.ipv4.ip_forward) == 1 ]]
code=000
for _ in {1..20}; do
  code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --connect-timeout 1 --max-time 2 "http://${AWG_PANEL}:8081/" || true)
  [[ "$code" != 401 ]] || break
  sleep .2
done
[[ "$code" == 401 ]] || { printf 'FAIL: panel did not become ready with HTTP401\n' >&2; exit 1; }
for tuple in 'filter INPUT AWG3P_IN' 'filter FORWARD AWG3P_FWD' 'nat POSTROUTING AWG3P_NAT' 'mangle FORWARD AWG3P_MSS'; do
  read -r table parent chain <<< "$tuple"
  iptables -w 10 -t "$table" -S "$parent" | grep -Eq -- "-j ${chain}( |$)" || { printf 'FAIL: missing jump %s -> %s\n' "$parent" "$chain" >&2; exit 1; }
done
iptables -w 10 -t nat -C AWG3P_NAT -s "$AWG_NETWORK" -o "$AWG_EGRESS" -j MASQUERADE
if [[ -n "${AWG_PORT_HOP:-}" ]]; then
  hop_colon=${AWG_PORT_HOP/-/:}
  iptables -w 10 -t nat -S PREROUTING | grep -Eq -- "-j AWG3P_HOP( |$)" || { printf 'FAIL: missing jump PREROUTING -> AWG3P_HOP\n' >&2; exit 1; }
  iptables -w 10 -t nat -C AWG3P_HOP -i "$AWG_EGRESS" -p udp --dport "$hop_colon" -j REDIRECT --to-ports 3478 || { printf 'FAIL: missing port-hop redirect %s\n' "$AWG_PORT_HOP" >&2; exit 1; }
fi
printf 'OK: userspace AWG, UDP3478, MTU1280, forwarding, scoped NAT, VPN-only panel HTTP401.\n'
printf 'External client/ISP, DNS, IPv6 and provider firewall still require verification.\n'
