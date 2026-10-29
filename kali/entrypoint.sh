#!/usr/bin/env bash
# Bring up the firewall (and optional VPN), then stay alive so the orchestrator
# can `docker exec` tools into this container throughout the run.
set -euo pipefail

# Resolver the container was given, so DNS rules can target it specifically.
export DNS_SERVER="${DNS_SERVER:-$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf)}"

# Optional engagement VPN. Mount the .ovpn at /vpn/engagement.ovpn to enable.
if [[ -f /vpn/engagement.ovpn ]]; then
  export VPN_REMOTE="$(awk '/^remote /{print $2; exit}' /vpn/engagement.ovpn)"
  echo "entrypoint: starting VPN to $VPN_REMOTE"
  openvpn --config /vpn/engagement.ovpn --daemon --log /vpn/openvpn.log
  sleep 8
fi

/usr/local/bin/firewall.sh

echo "entrypoint: ready"
exec sleep infinity
