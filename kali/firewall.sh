#!/usr/bin/env bash
# Lock outbound traffic to in-scope targets only. Built from $SCOPE_TARGETS
# (comma-separated CIDRs) passed in by the orchestrator from scope.yaml.
#
# Default policy is DROP. Even if the model or a target page tricks the agent
# into building a command for another host, the packets never leave the container.
set -euo pipefail

iptables -F OUTPUT
iptables -P OUTPUT DROP
iptables -P INPUT DROP
iptables -P FORWARD DROP

# Loopback and already-established replies.
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT  -i lo -j ACCEPT
iptables -A INPUT  -m state --state ESTABLISHED,RELATED -j ACCEPT

# DNS to the Docker-provided resolver only, so hostname-free tools still work
# without opening general egress. (The agent passes IPs, but tools may still
# need reverse lookups.)
if [[ -n "${DNS_SERVER:-}" ]]; then
  iptables -A OUTPUT -p udp --dport 53 -d "$DNS_SERVER" -j ACCEPT
  iptables -A OUTPUT -p tcp --dport 53 -d "$DNS_SERVER" -j ACCEPT
fi

# If an engagement VPN is used, allow reaching the VPN server itself so the
# tunnel can come up; traffic inside the tunnel is still constrained to scope.
if [[ -n "${VPN_REMOTE:-}" ]]; then
  iptables -A OUTPUT -d "$VPN_REMOTE" -j ACCEPT
fi

# The actual scope.
IFS=',' read -ra NETS <<< "${SCOPE_TARGETS:-}"
for net in "${NETS[@]}"; do
  net="$(echo "$net" | xargs)"   # trim
  [[ -z "$net" ]] && continue
  iptables -A OUTPUT -d "$net" -j ACCEPT
  iptables -A INPUT  -s "$net" -m state --state ESTABLISHED,RELATED -j ACCEPT
  echo "firewall: allow $net"
done

echo "firewall: default-drop policy active"
