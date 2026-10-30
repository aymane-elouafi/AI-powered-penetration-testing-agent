# Kali-based toolbox the agent runs commands inside. Kept to the recon/enum
# tools the allowlist permits — no exploitation frameworks live here on purpose.
FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap \
      ffuf gobuster \
      whatweb nikto \
      smbclient enum4linux-ng nbtscan \
      netexec \
      dirb \
      dnsutils snmp onesixtyone \
      curl nfs-common ldap-utils \
      exploitdb \
      iptables iproute2 openvpn ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# searchsploit's DB ships with exploitdb; refresh is manual/offline to stay deterministic.
COPY firewall.sh /usr/local/bin/firewall.sh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY recon-nmap.sh /usr/local/bin/recon-nmap
RUN chmod +x /usr/local/bin/firewall.sh /usr/local/bin/entrypoint.sh /usr/local/bin/recon-nmap

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
