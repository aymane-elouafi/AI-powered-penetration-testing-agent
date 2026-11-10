# Kali-based toolbox the agent runs commands inside: recon/enum tools PLUS the
# Metasploit Framework for exploit validation. Exploits run only against in-scope
# targets (firewall + command-level scope check) and only after operator approval.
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
      metasploit-framework netcat-traditional \
      iptables iproute2 openvpn ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# searchsploit's DB ships with exploitdb; refresh is manual/offline to stay deterministic.
COPY firewall.sh /usr/local/bin/firewall.sh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
# nuclei (broad web/network vulnerability templates) in its own layer so the big
# Metasploit layer above stays cached. Templates baked in so no runtime download.
RUN apt-get update && apt-get install -y --no-install-recommends nuclei \
    && rm -rf /var/lib/apt/lists/* \
    && (nuclei -update-templates -silent 2>/dev/null || true)

COPY recon-nmap.sh /usr/local/bin/recon-nmap
COPY msf-run.sh /usr/local/bin/msf-run
COPY msf-search.sh /usr/local/bin/msf-search
COPY msf-info.sh /usr/local/bin/msf-info
COPY nuclei-scan.sh /usr/local/bin/nuclei-scan
COPY cred-spray.sh /usr/local/bin/cred-spray
RUN chmod +x /usr/local/bin/firewall.sh /usr/local/bin/entrypoint.sh \
             /usr/local/bin/recon-nmap /usr/local/bin/msf-run /usr/local/bin/msf-search \
             /usr/local/bin/msf-info /usr/local/bin/nuclei-scan /usr/local/bin/cred-spray

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
