# Methodology — the agent's playbook

The thesis of this project: a **specialized** agent that runs the **complete** enumeration
checklist for every service, every time, beats a generalist that enumerates lazily. The model
supplies judgement; this methodology supplies the thoroughness. It is the single biggest lever
on results, because easy/medium boxes are won or lost in footprinting — the way in is almost
always a service, path, share, default credential or misconfiguration that a complete
enumeration would have found.

Synthesised from the established references:
- **PTES** (Penetration Testing Execution Standard) — the phase structure.
- **OWASP Web Security Testing Guide (WSTG)** — the web checks.
- **HackTricks** "pentesting <port>" pages — the de-facto per-service enumeration reference.
- **MITRE ATT&CK** — the technique tag on every step (see `agent/attack.py`).

## Honest scope

Two different things, not to be confused:
- **Enumeration completeness** — achievable to ~100%. This document is about that: miss nothing.
- **Exploitation success on arbitrary boxes** — NOT ~100%, for anyone. We reliably root
  known-vulnerable / easy boxes and give strong, researched leads on the rest. We do not
  promise 99.99% shells; we promise we won't miss the route when one exists and is in reach.

## Phases (and where each lives in the code)

1. **Identify** — host discovery + a full `-sV -sC` port/version scan (`recon-nmap`).
2. **Enumerate** — the per-service checklist below (`enum_plan` / `_METHODOLOGY` in planner.py),
   plus follow-ups driven by what was found (`_followups`): fetch a discovered web path, list a
   share, reuse a harvested username.
3. **Map vulns** — version-fit exploit search (Metasploit + Exploit-DB), nikto/nuclei, and
   **web research** for services with a vulnerability hint but no local module (`research.py`).
4. **Exploit** — the best-fitting module by version (`hypotheses.py`), bind-first payload, a
   retry ladder (payload → target → next module), always operator-approved.
5. **Post** — on a shell: loot flags, `sudo -l`, SUID, and local privesc leads.
6. **Follow-up** — anything the evidence opens up that the phases above didn't close.

The frontier is scored, not a fixed list: a likely shell outranks more enumeration, new
evidence re-prioritises, and nothing is proposed twice.

## Per-service enumeration checklist

The baseline the agent always runs (`_METHODOLOGY`), on top of which the exploit search,
credential spray and web research are layered:

| Service (port) | Checks |
|---|---|
| **web** (80/443/8080…) | whatweb fingerprint · wide dirbust (`.php,.txt,.bak,.zip,.old,.conf,.cgi`) · NSE `http-enum,http-headers,http-methods,http-robots.txt,http-webdav-scan,http-git,http-config-backup,http-shellshock,http-security-headers` · nikto · nuclei · fetch interesting discovered paths |
| **smb** (139/445) | enum4linux-ng (shares, users, OS, null session) · NSE `smb-protocols,smb-security-mode,smb-os-discovery,smb-enum-shares,smb-enum-users,smb-enum-domains,smb-enum-sessions,smb-vuln-*` · list readable shares · default-cred spray |
| **ftp** (21) | NSE `ftp-anon,ftp-syst,ftp-bounce,ftp-vsftpd-backdoor,ftp-proftpd-backdoor` · default-cred spray |
| **ssh** (22) | NSE `ssh2-enum-algos,ssh-auth-methods,ssh-hostkey,sshv1` · default-cred spray |
| **telnet** (23) | NSE `telnet-encryption,telnet-ntlm-info,banner` · default-cred spray |
| **smtp** (25/465/587) | NSE `smtp-commands,smtp-open-relay,smtp-enum-users,smtp-ntlm-info` |
| **dns** (53) | zone transfer (AXFR) · NSE `dns-nsid,dns-recursion,dns-service-discovery,dns-cache-snoop` |
| **pop3/imap** (110/143/993/995) | NSE `pop3-capabilities,imap-capabilities,*-ntlm-info` |
| **snmp** (161) | NSE `snmp-info,snmp-sysdescr,snmp-interfaces,snmp-processes,snmp-netstat` |
| **rpc/nfs** (111/2049) | `showmount -e` · NSE `rpcinfo,nfs-showmount,nfs-ls,nfs-statfs` |
| **ldap** (389/636) | NSE `ldap-rootdse,ldap-search` |
| **mysql** (3306) | NSE `mysql-info,mysql-empty-password,mysql-users,mysql-databases,mysql-variables` · spray |
| **mssql** (1433) | NSE `ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password` · spray |
| **postgres** (5432) | NSE `pgsql-brute` · spray |
| **rdp** (3389) | NSE `rdp-ntlm-info,rdp-enum-encryption` · spray |
| **winrm** (5985) | NSE `http-ntlm-info,http-title` · spray |
| **redis** (6379) | NSE `redis-info` |
| **mongodb** (27017) | NSE `mongodb-info,mongodb-databases` |
| **vnc** (5900) | NSE `vnc-info,vnc-title,realvnc-auth-bypass` |

Services nmap can't classify still get the full `-sC` default scripts from the identify phase,
and the web-research step covers anything the local tools don't.

## How this gets better over time

- **Learned exploits** (`store.remember_exploit`): a module+payload that worked on a fingerprint
  is tried first next run.
- **Web research** (`research.py`): fresh techniques for a service the local tools don't cover,
  fed into the strategist's reasoning.
- **Knowledge base**: enumeration tools that keep paying off get verified; dead ones demoted.

New services are added by extending `_METHODOLOGY` (one row) — no engine change.
