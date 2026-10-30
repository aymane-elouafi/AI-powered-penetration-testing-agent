#!/bin/sh
# Two-phase nmap: find open ports FAST, then run -sV -sC only on those.
#
# Why: `-sV -sC` across top-1000/all ports on a service-rich host can blow past a
# --host-timeout, and nmap then discards the WHOLE host's results (0 ports). Finding
# the open ports first (cheap) and version-scanning only those is faster and never
# throws away what it found. Output is nmap XML on stdout (parsed by agent/parsers/nmap).
#
# Usage: recon-nmap <target-ip> [top1000|all|<port,list>]
set -u
target="$1"
spec="${2:-top1000}"

case "$spec" in
  all)             prange="-p-" ;;
  top1000|"")      prange="--top-ports 1000" ;;
  *)               prange="-p $spec" ;;
esac

# Phase 1: fast port discovery (no version/scripts). --min-rate keeps even a fully
# filtered / phantom host bounded; --host-timeout caps it as a backstop.
open=$(nmap -Pn -T4 --max-retries 1 --min-rate 1500 --host-timeout 90s $prange "$target" -oG - 2>/dev/null \
        | grep -oE '[0-9]+/open' | cut -d/ -f1 | paste -sd,)

if [ -z "$open" ]; then
  # Nothing open (or host unreachable): emit a valid XML host-up record, no ports.
  nmap -Pn -sn "$target" -oX - 2>/dev/null
  exit 0
fi

# Phase 2: version + default scripts, only on the open ports (so it stays well inside
# the timeout even on a host with many services).
nmap -Pn -sV -sC -T4 --host-timeout 240s -p"$open" "$target" -oX -
