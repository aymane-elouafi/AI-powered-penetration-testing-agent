#!/bin/sh
# Read `info` for one or more Metasploit modules, so the agent can check affected versions,
# platform and targets BEFORE choosing which exploit to try. Read-only: queries the local
# module database and touches no target.
#
# Usage: msf-info <exploit/module> [exploit/module ...]
set -u
[ "$#" -eq 0 ] && { echo "no modules"; exit 0; }
cmd=""
for m in "$@"; do
  cmd="${cmd}info $m; "
done
msfconsole -q -x "${cmd}exit -y" 2>&1
