#!/bin/sh
# Search Metasploit's exploit modules for a product keyword, so the agent can DISCOVER
# which exploit fits a service on any box (not just a hardcoded list). Read-only: it
# queries the local module database and touches no target.
#
# Usage: msf-search <keyword> [keyword ...]
set -u
[ "$#" -eq 0 ] && { echo "no query"; exit 0; }
echo "QUERY: $*"
msfconsole -q -x "search type:exploit $*; exit -y" 2>&1
