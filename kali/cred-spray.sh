#!/bin/sh
# Test a SMALL set of known/default credentials against one service with netexec.
# This is credential TESTING of known pairs, not a wordlist brute-force. The sandbox
# scope-locks the target. Usage: cred-spray <proto> <target> <users_csv> <passwords_csv>
set -u
proto="$1"
target="$2"
users=$(echo "$3" | tr ',' ' ')
passes=$(echo "$4" | tr ',' ' ')
nxc "$proto" "$target" -u $users -p $passes 2>&1 | grep -E '\[\+\]|\[-\]|Pwn3d' | head -80
