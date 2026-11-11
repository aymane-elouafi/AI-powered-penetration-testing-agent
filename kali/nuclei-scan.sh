#!/bin/sh
# Run nuclei's vulnerability templates against one web URL. Bounded so it can't run away.
# Templates are baked into the image; -duc skips the runtime update check.
# Usage: nuclei-scan <url>
set -u
url="$1"
# Capture stderr instead of hiding it: nuclei returning 0 bytes was recorded as a clean
# "done" in runs 22–25, masking a real failure (missing templates / bad flag). If there is
# no finding output, print the diagnostics so the step is seen as failed, not empty-success.
err=$(mktemp)
out=$(nuclei -u "$url" -nc -duc -timeout 8 -retries 1 -rl 150 \
             -severity critical,high,medium,low 2>"$err" | head -150)
if [ -n "$out" ]; then
  printf '%s\n' "$out"
else
  echo "[nuclei] no findings; diagnostics:"
  head -20 "$err"
fi
rm -f "$err"
