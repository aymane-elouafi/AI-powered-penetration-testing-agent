#!/bin/sh
# Run nuclei's vulnerability templates against one web URL. Bounded so it can't run away.
# Templates are baked into the image; -duc skips the runtime update check.
# Usage: nuclei-scan <url>
set -u
url="$1"
nuclei -u "$url" -silent -nc -duc -timeout 8 -retries 1 -rl 150 \
       -severity critical,high,medium,low 2>/dev/null | head -150
