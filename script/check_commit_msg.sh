#!/usr/bin/env bash
# Reject attribution trailers in commit messages.
set -euo pipefail
msg_file="$1"
if grep -qiE '^co-authored-by:' "$msg_file"; then
    echo 'error: commit message must not contain Co-Authored-By trailers' >&2
    exit 1
fi
