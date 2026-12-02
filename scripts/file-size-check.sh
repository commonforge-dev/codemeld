#!/usr/bin/env bash
set -euo pipefail

max=600
root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$root"

dirs=()
for d in internal cmd; do
  if [ -d "$d" ]; then dirs+=("$d"); fi
done

allowlist="$(grep -vE '^[[:space:]]*(#|$)' .file-size-allow || true)"

over_paths=""
new=""
if [ "${#dirs[@]}" -gt 0 ]; then
  while IFS= read -r -d '' f; do
    n=$(($(wc -l <"$f")))
    [ "$n" -gt "$max" ] || continue
    over_paths+="$f"$'\n'
    if ! grep -qxF -- "$f" <<<"$allowlist"; then
      new+="  $f: $n lines"$'\n'
    fi
  done < <(find "${dirs[@]}" -type f -name '*.go' ! -name '*_test.go' -print0 | sort -z)
fi

stale=""
while IFS= read -r entry; do
  [ -z "$entry" ] && continue
  if ! grep -qxF -- "$entry" <<<"$over_paths"; then
    stale+="  $entry"$'\n'
  fi
done <<<"$allowlist"

status=0
if [ -n "$new" ]; then
  echo "file-size-check: files over $max lines:" >&2
  printf '%s' "$new" >&2
  echo "file-size-check: move part of each file into a new file in the same package." >&2
  status=1
fi
if [ -n "$stale" ]; then
  echo "file-size-check: remove these from .file-size-allow:" >&2
  printf '%s' "$stale" >&2
  status=1
fi
exit "$status"
