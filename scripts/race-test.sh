#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

bootstrap=codemeld.dev/codemeld/internal/bootstrap
uninstall='SkillUninstall|SkillLifecycle|SkillPause'
install='SkillInstall|GitHub'
confine='SkillState|Confine|RealHelper'

packages="$(go list ./...)"
others=()
while IFS= read -r package; do
  if [ -n "$package" ] && [ "$package" != "$bootstrap" ]; then others+=("$package"); fi
done <<<"$packages"
if [ "${#others[@]}" -eq 0 ]; then
  echo "race-test: go list returned no packages to test" >&2
  exit 1
fi

descendants() {
  ps -A -o pid= -o ppid= | awk -v roots="${1//$'\n'/ }" '
    BEGIN { n = split(roots, r); for (i = 1; i <= n; i++) root[r[i]] = 1 }
    { parent[$1] = $2 }
    END {
      for (pid in parent) {
        p = pid
        while (p in parent && !(p in root)) p = parent[p]
        if (p in root) print pid
      }
    }' | sort -n
}

cleanup() {
  trap '' INT TERM HUP
  local roots found stopped=""
  roots="$(jobs -pr)"
  if [ -n "$roots" ]; then
    # Tests start children in process groups of their own, so the tree is frozen before it is killed:
    # a child started or orphaned in between would escape.
    while found="$(descendants "$roots")" && [ "$found" != "$stopped" ]; do
      stopped="$found"
      kill -STOP $stopped 2>/dev/null || true
    done
    kill -KILL $roots $stopped 2>/dev/null || true
    wait 2>/dev/null || true
  fi
  rm -rf "$tmp"
}

tmp="$(mktemp -d)"
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Without job control, bash starts background commands with SIGINT ignored, and the tests would inherit that.
set -m

{
  go build -race ./... || true
  # Some tests build the codemeld binary themselves, without the race detector and with CGO_ENABLED=0.
  CGO_ENABLED=0 go build ./... || true
  go test -race -c -o /dev/null ./internal/bootstrap
} </dev/null >/dev/null 2>&1 &
wait "$!" || true

pids=()
start() {
  go test -race -timeout 30m "$@" </dev/null >"$tmp/${#pids[@]}.out" 2>&1 &
  pids+=("$!")
}

start "${others[@]}"
start ./internal/bootstrap -run "$uninstall"
start ./internal/bootstrap -run "$install" -skip "$uninstall"
start ./internal/bootstrap -run "$confine" -skip "$uninstall|$install"
start ./internal/bootstrap -skip "$uninstall|$install|$confine"

status=0
for pid in "${pids[@]}"; do
  wait "$pid" || status=1
done
for i in "${!pids[@]}"; do
  cat "$tmp/$i.out"
done
exit "$status"
