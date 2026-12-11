#!/usr/bin/env bash
# Run a go command with the staged PiG SDK wired in via a temporary replace.
#
# The staged SDK lives at <PIG_HOME|~/.pi>/state/pigsdk/sdk-<hash> once any
# ompig-slim session (or `extension init`) has run. main go.mod and
# cmd/zoro/go.mod both get the replace; both are restored on exit.
set -euo pipefail
cd "$(dirname "$0")/.."

config_root="${PIG_HOME:-$HOME/.pi}"
root=""
for cand in "$config_root"/state/pigsdk/sdk-*/go.mod; do
  [[ -e "$cand" ]] || continue
  root="$(dirname "$cand")"
done
if [[ -z "$root" ]]; then
  printf 'no staged SDK under %s/state/pigsdk; run ompig-slim once (or `ompig-slim extension init /tmp/x`) first\n' "$config_root" >&2
  exit 1
fi

restore() {
  [[ -f go.mod.zoro-bak ]] && mv go.mod.zoro-bak go.mod
  [[ -f cmd/zoro/go.mod.zoro-bak ]] && mv cmd/zoro/go.mod.zoro-bak cmd/zoro/go.mod
}
trap restore EXIT

cp go.mod go.mod.zoro-bak
cp cmd/zoro/go.mod cmd/zoro/go.mod.zoro-bak
printf '\nreplace github.com/MichaelKinsy/PiG/extensions/sdk => %s\n' "$root" >> go.mod
printf '\nreplace github.com/MichaelKinsy/PiG/extensions/sdk => %s\n' "$root" >> cmd/zoro/go.mod

"$@"
