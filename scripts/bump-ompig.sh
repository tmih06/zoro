#!/usr/bin/env bash
# bump-ompig.sh — move every ompig-slim pin in the repo to a new ref and set
# the zoro plugin version to match.
#
# Version scheme (mirror + suffix): ompig-slim vX.Y.Z maps to zoro
# vX.Y.Z-zoro.N, N counting rebuilds against that same ompig ref
# (1 for the first, 2 for a zoro-only rebuild, ...). The suffix keeps the
# zoro<->ompig mapping unambiguous while allowing multiple zoro releases
# per ompig release.
#
# Usage:
#   scripts/bump-ompig.sh --current
#       Print the currently pinned ompig-slim ref (from the Dockerfile).
#   scripts/bump-ompig.sh --next-zoro-version <ompig-ref>
#       Print the next zoro version (without leading v) for that ref,
#       based on existing git tags.
#   scripts/bump-ompig.sh <ompig-ref> <zoro-version>
#       e.g. scripts/bump-ompig.sh v0.4.0 0.4.0-zoro.1
#       Rewrite the pin in Dockerfile (ARG default), .github/workflows/ci.yml
#       (OMPIG_REF), README.md, Makefile, run.sh, and the plugin Version
#       const in internal/report/report.go. Prints "old -> new" lines and
#       rewrites only those files; committing/pushing/tagging is the
#       caller's job (see .github/workflows/sync-ompig.yml).
set -euo pipefail
cd "$(dirname "$0")/.."

# Files where every literal occurrence of the old ref is a pin reference.
PIN_FILES=(Dockerfile .github/workflows/ci.yml Makefile run.sh)

die() { printf 'bump-ompig: %s\n' "$*" >&2; exit 1; }

current_pin() {
  local pin
  pin="$(grep -E '^ARG OMPIG_SLIM_REF=' Dockerfile | head -1 | cut -d= -f2-)"
  [[ -n "$pin" ]] || die "OMPIG_SLIM_REF not found in Dockerfile"
  printf '%s\n' "$pin"
}

next_zoro_version() {
  local ref="$1" base esc max tag n
  [[ "$ref" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
    || die "bad ompig ref: $ref (want vX.Y.Z[-suffix])"
  base="${ref#v}"
  esc="$(printf '%s' "$base" | sed 's/\./\\./g')"
  max=0
  while IFS= read -r tag; do
    [[ -n "$tag" ]] || continue
    n="${tag##*-zoro.}"
    [[ "$n" =~ ^[0-9]+$ ]] || continue
    (( 10#$n > max )) && max=$((10#$n))
  done <<< "$(git tag -l "v${base}-zoro.*" 2>/dev/null | grep -E "^v${esc}-zoro\\.[0-9]+$" || true)"
  # No prior rebuild for this ompig ref -> start at 1 even if an exact
  # v<base> tag exists (legacy exact-mirror tags don't consume a slot).
  printf '%s-zoro.%s\n' "$base" "$((max + 1))"
}

case "${1:-}" in
  --current)
    current_pin
    ;;
  --next-zoro-version)
    [[ $# -eq 2 ]] || die "usage: bump-ompig.sh --next-zoro-version <ompig-ref>"
    next_zoro_version "$2"
    ;;
  -*)
    die "unknown flag: $1 (see header for usage)"
    ;;
  "")
    die "usage: bump-ompig.sh <ompig-ref> <zoro-version> | --current | --next-zoro-version <ref>"
    ;;
  *)
    [[ $# -eq 2 ]] || die "usage: bump-ompig.sh <ompig-ref> <zoro-version>"
    new_ref="$1"; zoro_version="$2"
    [[ "$new_ref" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
      || die "bad ompig ref: $new_ref (want vX.Y.Z[-suffix])"
    [[ "$zoro_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
      || die "bad zoro version: $zoro_version (want X.Y.Z[-suffix], no leading v)"
    case "$zoro_version" in
      "${new_ref#v}"|"${new_ref#v}-"*) ;;
      *) die "zoro version $zoro_version must mirror ompig ref $new_ref (scheme: <ompig>-zoro.<n>)" ;;
    esac

    old_ref="$(current_pin)"
    for f in "${PIN_FILES[@]}"; do
      [[ -f "$f" ]] || die "expected file missing: $f"
      if grep -qF "$old_ref" "$f"; then
        # Every literal occurrence of the old ref in these files is a pin
        # reference (build-arg default/comment, CI env, messages) — the
        # build itself reads the ARG/env, never the literal.
        sed -i "s/${old_ref//./\\.}/${new_ref//./\\.}/g" "$f"
        printf '%s: %s -> %s\n' "$f" "$old_ref" "$new_ref"
      fi
    done
    # README gets targeted replacements only (pin contexts), so illustrative
    # version examples and historical notes are never rewritten.
    old_esc="${old_ref//./\\.}"
    sed -i \
      -e "s/pinned ${old_esc}/pinned ${new_ref}/g" \
      -e "s/ompig-slim@${old_esc}/ompig-slim@${new_ref}/g" \
      -e "s/default \*\*\`${old_esc}\`/default **\`${new_ref}\`/g" \
      README.md
    printf 'README.md: pin contexts %s -> %s\n' "$old_ref" "$new_ref"
    grep -qF "$new_ref" Dockerfile || die "Dockerfile pin not updated (ARG line?)"
    grep -qF "$new_ref" .github/workflows/ci.yml || die "ci.yml OMPIG_REF not updated"
    # The Dockerfile ARG default is authoritative; assert it landed.
    [[ "$(current_pin)" == "$new_ref" ]] || die "Dockerfile ARG OMPIG_SLIM_REF != $new_ref after bump"

    report_go="internal/report/report.go"
    sed -i "s/^const Version = \".*\"/const Version = \"${zoro_version}\"/" "$report_go"
    grep -qE "^const Version = \"${zoro_version//./\\.}\"" "$report_go" \
      || die "Version const not updated in $report_go"
    printf '%s: Version -> %s (ompig-slim %s)\n' "$report_go" "$zoro_version" "$new_ref"
    ;;
esac
