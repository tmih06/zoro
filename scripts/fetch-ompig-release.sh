#!/usr/bin/env bash
# fetch-ompig-release.sh — download one official ompig-slim Linux release
# binary, verify its SHA-256 checksum and harness version, and optionally stage
# the PiG SDK used to compile extensions.
#
# Usage:
#   scripts/fetch-ompig-release.sh <vX.Y.Z-ref> <arch> <output-binary> [sdk-home]
#
# <arch> accepts Debian/BuildKit names (amd64, arm64) plus common aliases
# (x64, x86_64, aarch64). When sdk-home is supplied, `extension init` runs with
# PIG_HOME/HOME pointed there and the staged SDK is asserted.
set -euo pipefail

die() { printf 'fetch-ompig-release: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 3 || $# -eq 4 ]] || die "usage: $0 <vX.Y.Z-ref> <arch> <output-binary> [sdk-home]"
ref="$1"
arch="$2"
output="$3"
sdk_home="${4:-}"

[[ "$ref" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || die "bad ref: $ref (want vX.Y.Z[-suffix])"

case "$arch" in
  amd64|x64|x86_64) asset_arch=x64 ;;
  arm64|aarch64) asset_arch=arm64 ;;
  *) die "unsupported arch: $arch" ;;
esac

asset="ompig-slim-linux-${asset_arch}.tar.gz"
base_url="https://github.com/tmih06/ompig-slim/releases/download/${ref}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 --connect-timeout 20 -o "$tmp/$asset" "$base_url/$asset"
curl -fsSL --retry 3 --connect-timeout 20 -o "$tmp/$asset.sha256" "$base_url/$asset.sha256"
(cd "$tmp" && sha256sum -c "$asset.sha256" >/dev/null)

tar -xzf "$tmp/$asset" -C "$tmp" "ompig-slim/ompig-slim"
mkdir -p "$(dirname "$output")"
install -m 0755 "$tmp/ompig-slim/ompig-slim" "$output"

version="$(PIG_VERSION_FORMAT=harness "$output" --version)"
[[ "$version" == "${ref#v}" ]] \
  || die "release artifact reports harness version $version, want ${ref#v}"

if [[ -n "$sdk_home" ]]; then
  mkdir -p "$sdk_home" "$tmp/scaffold"
  PIG_HOME="$sdk_home" HOME="$sdk_home" "$output" extension init "$tmp/scaffold" >/dev/null
  ls "$sdk_home"/state/pigsdk/sdk-*/go.mod >/dev/null
fi
