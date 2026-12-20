#!/usr/bin/env bash
# fetch-opencode-release.sh — download one official OpenCode Native release
# bundle, verify its SHA-256 checksum, install the native TUI beside its
# bundled OpenCode server, and verify both report the expected versions.
#
# Usage:
#   scripts/fetch-opencode-release.sh <cli-rs-vX.Y.Z> <arch> <output-dir>
#
# <arch> accepts Debian/BuildKit names (amd64, arm64) plus common aliases
# (x64, x86_64, aarch64). The release bundle contains:
#   opencode-native  — the Rust native terminal client zoro launches
#   opencode         — the matching OpenCode server binary kept as its sibling
set -euo pipefail

die() { printf 'fetch-opencode-release: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 3 ]] || die "usage: $0 <cli-rs-vX.Y.Z> <arch> <output-dir>"
ref="$1"
arch="$2"
output_dir="$3"

[[ "$ref" =~ ^cli-rs-v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || die "bad native ref: $ref (want cli-rs-vX.Y.Z[-suffix])"
version="${ref#cli-rs-v}"

case "$arch" in
  amd64|x64|x86_64) rust_arch=x86_64 ;;
  arm64|aarch64) rust_arch=aarch64 ;;
  *) die "unsupported arch: $arch" ;;
esac

asset="opencode-native-${version}-${rust_arch}-unknown-linux-gnu.tar.gz"
base_url="https://github.com/anomalyco/opencode/releases/download/${ref}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 --connect-timeout 20 -o "$tmp/$asset" "$base_url/$asset"
curl -fsSL --retry 3 --connect-timeout 20 -o "$tmp/SHA256SUMS" "$base_url/SHA256SUMS"
grep "  ${asset}\$" "$tmp/SHA256SUMS" > "$tmp/$asset.sha256" \
  || die "checksum entry missing for $asset"
(cd "$tmp" && sha256sum -c "$asset.sha256" >/dev/null)

mkdir -p "$tmp/unpacked" "$output_dir"
tar -xzf "$tmp/$asset" -C "$tmp/unpacked"
bundle="$(find "$tmp/unpacked" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
[[ -n "$bundle" ]] || die "unexpected native bundle layout"
[[ -x "$bundle/opencode-native" && -x "$bundle/opencode" ]] \
  || die "native bundle missing opencode-native or bundled opencode"

install -m 0755 "$bundle/opencode-native" "$output_dir/opencode-native"
install -m 0755 "$bundle/opencode" "$output_dir/opencode"

native_version="$("$output_dir/opencode-native" --version 2>/dev/null || true)"
[[ "$native_version" == *"${version}"* ]] \
  || die "opencode-native reports '$native_version', want version ${version}"
server_version="$("$output_dir/opencode" --version 2>/dev/null || true)"
[[ "$server_version" == opencode\ v* ]] \
  || die "bundled opencode reports unexpected version '$server_version'"
if [[ -f "$bundle/opencode.version" ]]; then
  want_server="$(tr -d '[:space:]' < "$bundle/opencode.version")"
  [[ "$server_version" == "opencode v${want_server}" ]] \
    || die "bundled opencode version '$server_version' does not match opencode.version '$want_server'"
fi
printf 'installed opencode-native %s with %s\n' "$native_version" "$server_version"
