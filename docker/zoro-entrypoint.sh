#!/usr/bin/env bash
# Container entrypoint: everything (ompig-slim, the zoro plugin, pentest
# tools) already lives inside this container — just exec the harness. The
# pentest overlay is ompig-slim's native --append-system-prompt flag; skills,
# roles, theme, and tool defaults come from the installed agent config.
#   zoro-entrypoint            -> ompig-slim TUI with the zoro plugin (default)
#   zoro-entrypoint shell      -> interactive bash in the container
#   zoro-entrypoint <args...>  -> ompig-slim <args...>
set -euo pipefail
# /usr/local/bin first: ProjectDiscovery's httpx must win over the pip
# httpx console script in /opt/venv/bin (belt-and-braces alongside the
# image ENV PATH order).
export PATH="/usr/local/bin:/opt/venv/bin:${PATH}"
# run.sh starts the container as root with the caller's UID/GID so every file
# created in the bind-mounted workspace belongs to the host user. Normalize
# ownership of the workspace and persisted ~/.pi volume, then drop privileges.
if [[ "$(id -u)" == "0" && -n "${ZORO_HOST_UID:-}" ]]; then
  host_gid="${ZORO_HOST_GID:-$ZORO_HOST_UID}"
  mkdir -p /home/agent/.pi /tmp/zoro-scratch /workspace
  chown -R "$ZORO_HOST_UID:$host_gid" /workspace /home/agent/.pi /tmp/zoro-scratch 2>/dev/null || true
  chown "$ZORO_HOST_UID:$host_gid" /home/agent 2>/dev/null || true
  export HOME=/home/agent
  exec setpriv --reuid="$ZORO_HOST_UID" --regid="$host_gid" --clear-groups "$0" "$@"
fi
# Host runtime directories are meaningless inside the container. PiG uses
# XDG_RUNTIME_DIR (or TMPDIR) for extension sockets, so drop unusable values
# rather than trying to create the host's /run/user or macOS temp path.
if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then
  if [[ ! -d "$XDG_RUNTIME_DIR" || ! -O "$XDG_RUNTIME_DIR" || ! -w "$XDG_RUNTIME_DIR" ]]; then
    unset XDG_RUNTIME_DIR
  fi
fi
if [[ -n "${TMPDIR:-}" ]]; then
  if [[ ! -d "$TMPDIR" || ! -w "$TMPDIR" ]]; then
    unset TMPDIR
  fi
fi
# Refresh zoro-owned role/skill/theme assets before ompig-slim loads
# role settings and its subagent registry. This also migrates persistent zoro-home volumes.
if [[ "${ZORO_SKIP_ASSET_INSTALL:-0}" != "1" ]]; then
  zoro-install-assets >/dev/null
fi
if [[ "${1:-}" == "shell" ]]; then
  shift
  exec bash "$@"
fi
# Agent runs load zoro explicitly even when an old zoro-home volume lacks
# the baked extension setting. ompig-slim management
# subcommands do not accept --extension, so leave those invocations untouched.
if [[ $# -eq 0 || "${1:0:1}" == "-" ]]; then
  exec ompig-slim --extension /opt/zoro/zoro \
    --append-system-prompt /opt/zoro/assets/overlay.md "$@"
fi
exec ompig-slim "$@"
