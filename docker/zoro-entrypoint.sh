#!/usr/bin/env bash
# Container entrypoint: everything (OpenCode Native, the zoro plugin, pentest
# tools) already lives inside this container — install/refresh zoro assets and
# exec the native harness. OpenCode loads the zoro plugin, global overlay
# instructions, agents, skill, theme, and config from ~/.config/opencode.
#   zoro-entrypoint              -> OpenCode Native TUI (default)
#   zoro-entrypoint shell        -> interactive bash in the container
#   zoro-entrypoint <args...>    -> opencode-native <args...>
set -euo pipefail
# /usr/local/bin first: ProjectDiscovery's httpx must win over the pip
# httpx console script in /opt/venv/bin (belt-and-braces alongside the
# image ENV PATH order). /opt/opencode/native keeps the native client next to
# its bundled OpenCode server.
export PATH="/usr/local/bin:/opt/opencode/native:/opt/venv/bin:${PATH}"
export HOME="${HOME:-/home/agent}"
export XDG_CONFIG_HOME="/home/agent/.config"
export XDG_DATA_HOME="/home/agent/.local/share"
export XDG_CACHE_HOME="/home/agent/.cache"
export XDG_STATE_HOME="/home/agent/.local/state"
# run.sh starts the container as root with the caller's UID/GID so every file
# created in the bind-mounted workspace belongs to the host user. Normalize
# ownership of the workspace and persisted OpenCode config/data volumes, then
# drop privileges.
if [[ "$(id -u)" == "0" && -n "${ZORO_HOST_UID:-}" ]]; then
  host_gid="${ZORO_HOST_GID:-$ZORO_HOST_UID}"
  mkdir -p /home/agent/.config/opencode /home/agent/.local/share/opencode \
    /home/agent/.local/state/opencode /home/agent/.cache/opencode \
    /tmp/zoro-scratch /workspace
  chown -R "$ZORO_HOST_UID:$host_gid" /workspace \
    /home/agent/.config/opencode /home/agent/.local/share/opencode \
    /home/agent/.local/state/opencode /home/agent/.cache/opencode \
    /tmp/zoro-scratch 2>/dev/null || true
  chown "$ZORO_HOST_UID:$host_gid" /home/agent 2>/dev/null || true
  exec setpriv --reuid="$ZORO_HOST_UID" --regid="$host_gid" --clear-groups "$0" "$@"
fi
# Host runtime directories are meaningless inside the container. Drop unusable
# values rather than trying to create the host's /run/user or macOS temp path.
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
# Refresh zoro-owned OpenCode agents, skill, plugin, theme, and config before
# OpenCode loads them. This also migrates persistent OpenCode config volumes.
if [[ "${ZORO_SKIP_ASSET_INSTALL:-0}" != "1" ]]; then
  zoro-install-assets >/dev/null
fi
if [[ "${1:-}" == "shell" ]]; then
  shift
  exec bash "$@"
fi
exec opencode-native "$@"
