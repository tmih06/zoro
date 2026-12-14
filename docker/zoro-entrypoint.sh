#!/usr/bin/env bash
# Container entrypoint: everything (ompig-slim, the zoro plugin, pentest
# tools) already lives inside this container — just exec the harness. The
# installed plugin activates pentest mode as soon as the session starts.
#   zoro-entrypoint            -> ompig-slim TUI in pentest mode (default)
#   zoro-entrypoint shell      -> interactive bash in the container
#   zoro-entrypoint <args...>  -> ompig-slim <args...>
set -euo pipefail
# /usr/local/bin first: ProjectDiscovery's httpx must win over the pip
# httpx console script in /opt/venv/bin (belt-and-braces alongside the
# image ENV PATH order).
export PATH="/usr/local/bin:/opt/venv/bin:${PATH}"
# Refresh zoro-owned role/skill/theme assets before ompig-slim loads
# role settings and its subagent registry. This also migrates persistent zoro-home volumes.
if [[ "${ZORO_SKIP_ASSET_INSTALL:-0}" != "1" ]]; then
  /opt/zoro/zoro --install-assets
fi
if [[ "${1:-}" == "shell" ]]; then
  shift
  exec bash "$@"
fi
# Agent runs load zoro explicitly so the plugin is the mode even when an old
# zoro-home volume lacks the baked extension setting. ompig-slim management
# subcommands do not accept --extension, so leave those invocations untouched.
if [[ $# -eq 0 || "${1:0:1}" == "-" ]]; then
  exec ompig-slim --extension /opt/zoro/zoro "$@"
fi
exec ompig-slim "$@"
