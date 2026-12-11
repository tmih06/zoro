#!/usr/bin/env bash
# Container entrypoint: everything (ompig-slim, the zoro plugin, pentest
# tools) already lives inside this container — just exec the harness.
#   zoro-entrypoint            -> ompig-slim TUI (default)
#   zoro-entrypoint shell      -> interactive bash in the container
#   zoro-entrypoint <args...>  -> ompig-slim <args...>
set -euo pipefail
# /usr/local/bin first: ProjectDiscovery's httpx must win over the pip
# httpx console script in /opt/venv/bin (belt-and-braces alongside the
# image ENV PATH order).
export PATH="/usr/local/bin:/opt/venv/bin:${PATH}"
if [[ "${1:-}" == "shell" ]]; then
  shift
  exec bash "$@"
fi
exec ompig-slim "$@"
