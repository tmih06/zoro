#!/usr/bin/env bash
# Container entrypoint: everything (ompig-slim, the zoro plugin, pentest
# tools) already lives inside this container — just exec the harness.
#   zoro-entrypoint            -> ompig-slim TUI (default)
#   zoro-entrypoint shell      -> interactive bash in the container
#   zoro-entrypoint <args...>  -> ompig-slim <args...>
set -euo pipefail
if [[ "${1:-}" == "shell" ]]; then
  shift
  exec bash "$@"
fi
exec ompig-slim "$@"
