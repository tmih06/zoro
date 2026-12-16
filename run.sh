#!/usr/bin/env bash
# zoro — host entrypoint.
#
# Everything runs inside the zoro container (ompig-slim + zoro plugin +
# pentest tools, baked at image build). This script creates `.zoro/` in the
# current directory, bind-mounts that folder at /workspace (the agent's working
# directory), and attaches you to ompig-slim inside it.
#
# Usage:
#   ./run.sh                  # pull image if needed, enter pentest harness
#   ./run.sh --build          # force local image rebuild first
#   ./run.sh shell            # bash shell inside the container instead
#   ./run.sh <ompig-args...>  # passed through to ompig-slim in the container
#
# Inside the harness, ompig-slim loads the baked zoro overlay, skill, roles,
# and guard extension; name a target when you want authorized testing to begin.
#
# Environment:
#   ZORO_IMAGE     image tag (default: ghcr.io/tmih06/zoro:latest)
#   ZORO_HOME_VOL  named volume for ~/.pi (default: zoro-home) — persists
#                  logins, sessions, and settings across runs
#   ZORO_NO_UPDATE_CHECK=1
#                  skip the newer-image check/prompt on startup
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CALLER_DIR="$PWD"
WORKSPACE="$CALLER_DIR/.zoro"
IMAGE="${ZORO_IMAGE:-ghcr.io/tmih06/zoro:latest}"
VOLUME="${ZORO_HOME_VOL:-zoro-home}"

# The host .zoro/ folder is the entire zoro workspace; create it immediately so
# every artifact lives there and the container can mount it at /workspace.
mkdir -p "$WORKSPACE"/{notes,coverage,artifacts,attack-path,signals,candidates,verdicts,degradation,threat-models,reports,egress}
rm -f "$WORKSPACE/active.json"
if [[ ! -e "$WORKSPACE/.gitignore" ]]; then
  printf '*\n' > "$WORKSPACE/.gitignore"
fi

build=0
args=()
for a in "$@"; do
  if [[ "$a" == "--build" && ${#args[@]} -eq 0 ]]; then
    build=1
  else
    args+=("$a")
  fi
done

# --- update check ------------------------------------------------------------
# If the image already exists locally, compare its registry digest with the
# published one and ask before pulling a newer image. Best-effort: any
# failure (offline, local-only tag, no buildx) silently keeps the local
# image. ZORO_NO_UPDATE_CHECK=1 skips the check entirely.

short_digest() {
  local d="$1"
  if [[ ${#d} -gt 19 ]]; then printf '%s…' "${d:0:19}"; else printf '%s' "$d"; fi
}

local_image_digest() {
  docker image inspect "$IMAGE" --format '{{range .RepoDigests}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n 's/.*@\(sha256:[0-9a-fA-F]*\).*/\1/p' \
    | head -n 1
}

remote_image_digest() {
  docker buildx imagetools inspect "$IMAGE" 2>/dev/null \
    | awk '/^Digest:/ { print $2; exit }'
}

offer_image_update() {
  local local_digest="$1" remote_digest="$2" answer=""
  printf 'zoro: newer image available for %s (%s -> %s). Pull update now? [y/N] ' \
    "$IMAGE" "$(short_digest "$local_digest")" "$(short_digest "$remote_digest")" >&2
  IFS= read -r answer 2>/dev/null </dev/tty || answer=""
  answer="$(printf '%s' "$answer" | tr '[:upper:]' '[:lower:]')"
  [[ "$answer" == "y" || "$answer" == "yes" ]]
}

if [[ "$build" == "1" ]]; then
  echo "zoro: building image $IMAGE (ompig-slim v0.3.3-beta.776 + zoro plugin + pentest tools)…" >&2
  docker build -t "$IMAGE" "$SCRIPT_DIR"
elif ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "zoro: pulling $IMAGE …" >&2
  if ! docker pull "$IMAGE"; then
    echo "zoro: pull failed — building locally instead" >&2
    docker build -t "$IMAGE" "$SCRIPT_DIR"
  fi
elif [[ "${ZORO_NO_UPDATE_CHECK:-0}" != "1" ]]; then
  local_digest="$(local_image_digest)"
  remote_digest="$(remote_image_digest)"
  if [[ -n "$local_digest" && -n "$remote_digest" && "$local_digest" != "$remote_digest" ]]; then
    if [[ -t 0 ]]; then
      if offer_image_update "$local_digest" "$remote_digest"; then
        echo "zoro: pulling $IMAGE …" >&2
        if ! docker pull "$IMAGE"; then
          echo "zoro: update pull failed — continuing with existing local image" >&2
        fi
      else
        echo "zoro: continuing with existing local image" >&2
      fi
    else
      echo "zoro: newer image available for $IMAGE — continuing with local image (run interactively to be prompted, or: docker pull $IMAGE)" >&2
    fi
  fi
fi

tty_flags=(-i)
if [[ -t 0 && -t 1 ]]; then
  tty_flags=(-it)
fi

# Forward the host environment so provider credentials and user configuration
# are available in-container without a fresh /login. Docker owns a handful of
# process/container variables; forwarding those would point the harness at the
# host's home or otherwise corrupt its runtime, so they stay image-controlled.
# (The persisted ~/.pi volume also survives across runs.)
env_args=()
while IFS= read -r key; do
  case "$key" in
    HOME|HOSTNAME|OLDPWD|PATH|PWD|SHLVL|TERM|TMPDIR|XDG_RUNTIME_DIR|_) continue ;;
  esac
  env_args+=(-e "$key")
done < <(compgen -e)

exec docker run --rm "${tty_flags[@]}" \
  --cap-add NET_RAW \
  --user 0:0 \
  -e ZORO_HOST_UID="$(id -u)" \
  -e ZORO_HOST_GID="$(id -g)" \
  -v "$WORKSPACE:/workspace" \
  -w /workspace \
  -v "$VOLUME:/home/agent/.pi" \
  -e TERM="${TERM:-xterm-256color}" \
  "${env_args[@]}" \
  "$IMAGE" "${args[@]}"
