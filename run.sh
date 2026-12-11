#!/usr/bin/env bash
# zoro — host entrypoint.
#
# Everything runs inside the zoro container (ompig-slim + zoro plugin +
# pentest tools, baked at image build). This script builds the image if
# needed, starts the container with your current directory bind-mounted at
# /workspace, and attaches you to ompig-slim inside it.
#
# Usage:
#   ./run.sh                  # pull image if needed, enter the harness
#   ./run.sh --build          # force local image rebuild first
#   ./run.sh shell            # bash shell inside the container instead
#   ./run.sh <ompig-args...>  # passed through to ompig-slim in the container
#
# Inside the harness: /zoro <target> starts a pentest scan.
#
# Environment:
#   ZORO_IMAGE     image tag (default: ghcr.io/tmih06/zoro:latest)
#   ZORO_HOME_VOL  named volume for ~/.pi (default: zoro-home) — persists
#                  logins, sessions, and settings across runs
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CALLER_DIR="$PWD"
IMAGE="${ZORO_IMAGE:-ghcr.io/tmih06/zoro:latest}"
VOLUME="${ZORO_HOME_VOL:-zoro-home}"

build=0
args=()
for a in "$@"; do
  if [[ "$a" == "--build" && ${#args[@]} -eq 0 ]]; then
    build=1
  else
    args+=("$a")
  fi
done

if [[ "$build" == "1" ]]; then
  echo "zoro: building image $IMAGE (ompig-slim v0.3.0 + zoro plugin + pentest tools)…" >&2
  docker build -t "$IMAGE" "$SCRIPT_DIR"
elif ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "zoro: pulling $IMAGE …" >&2
  if ! docker pull "$IMAGE"; then
    echo "zoro: pull failed — building locally instead" >&2
    docker build -t "$IMAGE" "$SCRIPT_DIR"
  fi
fi

tty_flags=(-i)
if [[ -t 0 && -t 1 ]]; then
  tty_flags=(-it)
fi

# Forward provider credentials that are already set on the host so the
# in-container harness can use them without a fresh /login. (The persisted
# ~/.pi volume also survives across runs.)
env_args=()
for key in OPENAI_API_KEY ANTHROPIC_API_KEY GEMINI_API_KEY GOOGLE_API_KEY \
           OPENROUTER_API_KEY XAI_API_KEY MISTRAL_API_KEY GROQ_API_KEY \
           DEEPSEEK_API_KEY DASHSCOPE_API_KEY OLLAMA_HOST; do
  if [[ -n "${!key:-}" ]]; then
    env_args+=(-e "$key")
  fi
done

exec docker run --rm "${tty_flags[@]}" \
  --cap-add NET_RAW \
  -v "$CALLER_DIR:/workspace" \
  -w /workspace \
  -v "$VOLUME:/home/agent/.pi" \
  -e TERM="${TERM:-xterm-256color}" \
  "${env_args[@]}" \
  "$IMAGE" "${args[@]}"
