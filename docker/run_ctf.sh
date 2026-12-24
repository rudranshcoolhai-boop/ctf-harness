#!/usr/bin/env bash
set -euo pipefail

CHALLENGE_DIR=""
NETWORK_MODE="bridge"
IMAGE_NAME="ctf-harness:latest"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --challenge) CHALLENGE_DIR="$2"; shift 2 ;;
    --offline) NETWORK_MODE="none"; shift ;;
    --image) IMAGE_NAME="$2"; shift 2 ;;
    *) echo "Usage: $0 --challenge <dir> [--offline] [--image <name>]"; exit 1 ;;
  esac
done

if [[ -z "$CHALLENGE_DIR" || ! -d "$CHALLENGE_DIR" ]]; then
  echo "error: provide a valid --challenge <directory>"
  exit 1
fi

# Copy challenge to a disposable working copy so host files stay untouched
WORK_COPY="$(mktemp -d /tmp/ctf-work-XXXXXX)"
cp -a "$CHALLENGE_DIR"/. "$WORK_COPY"/
echo "[+] Disposable workspace: $WORK_COPY (network=$NETWORK_MODE)"

docker run --rm -it \
  --network="$NETWORK_MODE" \
  --cap-drop=ALL \
  --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined \
  -v "$WORK_COPY:/work" \
  -e GEMINI_API_KEY="${GEMINI_API_KEY:-}" \
  -e DEEPSEEK_API_KEY="${DEEPSEEK_API_KEY:-}" \
  -e KIMI_API_KEY="${KIMI_API_KEY:-}" \
  -e OPENCODE_API_KEY="${OPENCODE_API_KEY:-}" \
  -e WORKER_BASE_URL="${WORKER_BASE_URL:-https://api.deepseek.com/v1}" \
  -e WORKER_API_KEY="${WORKER_API_KEY:-${DEEPSEEK_API_KEY:-}}" \
  -e WORKER_MODEL="${WORKER_MODEL:-deepseek-chat}" \
  -e WORKER_REASONING_EFFORT="${WORKER_REASONING_EFFORT:-high}" \
  "$IMAGE_NAME" \
  bash -lc 'python3 -m tools.init_challenge --work /work >/dev/null && exec freehand'
