#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$(pwd)"
MODE="auto"
PROFILE="orchestrator"
TARGET_URL=""
GOAL="Analyze the challenge, verify prerequisites, and capture the flag / proof."
MAX_TURNS="25"

if [[ $# -gt 0 && "$1" != --* ]]; then
  WORK_DIR="$(cd "$1" && pwd)"
  shift
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --freehand)  MODE="freehand"; shift ;;
    --web)       MODE="web"; shift ;;
    --claude)    MODE="claude"; shift ;;
    --builtin)   MODE="builtin"; shift ;;
    --auto)      MODE="autonomous"; shift ;;
    --profile)   PROFILE="$2"; shift 2 ;;
    --url)       TARGET_URL="$2"; shift 2 ;;
    --goal)      GOAL="$2"; shift 2 ;;
    --max-turns) MAX_TURNS="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: ./start.sh [challenge_dir] [--auto | --freehand | --web | --claude | --builtin] [--url http://...] [--goal '...'] [--profile <role|name>]"
      exit 0
      ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

export PYTHONPATH="${REPO_DIR}:${PYTHONPATH:-}"
export PATH="${REPO_DIR}/.venv/bin:${HOME}/.local/bin:${PATH}"

mkdir -p "${HOME}/.freehand/skills"
cp "${REPO_DIR}/freehand/AGENTS.md" "${HOME}/.freehand/AGENTS.md"
cp -r "${REPO_DIR}/freehand/skills/"* "${HOME}/.freehand/skills/"

if [[ ! -f "${WORK_DIR}/state.json" ]]; then
  echo "[+] Running zero-LLM auto-routing & recon in ${WORK_DIR}..."
  if [[ -n "$TARGET_URL" ]]; then
    python3 -m tools.init_challenge --work "${WORK_DIR}" --url "${TARGET_URL}" >/dev/null
  else
    python3 -m tools.init_challenge --work "${WORK_DIR}" >/dev/null
  fi
fi

eval "$(python3 -m tools.models --env-exports "${PROFILE}")"
cd "${WORK_DIR}"

if [[ "$MODE" == "autonomous" ]]; then
  echo "[+] Launching AUTONOMOUS solve loop (${CTF_ACTIVE_MODEL} @ ${CTF_ACTIVE_BASE_URL})"
  exec python3 -m tools.chat --work "${WORK_DIR}" --profile "${PROFILE}" --auto --goal "${GOAL}" --max-turns "${MAX_TURNS}"
fi

if [[ "$MODE" == "claude" ]]; then
  cp "${REPO_DIR}/freehand/AGENTS.md" "${WORK_DIR}/CLAUDE.md"
  echo "[+] Launching Claude Code interactive chat in ${WORK_DIR}"
  exec env -u ANTHROPIC_API_KEY claude
fi

if [[ "$MODE" == "web" ]]; then
  echo "[+] Launching Freehand browser chat UI in ${WORK_DIR}"
  exec freehand web
fi

if [[ "$MODE" == "freehand" || ( "$MODE" == "auto" && -x "$(command -v freehand || true)" ) ]]; then
  echo "[+] Launching Freehand terminal chat in ${WORK_DIR} (${CTF_ACTIVE_MODEL} @ ${CTF_ACTIVE_BASE_URL})"
  exec freehand \
    --provider openai-chat \
    --api-base "${CTF_ACTIVE_BASE_URL}" \
    --model "${CTF_ACTIVE_MODEL}" \
    --api-key-env "${CTF_ACTIVE_KEY_ENV}"
fi

echo "[+] Launching built-in interactive chat window in ${WORK_DIR} (type /auto to let it run hands-free)"
exec python3 -m tools.chat --work "${WORK_DIR}" --profile "${PROFILE}"
