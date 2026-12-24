#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="$(pwd)"
MODE="auto"
PROFILE="orchestrator"

if [[ $# -gt 0 && "$1" != --* ]]; then
  WORK_DIR="$(cd "$1" && pwd)"
  shift
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --freehand) MODE="freehand"; shift ;;
    --web)      MODE="web"; shift ;;
    --claude)   MODE="claude"; shift ;;
    --builtin)  MODE="builtin"; shift ;;
    --profile)  PROFILE="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: ./start.sh [challenge_dir] [--freehand | --web | --claude | --builtin] [--profile <role|name>]"
      exit 0
      ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

export PYTHONPATH="${REPO_DIR}:${PYTHONPATH:-}"
export PATH="${REPO_DIR}/.venv/bin:${HOME}/.local/bin:${PATH}"

# Sync AGENTS.md + progressive skills into ~/.freehand/
mkdir -p "${HOME}/.freehand/skills"
cp "${REPO_DIR}/freehand/AGENTS.md" "${HOME}/.freehand/AGENTS.md"
cp -r "${REPO_DIR}/freehand/skills/"* "${HOME}/.freehand/skills/"

# Initialize blackboard + deterministic recon once per challenge
if [[ ! -f "${WORK_DIR}/state.json" ]]; then
  echo "[+] Running deterministic recon in ${WORK_DIR}..."
  python3 -m tools.init_challenge --work "${WORK_DIR}" >/dev/null
fi

# Resolve active orchestrator profile from models.json / env vars
eval "$(python3 -m tools.models --env-exports "${PROFILE}")"

cd "${WORK_DIR}"

if [[ "$MODE" == "claude" ]]; then
  cp "${REPO_DIR}/freehand/AGENTS.md" "${WORK_DIR}/CLAUDE.md"
  echo "[+] Launching Claude Code interactive chat in ${WORK_DIR} (workers use models.json)"
  exec env -u ANTHROPIC_API_KEY claude
fi

if [[ "$MODE" == "web" ]]; then
  echo "[+] Launching Freehand browser chat UI in ${WORK_DIR} (${CTF_ACTIVE_MODEL} @ ${CTF_ACTIVE_BASE_URL})"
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

echo "[+] Launching built-in terminal chat window in ${WORK_DIR} (install freehand-ai anytime via: uv tool install freehand-ai)"
exec python3 -m tools.chat --work "${WORK_DIR}" --profile "${PROFILE}"
