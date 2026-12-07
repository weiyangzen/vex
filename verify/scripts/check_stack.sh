#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
B3_EXEC_SCRIPTS="${B3EHIVE_EXEC_SCRIPTS:-$HOME/.claude/skills/execution-cron-builder/scripts}"
B3_LEARN_SCRIPTS="${B3EHIVE_LEARN_SCRIPTS:-$HOME/.claude/skills/learn-cron-builder/scripts}"

python3 "$B3_EXEC_SCRIPTS/validate_blueprint_stack.py" stack "$REPO_ROOT/blueprint_stack.json" --repo-root "$REPO_ROOT"
python3 "$B3_EXEC_SCRIPTS/validate_blueprint_stack.py" boundaries "$REPO_ROOT/blueprint_stack.json" --repo-root "$REPO_ROOT"
python3 "$B3_EXEC_SCRIPTS/render_stack_gantt.py" --check "$REPO_ROOT/blueprint_stack.json" --repo-root "$REPO_ROOT"

if [[ -f "$REPO_ROOT/canon/lessons.tsv" && -f "$B3_LEARN_SCRIPTS/find_lesson.py" ]]; then
  python3 "$B3_LEARN_SCRIPTS/find_lesson.py" --ledger "$REPO_ROOT/canon/lessons.tsv" check
fi

if [[ "${B3_FORMAL_VERIFIER:-auto}" != "off" ]] && command -v lake >/dev/null 2>&1; then
  python3 "$B3_EXEC_SCRIPTS/verify_lean.py" stack "$REPO_ROOT/blueprint_stack.json" --repo-root "$REPO_ROOT" --cert
fi
