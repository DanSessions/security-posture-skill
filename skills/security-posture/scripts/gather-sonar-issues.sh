#!/usr/bin/env bash
# Fetches open issues from SonarQube via the sonar CLI.
#
# Usage: gather-sonar-issues.sh -p <project-key> [--pr <number>]
#
# Outputs:
#   ~/.cache/security-posture/sonar_issues_raw.json — raw issues from the CLI
set -uo pipefail

CACHE_DIR="$HOME/.cache/security-posture"
mkdir -p "$CACHE_DIR"

PROJECT_KEY=""
PR_ARG=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        -p|--project) PROJECT_KEY="$2"; shift 2 ;;
        --pr)         PR_ARG="$2";      shift 2 ;;
        *)            shift ;;
    esac
done

if [[ -z "$PROJECT_KEY" ]]; then
    echo "ERROR: -p <project-key> is required" >&2
    exit 1
fi

ARGS=(-p "$PROJECT_KEY" --statuses OPEN)
[[ -n "$PR_ARG" ]] && ARGS+=(--pull-request "$PR_ARG")

sonar list issues "${ARGS[@]}" > "$CACHE_DIR/sonar_issues_raw.json" 2>&1 || true

echo "SonarQube issues saved to $CACHE_DIR/sonar_issues_raw.json"
