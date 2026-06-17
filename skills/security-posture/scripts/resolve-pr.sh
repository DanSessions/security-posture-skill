#!/usr/bin/env bash
# Determines the PR context for SonarQube queries.
# Usage: resolve-branch.sh [--pr <number>]
# Output: "pr:<number>" or "default"
set -euo pipefail

PR_ARG=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --pr) PR_ARG="$2"; shift 2 ;;
        *)    shift ;;
    esac
done

if [[ -n "$PR_ARG" ]]; then
    echo "pr:$PR_ARG"
else
    echo "default"
fi
