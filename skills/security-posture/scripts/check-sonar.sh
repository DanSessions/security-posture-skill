#!/usr/bin/env bash
# Verifies the SonarQube CLI is installed, authenticated, and the API is reachable.
# Exit 0: ready. Exit 1: CLI not found. Exit 2: API unreachable (auth/connectivity).
set -euo pipefail

if ! sonar --version >/dev/null 2>&1; then
    echo "ERROR: 'sonar' CLI not found on PATH" >&2
    exit 1
fi

sonar --version

if ! sonar list projects >/dev/null 2>&1; then
    echo "ERROR: SonarQube API unreachable — check authentication and server connectivity" >&2
    exit 2
fi

echo "SonarQube API connectivity: OK"
