#!/usr/bin/env bash
# Verifies Snyk is installed and authenticated.
# Exit 0: ready. Exit 1: missing or not authenticated.
set -euo pipefail

if ! snyk --version >/dev/null 2>&1; then
    echo "ERROR: 'snyk' CLI not found on PATH" >&2
    exit 1
fi

if ! snyk whoami >/dev/null 2>&1; then
    echo "ERROR: Snyk is not authenticated — run: snyk auth" >&2
    exit 1
fi

echo "Snyk $(snyk --version): authenticated"
