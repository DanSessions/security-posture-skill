#!/usr/bin/env bash
# Reads sonar-project.properties in the current directory and extracts sonar.projectKey.
# Usage: resolve-project-key.sh [path/to/sonar-project.properties]
# Prints the project key to stdout. Exit 1 if not found.
set -euo pipefail

PROPS_FILE="${1:-sonar-project.properties}"

if [[ ! -f "$PROPS_FILE" ]]; then
    echo "ERROR: $PROPS_FILE not found in $(pwd)" >&2
    exit 1
fi

KEY=$(grep -m1 '^sonar\.projectKey=' "$PROPS_FILE" | cut -d= -f2 | tr -d '[:space:]')

if [[ -z "$KEY" ]]; then
    echo "ERROR: sonar.projectKey not set in $PROPS_FILE" >&2
    exit 1
fi

echo "$KEY"
