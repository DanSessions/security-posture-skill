#!/usr/bin/env bash
# Runs snyk test --all-projects --json and saves the raw output to the cache directory.
# --all-projects discovers all supported manifests in the tree (e.g. nested package.json files).
# Output is saved to a file rather than piped — the JSON can be very large.
# Non-zero exit is expected when vulnerabilities are found; always parse the output.
set -uo pipefail

CACHE_DIR="$HOME/.cache/security-posture"
mkdir -p "$CACHE_DIR"

snyk test --all-projects --json > "$CACHE_DIR/snyk_oss_raw.json" 2>&1 || true
echo "Raw Snyk OSS output saved to $CACHE_DIR/snyk_oss_raw.json"
