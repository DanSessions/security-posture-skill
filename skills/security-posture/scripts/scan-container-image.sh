#!/usr/bin/env bash
# Runs snyk container test for a single image and saves the output to
# ~/.cache/security-posture/snyk_container_<service-name>.json.
# Usage: scan-container-image.sh <image> <dockerfile-path> <service-name>
# Non-zero exit is expected when vulnerabilities are found; always parse the output.
set -uo pipefail

IMAGE="$1"
DOCKERFILE="$2"
SERVICE="$3"

CACHE_DIR="$HOME/.cache/security-posture"
mkdir -p "$CACHE_DIR"
OUT="$CACHE_DIR/snyk_container_${SERVICE}.json"

# DOCKER_HOST is required on macOS with Docker Desktop, which uses a non-standard
# socket path. This is a no-op on Linux where /var/run/docker.sock is the default.
DOCKER_HOST="unix://$HOME/.docker/run/docker.sock" \
    snyk container test "$IMAGE" --file="$DOCKERFILE" --json > "$OUT" 2>&1 || true

echo "Container scan for $SERVICE ($IMAGE) saved to $OUT"
