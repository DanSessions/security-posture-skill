#!/usr/bin/env bash
# Remove all ~/.cache/security-posture files written by security-posture to prevent
# stale data from a previous session contaminating the current report.
set -euo pipefail

CACHE_DIR="$HOME/.cache/security-posture"

rm -f \
  "$CACHE_DIR/sonar_quality_gate.json" \
  "$CACHE_DIR/sonar_hotspots.json" \
  "$CACHE_DIR/sonar_vulnerabilities.json" \
  "$CACHE_DIR/sonar_vulnerability_summary.txt" \
  "$CACHE_DIR/sonar_issues_raw.json" \
  "$CACHE_DIR/snyk_oss.json" \
  "$CACHE_DIR/snyk_container_deduped.json" \
  "$CACHE_DIR/docker_targets.json" \
  "$CACHE_DIR/snyk_recommendations.json" \
  "$CACHE_DIR/snyk_summary.txt" \
  "$CACHE_DIR/action_list.json"

# Per-service container scan files
rm -f "$CACHE_DIR"/snyk_container_*.json 2>/dev/null || true

echo "Cleaned up stale cache files."
