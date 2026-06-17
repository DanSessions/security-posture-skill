#!/usr/bin/env python3
"""
Filters ~/.cache/security-posture/sonar_issues_raw.json to VULNERABILITY issues only.
Status filtering (OPEN/CONFIRMED/REOPENED) is handled upstream by gather-sonar-issues.sh
via --statuses. The CLI has no --types flag, so type filtering is done here.
Writes ~/.cache/security-posture/sonar_vulnerabilities.json.
"""
import json
import os
import sys
CACHE_DIR = os.path.expanduser("~/.cache/security-posture")
os.makedirs(CACHE_DIR, exist_ok=True)
INPUT = os.path.join(CACHE_DIR, "sonar_issues_raw.json")
OUTPUT = os.path.join(CACHE_DIR, "sonar_vulnerabilities.json")

try:
    with open(INPUT) as f:
        raw = json.load(f)
except (json.JSONDecodeError, FileNotFoundError) as e:
    print(f"ERROR: Could not parse {INPUT}: {e}", file=sys.stderr)
    sys.exit(1)

if isinstance(raw, dict) and "errors" in raw:
    for err in raw["errors"]:
        print(f"SonarQube API error: {err.get('msg', err)}", file=sys.stderr)
    sys.exit(1)

# sonar list issues returns either a list or {"issues": [...], ...}
issues = raw if isinstance(raw, list) else raw.get("issues", [])

vulns = [i for i in issues if i.get("type") == "VULNERABILITY"]

with open(OUTPUT, "w") as f:
    json.dump(vulns, f, indent=2)

SEVERITIES = ["BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO"]
counts = {s: 0 for s in SEVERITIES}
for v in vulns:
    sev = v.get("severity", "").upper()
    if sev in counts:
        counts[sev] += 1

summary = "Vulnerabilities: " + " · ".join(f"{counts[s]} {s.capitalize()}" for s in SEVERITIES)

SUMMARY = os.path.join(CACHE_DIR, "sonar_vulnerability_summary.txt")
with open(SUMMARY, "w") as f:
    f.write(summary + "\n")

print(f"Filtered {len(issues)} issues → {len(vulns)} VULNERABILITY findings → {OUTPUT}")
print(summary)
