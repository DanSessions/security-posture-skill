#!/usr/bin/env python3
"""
Counts Snyk findings by severity from gathered scan outputs.
Reads snyk_oss.json and snyk_container_deduped.json.
Writes snyk_summary.txt.
"""
import json
import os
from collections import defaultdict

CACHE_DIR = os.path.expanduser("~/.cache/security-posture")
OSS_FILE = os.path.join(CACHE_DIR, "snyk_oss.json")
CONTAINER_FILE = os.path.join(CACHE_DIR, "snyk_container_deduped.json")
OUTPUT = os.path.join(CACHE_DIR, "snyk_summary.txt")

SEVERITIES = ("critical", "high", "medium", "low")


def severity_line(counts):
    parts = [f"{counts[s]} {s.capitalize()}" for s in SEVERITIES if counts[s]]
    return " · ".join(parts) if parts else "0 findings"


lines = []

# OSS
if os.path.exists(OSS_FILE):
    with open(OSS_FILE) as f:
        oss = json.load(f)
    counts = defaultdict(int)
    for v in oss.get("vulnerabilities", []):
        counts[v.get("severity", "low").lower()] += 1
    lines.append(f"Snyk OSS: {severity_line(counts)}")
else:
    lines.append("Snyk OSS: not scanned")

# Container
if os.path.exists(CONTAINER_FILE):
    with open(CONTAINER_FILE) as f:
        groups = json.load(f)
    counts = defaultdict(int)
    all_services: set[str] = set()
    for group in groups:
        all_services.update(group.get("services", []))
        for v in group.get("vulnerabilities", []):
            counts[v.get("severity", "low").lower()] += 1
    unique_cves = sum(g.get("unique_cve_count", 0) for g in groups)
    svc_str = f" across {', '.join(sorted(all_services))}" if all_services else ""
    lines.append(f"Snyk Container: {severity_line(counts)} · {unique_cves} unique CVEs{svc_str}")
else:
    lines.append("Snyk Container: not scanned")

summary = "\n".join(lines)
with open(OUTPUT, "w") as f:
    f.write(summary + "\n")

print(summary)
