#!/usr/bin/env python3
"""
Deduplicates Snyk OSS findings from --all-projects output.
--all-projects reports the same transitive vulnerability once per project that
includes it, producing duplicates across nested manifests. This script collapses
them to one entry per (id, packageName, version).
Reads snyk_oss_raw.json, writes snyk_oss.json.
"""
import json
import os
import sys

CACHE_DIR = os.path.expanduser("~/.cache/security-posture")
INPUT = os.path.join(CACHE_DIR, "snyk_oss_raw.json")
OUTPUT = os.path.join(CACHE_DIR, "snyk_oss.json")

with open(INPUT) as f:
    raw = json.load(f)

# --all-projects returns a list of per-project result objects, or a single object
results = raw if isinstance(raw, list) else [raw]

seen: set[tuple] = set()
unique_vulns = []

for project in results:
    for v in project.get("vulnerabilities", []):
        key = (v.get("id"), v.get("packageName"), v.get("version"))
        if key not in seen:
            seen.add(key)
            unique_vulns.append(v)

total_before = sum(len(r.get("vulnerabilities", [])) for r in results)

# Preserve metadata from the first result, replace vulnerabilities with deduplicated list
merged = (results[0] if results else {}).copy()
merged["vulnerabilities"] = unique_vulns

with open(OUTPUT, "w") as f:
    json.dump(merged, f, indent=2)

print(
    f"Deduplicated {total_before} findings across {len(results)} project(s)"
    f" → {len(unique_vulns)} unique → {OUTPUT}"
)
