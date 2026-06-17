#!/usr/bin/env python3
"""
Reads all snyk_container_*.json files and groups images that have identical
vulnerability sets into single combined blocks.

Images often share a base layer (e.g. node:20) and produce the same OS-level CVEs.
Grouping them avoids repeating the same 40 findings for each service.

Deduplication key: frozenset of (id, packageName, version) across all vulnerabilities.

Output: snyk_container_deduped.json — list of groups:
  [
    {
      "services": ["api", "ui"],
      "images": ["myapp-api:latest", "myapp-ui:latest"],
      "combined": true,
      "vulnerabilities": [...],
      "count": 42
    },
    ...
  ]
"""
import glob
import json
import os
import sys

CACHE_DIR = os.path.expanduser("~/.cache/security-posture")
OUTPUT = os.path.join(CACHE_DIR, "snyk_container_deduped.json")
PATTERN = os.path.join(CACHE_DIR, "snyk_container_*.json")


def vuln_fingerprint(vulns):
    return frozenset(
        (v.get("id"), v.get("packageName"), v.get("version")) for v in vulns
    )


def dedup_by_cve(vulns):
    """Collapse duplicate CVEs that appear across multiple packages, keeping the first."""
    seen: set[str] = set()
    unique = []
    for v in vulns:
        vid = v.get("id", "")
        if vid not in seen:
            seen.add(vid)
            unique.append(v)
    return unique


files = sorted(f for f in glob.glob(PATTERN) if not f.endswith("_deduped.json"))
if not files:
    print(f"No container scan files found matching {PATTERN}", file=sys.stderr)
    sys.exit(1)

prefix = os.path.join(CACHE_DIR, "snyk_container_")
scans = []
for path in files:
    service = os.path.basename(path).replace("snyk_container_", "").replace(".json", "")
    with open(path) as f:
        data = json.load(f)
    scans.append({
        "service": service,
        "image": data.get("displayTargetFile", service),
        "vulnerabilities": data.get("vulnerabilities", []),
    })

# Group scans whose vulnerability sets are identical
groups: dict[frozenset, list] = {}
for scan in scans:
    fp = vuln_fingerprint(scan["vulnerabilities"])
    groups.setdefault(fp, []).append(scan)

results = []
for fp, group in groups.items():
    raw_vulns = group[0]["vulnerabilities"]
    unique_vulns = dedup_by_cve(raw_vulns)
    results.append({
        "services": [s["service"] for s in group],
        "images": [s["image"] for s in group],
        "combined": len(group) > 1,
        "vulnerabilities": unique_vulns,
        "unique_cve_count": len(unique_vulns),
        "total_package_instances": len(raw_vulns),
    })

with open(OUTPUT, "w") as f:
    json.dump(results, f, indent=2)

total_pkg = sum(r["total_package_instances"] for r in results)
total_cve = sum(r["unique_cve_count"] for r in results)
print(
    f"Grouped {len(scans)} image scan(s) → {len(results)} unique fingerprint(s)"
    f", {total_pkg} package-level findings → {total_cve} unique CVEs → {OUTPUT}"
)
