#!/usr/bin/env python3
"""
Extracts actionable upgrade recommendations from Snyk scan results.

Sources:
  snyk_oss.json              — OSS dependency scan (from deduplicate-snyk-oss.py)
  snyk_container_*.json      — per-service container scans (raw files)

Two types of container recommendation:
  base_image_outdated  — base image tag is behind; rebuild to pick up latest patches
  package_upgrade      — specific OS packages have fixes available (isUpgradable=true)

OSS recommendations come from grouping upgradable vulnerabilities by their direct
dependency upgrade path.

Output: snyk_recommendations.json
  [
    {
      "type": "base_image_outdated" | "package_upgrade" | "oss_upgrade",
      "action": "Pull latest node:20",
      "detail": "docker pull node:20 && docker compose build",
      "services": ["api", "ui"],
      "fixes_count": 0,           # unknown for base_image_outdated
      "severity_breakdown": {},   # unknown for base_image_outdated
      "top_severity": null        # unknown for base_image_outdated
    },
    {
      "type": "package_upgrade",
      "action": "Upgrade imagemagick",
      "detail": "imagemagick → 8:6.9.11.60+dfsg-1.6+deb12u10",
      "services": ["api"],
      "fixes_count": 21,
      "severity_breakdown": {"critical": 6, "high": 15, "medium": 0, "low": 0},
      "top_severity": "critical"
    },
    ...
  ]
"""
import glob
import json
import os
import sys
from collections import defaultdict

CACHE_DIR = os.path.expanduser("~/.cache/security-posture")
OSS_FILE = os.path.join(CACHE_DIR, "snyk_oss.json")
CONTAINER_PATTERN = os.path.join(CACHE_DIR, "snyk_container_*.json")
OUTPUT = os.path.join(CACHE_DIR, "snyk_recommendations.json")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def top_severity(breakdown):
    for sev in ("critical", "high", "medium", "low"):
        if breakdown.get(sev, 0) > 0:
            return sev
    return None


def package_family(upgrade_path_target):
    """Extract base package name from an upgradePath entry like 'imagemagick/libmagickcore@1.2.3'."""
    return upgrade_path_target.split("/")[0].split("@")[0]


recommendations = []

# ── Container scans ──────────────────────────────────────────────────────────

# Track base image recommendations across services to avoid duplicates
base_image_services: dict[str, list[str]] = defaultdict(list)

# Track package upgrade recommendations across services
# key: (base_image, package_family) → {services, vulns, breakdown}
package_upgrades: dict[tuple, dict] = defaultdict(
    lambda: {"services": set(), "vulns": 0, "breakdown": defaultdict(int), "detail": ""}
)

for path in sorted(glob.glob(CONTAINER_PATTERN)):
    if path.endswith("_deduped.json"):
        continue
    service = os.path.basename(path).removeprefix("snyk_container_").removesuffix(".json")
    with open(path) as f:
        data = json.load(f)

    docker = data.get("docker", {})
    base_image = docker.get("baseImage", "unknown")
    remediation = docker.get("baseImageRemediation", {})

    # Base image outdated
    if remediation.get("code") == "OUTDATED_BASE_IMAGE":
        base_image_services[base_image].append(service)

    # Package upgrades — group by package family within this base image
    for v in data.get("vulnerabilities", []):
        if not v.get("isUpgradable"):
            continue
        path_entries = v.get("upgradePath", [])
        # upgradePath[0] is False for OS packages (no direct dep), [1] is the target
        target = next((e for e in path_entries if e and e is not False), None)
        if not target:
            continue

        family = package_family(target)
        key = (base_image, family)
        entry = package_upgrades[key]
        entry["services"].add(service)
        entry["vulns"] += 1
        entry["breakdown"][v.get("severity", "low")] += 1
        entry["detail"] = target  # keep last seen (most specific version)

# Pre-group upgrades by base image for O(1) lookup in the emit loop
upgrades_by_base: dict[str, list] = defaultdict(list)
for (base_img, fam), entry in package_upgrades.items():
    upgrades_by_base[base_img].append((fam, entry))

# Emit base image recommendations, absorbing package upgrades for the same base image
absorbed_keys: set[tuple] = set()
for base_image, services in base_image_services.items():
    combined_breakdown: dict[str, int] = defaultdict(int)
    resolves = []
    for family, entry in upgrades_by_base.get(base_image, []):
        for sev, count in entry["breakdown"].items():
            combined_breakdown[sev] += count
        resolves.append({
            "family": family,
            "fixes_count": entry["vulns"],
            "severity_breakdown": dict(entry["breakdown"]),
            "detail": entry["detail"],
        })
        absorbed_keys.add((base_image, family))

    breakdown = dict(combined_breakdown)
    recommendations.append({
        "type": "base_image_outdated",
        "action": f"Pull latest {base_image}",
        "detail": f"docker pull {base_image} && docker compose build",
        "services": sorted(set(services)),
        "fixes_count": sum(r["fixes_count"] for r in resolves) if resolves else None,
        "severity_breakdown": breakdown if breakdown else None,
        "top_severity": top_severity(breakdown) if breakdown else None,
        "resolves": resolves,
    })

# Emit package upgrade recommendations (skip those absorbed by a base image pull)
for (base_image, family), entry in package_upgrades.items():
    if (base_image, family) in absorbed_keys:
        continue
    breakdown = dict(entry["breakdown"])
    recommendations.append({
        "type": "package_upgrade",
        "action": f"Upgrade {family} in {base_image}",
        "detail": entry["detail"],
        "services": sorted(entry["services"]),
        "fixes_count": entry["vulns"],
        "severity_breakdown": breakdown,
        "top_severity": top_severity(breakdown),
        "resolves": [],
    })

# ── OSS scan ─────────────────────────────────────────────────────────────────

if os.path.exists(OSS_FILE):
    with open(OSS_FILE) as f:
        raw = json.load(f)
    # deduplicate-snyk-oss.py merges into a single object, but handle list form too
    oss = raw if isinstance(raw, dict) else (raw[0] if raw else {})

    # Group upgradable vulns by the direct dependency to upgrade
    oss_upgrades: dict[str, dict] = defaultdict(
        lambda: {"vulns": 0, "breakdown": defaultdict(int), "detail": ""}
    )
    for v in oss.get("vulnerabilities", []):
        if not v.get("isUpgradable"):
            continue
        path_entries = v.get("upgradePath", [])
        # For OSS, upgradePath[0] is the direct dep to upgrade (never False)
        target = next((e for e in path_entries if e and e is not False), None)
        if not target:
            continue
        family = package_family(target)
        oss_upgrades[family]["vulns"] += 1
        oss_upgrades[family]["breakdown"][v.get("severity", "low")] += 1
        oss_upgrades[family]["detail"] = target

    for family, entry in oss_upgrades.items():
        breakdown = dict(entry["breakdown"])
        recommendations.append({
            "type": "oss_upgrade",
            "action": f"Upgrade {family}",
            "detail": entry["detail"],
            "package_manager": oss.get("packageManager", "npm"),
            "services": [],
            "fixes_count": entry["vulns"],
            "severity_breakdown": breakdown,
            "top_severity": top_severity(breakdown),
        })

# ── Sort and write ────────────────────────────────────────────────────────────

# base_image_outdated always floats to top (unknown severity but high signal)
# within typed groups: sort by severity rank, then fixes_count descending
def sort_key(r):
    if r["type"] == "base_image_outdated":
        return (0, 0, 0)
    sev = SEVERITY_RANK.get(r.get("top_severity") or "low", 3)
    return (1, sev, -(r["fixes_count"] or 0))

recommendations.sort(key=sort_key)

with open(OUTPUT, "w") as f:
    json.dump(recommendations, f, indent=2)

print(f"Found {len(recommendations)} recommendation(s) → {OUTPUT}")
