#!/usr/bin/env python3
"""
Reads ~/.cache/security-posture/docker_targets.json and runs scan-container-image.sh
for each target in parallel.

Each scan saves its result to ~/.cache/security-posture/snyk_container_<service>.json.
"""
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

CACHE_DIR = os.path.expanduser("~/.cache/security-posture")
TARGETS_FILE = os.path.join(CACHE_DIR, "docker_targets.json")
SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
SCAN_SCRIPT = os.path.join(SCRIPTS_DIR, "scan-container-image.sh")


def scan(target):
    service = target["service"]
    result = subprocess.run(
        [SCAN_SCRIPT, target["image"], target["dockerfile"], service],
        capture_output=True,
        text=True,
    )
    return service, result.returncode, result.stdout.strip()


with open(TARGETS_FILE) as f:
    targets = json.load(f)

if not targets:
    print(f"No targets in {TARGETS_FILE} — nothing to scan")
    sys.exit(0)

print(f"Scanning {len(targets)} image(s) in parallel...")

failed = []
with ThreadPoolExecutor() as executor:
    futures = {executor.submit(scan, t): t for t in targets}
    for future in as_completed(futures):
        service, rc, stdout = future.result()
        print(f"  {service}: {stdout}")
        if rc not in (0, 1):  # 1 = findings found, which is expected
            failed.append(service)

if failed:
    print(f"WARNING: scans failed for: {', '.join(failed)}", file=sys.stderr)

print("Container scans complete.")
