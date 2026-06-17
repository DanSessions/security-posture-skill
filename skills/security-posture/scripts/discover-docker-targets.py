#!/usr/bin/env python3
"""
Discovers Docker Compose services that have a build section and a built image.

Strategy:
  1. docker compose config --format json  → service build config + project name
  2. image name: cfg["image"] if set, else "{project_name}-{service}"
  3. docker images --format {{.ID}} <image>  → verify each resolved image actually exists locally

Exit codes:
  0  — targets written to ~/.cache/security-posture/docker_targets.json
  1  — docker compose not available (skip container section)
  2  — docker compose available but no images built (prompt user to build)
"""
import json
import os
import subprocess
import sys

CACHE_DIR = os.path.expanduser("~/.cache/security-posture")
os.makedirs(CACHE_DIR, exist_ok=True)
OUTPUT = os.path.join(CACHE_DIR, "docker_targets.json")


def run(args):
    result = subprocess.run(args, capture_output=True, text=True)
    return result.stdout.strip(), result.returncode


# Step 1: get compose config — identify which services have a build section
config_json, rc = run(["docker", "compose", "config", "--format", "json"])
if rc != 0:
    print("docker compose not available — skipping container scan", file=sys.stderr)
    sys.exit(1)

config = json.loads(config_json)
project_name = config.get("name", "")
services_config = config.get("services", {})

build_services = {svc: cfg for svc, cfg in services_config.items() if cfg.get("build")}
if not build_services:
    print("No services with a build section found — skipping container scan", file=sys.stderr)
    sys.exit(1)

# Step 2 & 3: resolve image name and verify it exists locally
targets = []
for svc, cfg in build_services.items():
    image_name = cfg.get("image") or f"{project_name}-{svc}"
    image_id, _ = run(["docker", "images", "--format", "{{.ID}}", image_name])
    if not image_id:
        continue  # image not built yet

    build = cfg["build"]
    context = build.get("context", ".")
    dockerfile = build.get("dockerfile", "Dockerfile")
    targets.append({
        "service": svc,
        "image": image_name,
        "dockerfile": os.path.join(context, dockerfile),
    })

if not targets:
    print("No built image matched a service with a build section. Run 'docker compose build' then re-run /security-posture.", file=sys.stderr)
    sys.exit(2)

with open(OUTPUT, "w") as f:
    json.dump(targets, f, indent=2)

print(f"Found {len(targets)} Docker target(s) → {OUTPUT}")
