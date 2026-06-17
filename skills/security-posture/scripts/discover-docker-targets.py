#!/usr/bin/env python3
"""
Discovers Docker Compose services that have a build section and a built image.

Strategy:
  1. docker compose config --format json  → service build config
  2. docker compose config --services / --images  → service→image mapping (same output order)
  3. docker image inspect  → verify each resolved image actually exists locally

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
services_config = config.get("services", {})

build_services = {svc: cfg for svc, cfg in services_config.items() if cfg.get("build")}
if not build_services:
    print("No services with a build section found — skipping container scan", file=sys.stderr)
    sys.exit(1)

# Step 2: build a service→image map using --services and --images (same output order)
services_out, _ = run(["docker", "compose", "config", "--services"])
images_out, _ = run(["docker", "compose", "config", "--images"])
image_by_service = dict(zip(services_out.splitlines(), images_out.splitlines()))

# Step 3: for each build service, verify its resolved image exists locally
targets = []
for svc, cfg in build_services.items():
    image_name = image_by_service.get(svc, "")
    if not image_name:
        continue
    _, rc = run(["docker", "image", "inspect", "--format", "{{.Id}}", image_name])
    if rc != 0:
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
    print("No built images found. Run 'docker compose build' then re-run /security-posture.", file=sys.stderr)
    sys.exit(2)

with open(OUTPUT, "w") as f:
    json.dump(targets, f, indent=2)

print(f"Found {len(targets)} Docker target(s) → {OUTPUT}")
