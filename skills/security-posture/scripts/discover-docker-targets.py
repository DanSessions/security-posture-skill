#!/usr/bin/env python3
"""
Discovers Docker Compose services that have a build section and a built image.

Strategy:
  1. docker compose config  → project name, service build config, container_name per service
  2. docker compose images  → ContainerName → Repository:Tag
  3. Join on container_name to pair each service's Dockerfile with its built image.
     Falls back to "<project>-<service>-1" if container_name is not explicitly set.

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


# Step 1: get compose config — project name, service build config, container names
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

# Step 2: get built images — ContainerName → "Repository:Tag"
images_json, rc = run(["docker", "compose", "images", "--format", "json"])
images = json.loads(images_json) if images_json else []

if not images:
    print("No built images found. Run 'docker compose build' then re-run /security-posture.", file=sys.stderr)
    sys.exit(2)

image_by_container = {
    entry["ContainerName"]: f"{entry['Repository']}:{entry['Tag']}"
    for entry in images
    if entry.get("Repository") and entry.get("Repository") != "<none>"
}

# Step 3: match each build service to its built image
targets = []
for svc, cfg in build_services.items():
    container_name = cfg.get("container_name") or f"{project_name}-{svc}-1"
    image = image_by_container.get(container_name)
    if not image:
        continue  # service exists but hasn't been built yet

    build = cfg["build"]
    context = build.get("context", ".")
    dockerfile = build.get("dockerfile", "Dockerfile")
    targets.append({
        "service": svc,
        "image": image,
        "dockerfile": os.path.join(context, dockerfile),
    })

if not targets:
    print("No built images found. Run 'docker compose build' then re-run /security-posture.", file=sys.stderr)
    sys.exit(2)

with open(OUTPUT, "w") as f:
    json.dump(targets, f, indent=2)

print(f"Found {len(targets)} Docker target(s) → {OUTPUT}")
