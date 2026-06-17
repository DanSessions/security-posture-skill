# Security Posture Skill — Design Spec

**Date:** 2026-06-16  
**Last updated:** 2026-06-16  
**Status:** Approved  
**Skill name:** `security-posture`

---

## Purpose

The skill answers one question: **what security and vulnerability issues exist in this codebase right now, and what needs attention?**

It aggregates findings from SonarQube (security hotspots, vulnerability issues, security quality gate conditions) and Snyk (open-source dependency CVEs, container image CVEs) into a single prioritised action list. The deploy decision stays with the user — the skill surfaces findings clearly without making a go/no-go call.

---

## Usage

```
/security-posture          # current project, default branch
/security-posture --pr 42  # pull request
```

Project key is always resolved automatically from `sonar-project.properties` (using `sonar.projectKey`). It is never a required argument.

Branch scanning is not supported. The two supported modes are default branch and pull request (`--pr <number>`).

**SonarQube:** The `sonar` CLI supports `--branch`, but the quality gate MCP tool (`mcp__sonarqube__get_project_quality_gate_status`) does not accept a branch parameter. A branch-scoped run would therefore always report the default branch quality gate, making the result structurally incomplete.

**Snyk:** `snyk test` and `snyk container test` have no branch concept — they scan whatever is in the local working directory. The `--target-reference` flag exists but is a metadata label for grouping and policy inheritance in the Snyk UI; it does not change what gets scanned.

---

## Scope

This skill covers security findings only. It does not report on:

- Code maintainability or code smells
- Technical debt
- Reliability / bug issues
- Test coverage or duplication
- Quality gate conditions unrelated to security

---

## Prerequisites

Both tools are checked before running anything. If either check fails, the skill stops immediately — no partial report is produced.

### SonarQube

Runs `check-sonar.sh` to verify:
- `sonar` is available on the PATH
- The MCP tool `mcp__sonarqube__get_project_quality_gate_status` is available in the session

If either is missing, the skill tells the user to run `/sonar-integrate` and restart their Claude Code session.

### Snyk CLI

Runs `check-snyk.sh` to confirm the CLI is installed and authenticated (`snyk --version` and `snyk whoami`).

If this fails, the skill shows:

```
Snyk CLI not found or not authenticated.

To set up:
  npm install -g snyk
  snyk auth

Then restart your Claude Code session and re-run /security-posture.
```

---

## Data Sources

| Section | Source |
|---|---|
| Security Quality Gate | `mcp__sonarqube__get_project_quality_gate_status` |
| Security Hotspots | `mcp__sonarqube__search_security_hotspots` |
| SonarQube Vulnerabilities | `gather-sonar-issues.sh` + `filter-sonar-vulnerabilities.py` |
| Snyk OSS CVEs | `gather-snyk-oss.sh` + `deduplicate-snyk-oss.py` |
| Snyk Container | `discover-docker-targets.py` + `scan-all-container-images.py` + `deduplicate-container-findings.py` |

After all scans complete, `extract-snyk-recommendations.py` groups Snyk findings into actionable upgrade recommendations, and `build-action-list.py` merges everything into the final report.

---

## Report Structure

The report has a header followed by a single numbered action list covering all sources. There are no separate per-source sections.

### Header

```
## Security Posture — <project> (<branch>)

🔴 Action Required — 2 Critical · 4 High · Quality Gate FAILED
```

The status emoji is:
- 🔴 — any Critical or High finding, or quality gate FAILED
- 🟡 — no Critical/High, but Medium findings exist
- 🟢 — no Critical, High, or Medium findings

### Action list

All Critical and High findings appear as a numbered list under "### What Needs Fixing". Each item shows:
- Severity label (e.g. `[CRITICAL]`, `[HIGH]`)
- A plain-English explanation of the risk
- A concrete remediation step — the exact shell command where applicable

Medium and Low findings are suppressed from the list. Their total counts appear in a footer paragraph: *"N Medium and N Low severity findings are not listed above — they are real but lower priority. Resolve the items above first, then re-run /security-posture to reassess."*

If the quality gate is failing, the specific failing conditions appear in a footer line: *"Quality Gate: ❌ Security Rating: C (need A)"*

### No findings

If there are no Critical or High findings, the action list is replaced with: *"No Critical or High findings — the project is clear."*

---

## Finding Types

### Security Quality Gate

Source: `mcp__sonarqube__get_project_quality_gate_status`

Only quality gate conditions whose `metricKey` contains `security` are considered (e.g. `security_rating`, `security_hotspots_reviewed`, `new_security_rating`, `new_security_hotspots_reviewed`). All other conditions — reliability, maintainability, coverage, duplication — are ignored.

Gate status affects the header emoji and footer line. It does not generate numbered action items of its own.

### Security Hotspots

Source: `mcp__sonarqube__search_security_hotspots`

Security-sensitive code patterns requiring human review. Only `TO_REVIEW` hotspots appear in the action list. High-severity hotspots always appear. Medium and Low hotspots are suppressed unless they are directly causing the quality gate to fail (in which case they are labelled `[MEDIUM · blocking gate]`).

Each hotspot item explains what the reviewer should look for and what the safe pattern looks like.

### SonarQube Vulnerabilities

Source: `gather-sonar-issues.sh` + `filter-sonar-vulnerabilities.py`

Confirmed `VULNERABILITY` type issues only. Severities are reported using native SonarQube values: Blocker, Critical, Major, Minor, Info.

Critical and High items appear in the action list. Each offers to invoke `sonar-fix-issue` for guided remediation.

### Snyk OSS CVEs

Source: `gather-snyk-oss.sh` + `deduplicate-snyk-oss.py` + `extract-snyk-recommendations.py`

Dependency vulnerabilities from `snyk test --all-projects --json`. Deduplication collapses findings that appear in multiple manifests to one entry per `(id, packageName, version)`.

`extract-snyk-recommendations.py` groups upgradable vulnerabilities by the direct dependency to upgrade, producing `oss_upgrade` action items with the exact upgrade command.

### Snyk Container

Source: `discover-docker-targets.py` + `scan-all-container-images.py` + `deduplicate-container-findings.py` + `extract-snyk-recommendations.py`

Container image CVEs from `snyk container test --json`, run against each Docker Compose service that has a build section and a built image.

Two types of action item:
- `base_image_outdated` — the base image tag is behind; a `docker pull` and rebuild resolves all associated CVEs with no code changes
- `package_upgrade` — specific OS packages have fixes available (`isUpgradable=true`) but the base image tag is current

`base_image_outdated` items sort first within their severity tier because they are compound actions that resolve many CVEs at once.

If `docker compose` is not available, the container section is skipped with a note. If compose is available but no images are built, the skill stops and tells the user to run `docker compose build` first.

---

## Triage / Drill-down

The report ends with: *"Reply with a number to drill into any item, or 'go' to work through them in order."*

When the user replies with a number or "go", for each item the skill:

1. **Restates the finding in full** — file, line (if applicable), rule or CVE ID(s), affected version
2. **Explains the real-world risk** — two or three plain sentences describing what an attacker could do, what is at risk, and under what conditions it is exploitable
3. **Gives a concrete remediation step** — the exact command for upgrades; for hotspots, what to look for and what the safe pattern is; for SonarQube vulnerabilities, offers to invoke `sonar-fix-issue`
4. **Asks what to do next** — fix, skip, or stop

---

## Error Handling

| Situation | Behaviour |
|---|---|
| No SonarQube analysis found | Reports section unavailable, suggests running `/sonar-integrate` |
| SonarQube API error (auth or CLI incompatibility) | Marks SonarQube vulnerability section unavailable, suggests running `/sonar-integrate` |
| Snyk scan fails (missing `package.json`, network error) | Reports the failure for that section, continues with the rest of the report |
| `docker compose` not available | Skips container section, notes it in the report |
| No images built | Stops and tells the user to run `docker compose build` first |
| No findings in a source | Medium/Low counts appear in footer; if all zero, shows the green "project is clean" state |

---

## Implementation Notes

- The skill lives in its own repository, not embedded in any single application. It is a standalone Claude Code skill designed to be used across projects.
- Stale cache files from previous sessions are cleaned up at the start of each run (`cleanup-cache.sh`) to prevent contaminating the report.
- MCP results (quality gate, hotspots) are saved to `~/.cache/security-posture/` by Claude using the Write tool so that `build-action-list.py` can read them.
- The skill reads current analysis results — it does not trigger a new SonarQube or Snyk scan. Run `/sonar-analyze` for a fresh SonarQube analysis if needed.
- The `sonar-fix-issue` skill is invoked during drill-down, not during the report phase.
- Snyk SAST (`snyk code test`) is not currently supported. See [issue #1](https://github.com/DanSessions/security-posture-skill/issues/1).
