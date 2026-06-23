# Security Posture Skill — Design Spec

**Date:** 2026-06-16  
**Last updated:** 2026-06-23  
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
/security-posture --report # skip data gathering; re-render report from existing cache
```

Project key is always resolved automatically from `sonar-project.properties` (using `sonar.projectKey`). It is never a required argument.

Branch scanning is not supported. The three supported modes are default branch, pull request (`--pr <number>`), and report-only (`--report`).

**Report-only mode (`--report`):** Skips the script setup, cache cleanup, prerequisite checks, and all data-gathering steps (Steps 0–4). Jumps directly to `build-action-list.py` using whatever data is already in `~/.cache/security-posture/`. Useful for re-rendering the report after manually editing cache files or after a failed run that left partial data.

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
- The SonarQube API is reachable and authenticated (`sonar list projects` succeeds)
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
| Snyk OSS CVEs | `gather-snyk-oss.sh` + `deduplicate-snyk-oss.py` + `extract-snyk-recommendations.py` |
| Snyk Container | `discover-docker-targets.py` + `scan-all-container-images.py` + `deduplicate-container-findings.py` + `extract-snyk-recommendations.py` |

After all scans complete, `extract-snyk-recommendations.py` groups Snyk findings into actionable upgrade recommendations, and `build-action-list.py` merges everything into the final report.

---

## Report Structure

The report has a header followed by a single numbered action list covering all sources. There are no separate per-source sections.

### Header

```
## Security Posture — <project> (<branch>)

🔴 Action Required — 2 Critical · 4 High · 1 security hotspot unreviewed
```

The count line lists Critical count, High count, and hotspot count (each omitted when zero). When the quality gate is failing but there are no Critical/High items and no hotspots, the count line reads `Action Required — Quality Gate FAILED` instead.

The status emoji is:
- 🔴 — any Critical or High finding, or quality gate FAILED
- 🟡 — no Critical/High, but unreviewed hotspots exist or Medium findings exist
- 🟢 — no Critical, High, or Medium findings and no unreviewed hotspots

### Action list

All Critical and High vulnerability/Snyk findings appear as a numbered list under `### What Needs Fixing`. Each item shows:
- Severity label (e.g. `[CRITICAL]`, `[HIGH]`)
- A plain-English explanation of the risk
- A concrete remediation step — the exact shell command where applicable

### Hotspot section

Security hotspots appear in a **separate lettered section** (`### Hotspots Requiring Review`) below the numbered list, not mixed into the numbered action items. Each hotspot is addressed by a letter (a, b, c…):

```
**[Blocking gate]** `src/app.ts:42` (typescript:S4784) — Make sure using this regex is safe here
**[HIGH]** `src/auth.ts:17` (typescript:S2068) — Make sure this is not a hardcoded credential
```

The label is `[Blocking gate]` for any hotspot that is directly causing the quality gate to fail; otherwise it is `[HIGH]`, `[MEDIUM]`, or `[LOW]` based on the hotspot's severity. The section is omitted when there are no `TO_REVIEW` hotspots to display.

When hotspots are present the drill-down prompt at the bottom of the report reads: *"Reply with a number to drill into any item, a letter (e.g. "a") to drill into any hotspot, or 'go' to work through them in order."*

### Quality gate section

When the quality gate has failed, a `### Quality Gate: FAILED` block appears listing each failing security condition with its actual value and required threshold.

### Medium/Low suppression

Medium and Low findings are suppressed from both sections. Their total counts appear in a footer line: *"N Medium and N Low severity findings are not shown — address the items above first, then re-run /security-posture to reassess."*

### No findings

If there are no Critical or High findings, the action list is replaced with: *"### No Critical or High findings — the project is clean."*

---

## Finding Types

### Security Quality Gate

Source: `mcp__sonarqube__get_project_quality_gate_status`

Only quality gate conditions whose `metricKey` contains `security` are considered (e.g. `security_rating`, `security_hotspots_reviewed`, `new_security_rating`, `new_security_hotspots_reviewed`). All other conditions — reliability, maintainability, coverage, duplication — are ignored.

Gate status affects the header emoji and footer line. It does not generate numbered action items of its own.

### Security Hotspots

Source: `mcp__sonarqube__search_security_hotspots`

Security-sensitive code patterns requiring human review. Only `TO_REVIEW` hotspots appear in the hotspot section. High-severity hotspots always appear. Medium and Low hotspots are suppressed unless the quality gate is failing on hotspot-reviewed percentage, in which case they are shown with the label `[Blocking gate]`.

Each hotspot item explains what the reviewer should look for and what the safe pattern looks like.

### SonarQube Vulnerabilities

Source: `gather-sonar-issues.sh` + `filter-sonar-vulnerabilities.py`

Confirmed `VULNERABILITY` type issues only. SonarQube severity labels are mapped to the common scale before display: BLOCKER and CRITICAL → Critical; MAJOR → High; MINOR → Medium; INFO → Low.

Critical and High findings appear in the numbered action list. Medium and Low are suppressed to the count summary. Each action item offers to invoke `sonar-fix-issue` for guided remediation.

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

If `docker compose` is not available, the container section is skipped with a note. If compose is available but no images are built, the container section is skipped with a note telling the user to run `docker compose build` and re-run `/security-posture`; the report continues with OSS data only.

---

## Triage / Drill-down

The report ends with a prompt that reflects what is present:

- When hotspots exist: *"Reply with a number to drill into any item, a letter (e.g. "a") to drill into any hotspot, or 'go' to work through them in order."*
- When no hotspots: *"Reply with a number to drill into any item, or 'go' to work through them in order."*

**Reply is a number** — looks up that item in `action_list.json` under `items` (matched by `n`).

**Reply is a letter** — looks up that hotspot in `action_list.json` under `hotspot_items` (matched by `letter`). Provides the file and line, what the rule flags and why it matters, how to assess whether it is a real vulnerability or a false positive, and how to mark it Safe or Reviewed in SonarQube.

**Reply is "go"** — works through all `items` in numbered order, then all `hotspot_items` in letter order.

For numbered items, the skill:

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
| No images built | Skips container section; notes: "Run `docker compose build` and re-run `/security-posture` to include container findings." Continues with OSS data only. |
| No findings in a source | Medium/Low counts appear in footer; if all zero, shows the green "project is clean" state |

---

## Implementation Notes

- The skill lives in its own repository, not embedded in any single application. It is a standalone Claude Code skill designed to be used across projects.
- Stale cache files from previous sessions are cleaned up at the start of each run (`cleanup-cache.sh`) to prevent contaminating the report.
- MCP results (quality gate, hotspots) are saved to `~/.cache/security-posture/` by Claude using the Write tool so that `build-action-list.py` can read them.
- The skill reads current analysis results — it does not trigger a new SonarQube or Snyk scan. Run `/sonar-analyze` for a fresh SonarQube analysis if needed.
- The `sonar-fix-issue` skill is invoked during drill-down, not during the report phase.
- Snyk SAST (`snyk code test`) is not currently supported. See [issue #1](https://github.com/DanSessions/security-posture-skill/issues/1).
