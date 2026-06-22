# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Repository Is

A standalone Claude Code skill (`/security-posture`) that aggregates security findings from SonarQube and Snyk into a single prioritised report. It is designed to be used across projects, not tied to any specific codebase.

The skill lives in `skills/security-posture/`. The design spec is in `docs/specs/2026-06-16-security-posture-skill-design.md` and is the authoritative reference for intended behaviour.

## Skill File Conventions

Claude Code skills are markdown files that Claude reads at invocation time. The skill file for this project goes in `skills/security-posture/SKILL.md`.

When writing the skill file:
- Prerequisites are checked first — if SonarQube MCP tools or Snyk CLI are unavailable, the skill stops immediately with setup instructions. No partial report.
- The report covers findings from SonarQube (security-only quality gate conditions, security hotspots, and confirmed vulnerability issues) and Snyk (OSS dependency CVEs and container image CVEs per Docker Compose service). All findings are merged into a single prioritised action list.
- Only security-related quality gate conditions are shown (metricKey contains `security`). Reliability, maintainability, coverage, and duplication are out of scope.
- Critical and High findings are shown in full detail; Medium and Low are suppressed to a count summary.
- After the report, the user can drill into any numbered item for full context and remediation guidance.

## Tool Sources

| Section | Source |
|---|---|
| Security Quality Gate | `mcp__sonarqube__get_project_quality_gate_status` |
| Security Hotspots | `mcp__sonarqube__search_security_hotspots` |
| SonarQube Vulnerabilities | `gather-sonar-issues.sh` + `filter-sonar-vulnerabilities.py` |
| Snyk OSS CVEs | `gather-snyk-oss.sh` + `deduplicate-snyk-oss.py` + `extract-snyk-recommendations.py` |
| Snyk Container | `discover-docker-targets.py` + `scan-all-container-images.py` + `deduplicate-container-findings.py` + `extract-snyk-recommendations.py` |

The SonarQube project key is always resolved from `sonar-project.properties` (`sonar.projectKey`) in the target project — it is never a required argument.
