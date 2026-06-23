# security-posture

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Claude Code skill that gives you a single, prioritised security report for any project — aggregating findings from SonarQube and Snyk.

## Installation

The skill needs to live in your Claude Code skills directory (`~/.claude/skills/`). Clone the repo anywhere and symlink the skill into place:

```bash
git clone https://github.com/DanSessions/security-posture-skill.git
ln -s "$(pwd)/security-posture-skill/skills/security-posture" ~/.claude/skills/security-posture
```

Or, if you prefer a copy instead of a symlink:

```bash
cp -r security-posture-skill/skills/security-posture ~/.claude/skills/security-posture
```

Restart your Claude Code session, then run `/security-posture` from any project. See [Prerequisites](#prerequisites) for the SonarQube and Snyk setup the skill depends on.

## Usage

```
/security-posture          # current project, default branch
/security-posture --pr 42  # pull request
```

The project key is resolved automatically from `sonar-project.properties`. No configuration required.

## Report-only mode

Re-render the report from existing cache without re-scanning.
```
/security-posture --report
```

## Example Output

```
Security Posture — my-project (main)

🔴 Action Required — 1 Critical · 4 High · 2 security hotspots unreviewed

What Needs Fixing

1. [CRITICAL] Upgrade base image node:20

Affects: api, ui services. Rebuild-only — no application code changes.

Option A (recommended): switch to node:20.20.2-alpine3.23
Edit api/Dockerfile and ui/Dockerfile — change the FROM line to node:20.20.2-alpine3.23, then run docker compose build.
Fixes 8 Critical, 31 High, 21 Medium (15 vulns remain). Eliminates imagemagick and openssh OS package CVEs.

Option B: upgrade to node:24.17.0
Edit api/Dockerfile and ui/Dockerfile — change the FROM line to node:24.17.0, then rebuild with docker compose build.
Fixes 3 Critical, 18 High, 13 Medium (353 vulns remain). May only partially address OS package CVEs.

2. [HIGH] Upgrade next

Upgrade to next@15.5.18 — fixes 10 High, 5 Medium.

→ npm install next@15.5.18

3. [HIGH] Upgrade aws-cdk-lib

Upgrade to aws-cdk-lib@2.245.0 — fixes 7 High, 1 Medium.

→ npm install aws-cdk-lib@2.245.0

4. [HIGH] Define exact package version to avoid installing unverified releases.

Define exact package version to avoid installing unverified releases.

5 locations (docker:S8543):

- api/Dockerfile:17
- .github/workflows/cdk-deploy.yml:44
- .github/workflows/cdk-diff.yml:43
- .github/workflows/pr-build-test.yml:116
- .github/workflows/pr-build-test.yml:120

Reply "4" to work through these with sonar-fix-issue.

5. [HIGH] Using dependencies without locking resolved versions is security-sensitive.

Using dependencies without locking resolved versions is security-sensitive.

3 locations (githubactions:S8543):

- .github/workflows/pr-build-test.yml:67
- .github/workflows/pr-build-test.yml:44
- .github/workflows/pr-build-test.yml:109

Reply "5" to work through these with sonar-fix-issue.

Hotspots Requiring Review

These require human review, not code changes — confirm whether each is exploitable or a false positive, then mark it Reviewed in SonarQube.

[Blocking gate] .github/workflows/pr-build-test.yml:18 (githubactions:S7637) — Use full commit SHA hash for this dependency.
[Blocking gate] .github/workflows/sonarcloud.yml:19 (githubactions:S7637) — Use full commit SHA hash for this dependency.

Quality Gate: FAILED
  Security Rating    C  (need A)
  Hotspots Reviewed  50%  (need 100%)

49 Medium and 536 Low severity findings are not shown — address the items above first, then re-run /security-posture to reassess.

Reply with a number to drill into any item, a letter (e.g. `a`) to drill into any hotspot, or `go` to work through them all.
```

## What It Reports

The skill aggregates findings from three sources into a single prioritised action list:

- **Security Quality Gate** — SonarQube quality gate conditions related to security (rating, hotspots reviewed).
- **Security Hotspots** — Security-sensitive code patterns flagged for human review.
- **Vulnerability Issues** — Confirmed vulnerabilities from SonarQube and open-source CVEs from Snyk (OSS dependencies and container images).

Critical and High findings are shown in full. Medium and Low are summarised as a count, except where a finding is directly blocking the quality gate — those appear in the list regardless of severity.

After the report, you can drill into any item for full context and remediation guidance.

## Out of Scope

This skill is security-only. It does not report on code smells, technical debt, reliability issues, test coverage, or duplication. Use `sonar-quality-gate` and `sonar-list-issues` for those.

Snyk Code (SAST) is not included at this stage. See [issue #1](https://github.com/DanSessions/security-posture-skill/issues/1).

## Prerequisites

Both tools must be set up before running the skill. If either check fails, the skill stops and shows setup instructions.

**SonarQube** — requires the SonarQube MCP integration and `sonar` CLI on your PATH. Run `/sonar-integrate` and restart your Claude Code session if not already configured.

**Snyk** — requires the Snyk CLI installed and authenticated:

```bash
npm install -g snyk
snyk auth
```

## Design

The full design spec is in [`docs/specs/2026-06-16-security-posture-skill-design.md`](docs/specs/2026-06-16-security-posture-skill-design.md).

## License

[MIT](LICENSE) © Dan Sessions
