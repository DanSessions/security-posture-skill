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

## Testing

Bypass data gethering from Snyk or SonarQube and just generate the report using the cached files.
```
/security-posture --test  
```

## Example Output

```
## Security Posture — my-app (main)

🔴 ACTION REQUIRED — 1 Critical · 2 High · Quality Gate FAILED

### What Needs Fixing

**1. [CRITICAL] Pull latest node:20 base image (affects: api, ui)**

imagemagick (8:6.9.11.60+dfsg-1.6+deb12u10) has 12 Critical, 30 High, 54 Medium CVEs; openssl (3.0.20-1~deb12u2) has 4 Critical, 16 High CVEs. Pulling the latest patch and rebuilding resolves all of these across api, ui — no code changes required.

→ `docker pull node:20 && docker compose build`

**2. [HIGH] Upgrade next to 15.5.18**

The current version of Next.js in the ui package has 10 High, 5 Medium, and 1 Low vulnerabilities. Upgrading to 15.5.18 resolves all 16 findings in a single step.

→ `docker compose run --rm ui npm install next@15.5.18`

**3. [HIGH] Upgrade aws-cdk-lib to 2.245.0**

The current version of aws-cdk-lib carries 7 High and 1 Medium vulnerability. Upgrading to 2.245.0 resolves all 8 findings.

→ `docker compose run --rm api npm install aws-cdk-lib@2.245.0`

**4. [LOW · Blocking Gate] Review pinned action tag in .github/workflows/pr-build-test.yml:18 (githubactions:S7637)**

This is a LOW severity hotspot but it is directly causing the quality gate to fail. SonarQube flagged a GitHub Actions step using a mutable tag (e.g. actions/checkout@v4) rather than a full commit SHA — if the upstream action is compromised, malicious code could run in your CI pipeline. A reviewer needs to confirm and either pin the SHA or mark it Safe.

→ Replace the tag with the full SHA, then mark the hotspot as Safe in SonarQube.

---
Quality Gate: ❌ New Security Rating: C (need A) · New Security Hotspots Reviewed: 50.0% (need 100%)

40 Medium and 410 Low severity findings are not listed above — they are real but lower priority. Resolve the items above first, then re-run /security-posture to reassess.

---
Reply with a number to drill into any item, or "go" to work through them in order.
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
