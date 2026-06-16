# Security Posture Skill

You are running the `/security-posture` skill. Your job is to aggregate security findings from SonarQube and Snyk into a single prioritised report for the current project.

Usage:
- `/security-posture` — current project, default branch
- `/security-posture --branch main` — specific branch
- `/security-posture --pr 42` — pull request

---

## Step 1: Check Prerequisites

Both tools must be available before proceeding. If either check fails, stop immediately — do not produce a partial report.

### 1a: SonarQube

Verify the scripts directory exists:

```bash
ls ~/.claude/skills/security-posture/scripts/
```

If the directory is missing, tell the user:

```
The security-posture skill scripts are not installed at ~/.claude/skills/security-posture/scripts/. Re-install the skill to continue.
```

Run the SonarQube check:

```bash
~/.claude/skills/security-posture/scripts/check-sonar.sh
```

Also verify that the MCP tool `mcp__sonarqube__get_project_quality_gate_status` is available in your session. If either check fails, stop and tell the user:

```
SonarQube is not configured for this session.

To set up:
  Run /sonar-integrate and follow the instructions.
  Then restart your Claude Code session and re-run /security-posture.
```

### 1b: Snyk

```bash
~/.claude/skills/security-posture/scripts/check-snyk.sh
```

If this fails, stop and tell the user:

```
Snyk CLI not found or not authenticated.

To set up:
  npm install -g snyk
  snyk auth

Then restart your Claude Code session and re-run /security-posture.
```

---

If both checks pass, tell the user:

```
✅ SonarQube and Snyk are configured. Security report coming soon — this skill is still being built out.
```
