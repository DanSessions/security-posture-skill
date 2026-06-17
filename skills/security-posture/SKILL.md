# Security Posture Skill

You are running the `/security-posture` skill. Your job is to aggregate security findings from SonarQube and Snyk into a single prioritised report for the current project.

Usage:
- `/security-posture` — current project, default branch
- `/security-posture --pr 42` — pull request

All script calls use the literal `~/` prefix — do **not** use variables or `$HOME`. Shell variable expansion causes Claude Code to show a permission prompt even when an allowlist entry is present.

---

## Step 0: Clean Up Cache

Remove stale files from previous runs before gathering new data:

```bash
~/.claude/skills/security-posture/scripts/cleanup-cache.sh
```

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

Use ToolSearch to load the SonarQube MCP tool schemas — this also confirms the tools are available in your session:

```
ToolSearch(query: "select:mcp__sonarqube__get_project_quality_gate_status,mcp__sonarqube__search_security_hotspots")
```

If ToolSearch returns no matching tools, or the script check fails, stop and tell the user:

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

## Step 2: Resolve Project Key

Read `sonar.projectKey` from `sonar-project.properties` in the current directory:

```bash
~/.claude/skills/security-posture/scripts/resolve-project-key.sh
```

If this fails, stop and tell the user:

```
Could not find sonar.projectKey in sonar-project.properties.

Run /sonar-integrate to configure SonarQube for this project, then re-run /security-posture.
```

---

## Step 3: Determine PR Context

Parse any `--pr` argument passed to the skill:

```bash
~/.claude/skills/security-posture/scripts/resolve-pr.sh [--pr <number>]
```

Output is one of:
- `default` — no PR specified; use SonarQube's default branch
- `pr:<number>` — explicit PR requested

When the output is `default`, omit `--pr` from all subsequent tool calls and label the summary as "(default branch)".

---

## Step 4: Gather Data

Start 4a, 4b, 4c, and 4d all at once in a single parallel round — do not wait for any of them before starting the others. Steps 4e and 4f follow after 4d completes (each depends on the previous).

### 4a: Security Quality Gate

Call the MCP tool directly:

```
mcp__sonarqube__get_project_quality_gate_status(projectKey: $PROJECT_KEY)
```

If Step 3 returned `pr:<number>`, add `pullRequest: <number>`. If `default`, omit it entirely.

Save the full JSON result to `~/.cache/security-posture/sonar_quality_gate.json` using the Write tool.

### 4b: Security Hotspots

Call the MCP tool directly:

```
mcp__sonarqube__search_security_hotspots(projectKey: $PROJECT_KEY, statuses: ["TO_REVIEW", "REVIEWED"])
```

If Step 3 returned `pr:<number>`, add `pullRequest: <number>`. If `default`, omit it entirely.

Save the full JSON result to `~/.cache/security-posture/sonar_hotspots.json` using the Write tool.

### 4c: Vulnerability Issues

Gather the raw issues only — filtering runs in Step 5:

```bash
~/.claude/skills/security-posture/scripts/gather-sonar-issues.sh -p "<PROJECT_KEY>"
```

Replace `<PROJECT_KEY>` with the value resolved in Step 2. If Step 3 returned `pr:<number>`, append `--pr <number>`. If Step 3 returned `default`, pass no additional arguments.

### 4d: Snyk OSS Dependencies

```bash
~/.claude/skills/security-posture/scripts/gather-snyk-oss.sh
~/.claude/skills/security-posture/scripts/deduplicate-snyk-oss.py
```

Non-zero exit from the gather script is expected when vulnerabilities exist — always run deduplication regardless.

### 4e: Snyk Container

**Step 1 — Discover what to scan:**
```bash
~/.claude/skills/security-posture/scripts/discover-docker-targets.py
```

Check the exit code:
- Exit 1 → docker compose not available. Skip the container section, note it in the report.
- Exit 2 → compose available but no images built. Skip the container section. Note in the report: `"Snyk Container: skipped — no images built. Run docker compose build and re-run /security-posture to include container findings."` Continue with step 4f using only the OSS data.
- Exit 0 → proceed.

**Step 2 — Scan all targets in parallel:**
```bash
~/.claude/skills/security-posture/scripts/scan-all-container-images.py
```

**Step 3 — Deduplicate across images:**
```bash
~/.claude/skills/security-posture/scripts/deduplicate-container-findings.py
```

### 4f: Extract Snyk Recommendations

```bash
~/.claude/skills/security-posture/scripts/extract-snyk-recommendations.py
```

Reads `snyk_oss.json` and all `snyk_container_*.json` files. Writes `snyk_recommendations.json`.

---

## Step 5: Print Counts

### 5a: Filter SonarQube vulnerabilities

```bash
~/.claude/skills/security-posture/scripts/filter-sonar-vulnerabilities.py
```

Then read the result file using the Read tool:

```
~/.cache/security-posture/sonar_vulnerability_summary.txt
```

Use the contents of that file verbatim for the `Vulnerabilities:` line in the summary below.

### 5b: Count Snyk findings

```bash
~/.claude/skills/security-posture/scripts/count-snyk-findings.py
```

Then read the result file using the Read tool:

```
~/.cache/security-posture/snyk_summary.txt
```

Use the contents of that file verbatim for the `Snyk OSS:` and `Snyk Container:` lines in the summary below.

### 5c: Print summary

```
Security Posture — <project> (<branch>)

SonarQube

  Quality Gate: PASSED / FAILED
  Security Hotspots: N

  Vulnerabilities: N Blocker · N Critical · N Major · N Minor · N Info

Snyk

  Snyk OSS: N Critical · N High · N Medium · N Low
  Snyk Container: N Critical · N High · N Medium · N Low · N unique CVEs across <services>
```

For the Quality Gate, read `~/.cache/security-posture/sonar_quality_gate.json` and report the overall status plus any failing security conditions. Translate `metricKey` values to display names using this mapping:

| metricKey | Display name |
|---|---|
| `new_security_rating` | New Security Rating |
| `security_rating` | Security Rating |
| `new_security_hotspots_reviewed` | New Security Hotspots Reviewed |
| `security_hotspots_reviewed` | Security Hotspots Reviewed |

For any `metricKey` not in the table, display it as-is.

For Security Hotspots, read `~/.cache/security-posture/sonar_hotspots.json` and count entries where `status` is `TO_REVIEW`.

For vulnerabilities, use the exact contents of `~/.cache/security-posture/sonar_vulnerability_summary.txt` — do not recount from the JSON file.

For Snyk, use the exact contents of `~/.cache/security-posture/snyk_summary.txt` — do not recount from the JSON files.
