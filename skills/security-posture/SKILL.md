# Security Posture Skill

You are running the `/security-posture` skill. Your job is to aggregate security findings from SonarQube and Snyk into a single prioritised report for the current project.

Usage:
- `/security-posture` — current project, default branch
- `/security-posture --pr 42` — pull request
- `/security-posture --report` — re-render report from existing cache without re-scanning

---
## Report-only mode

If `--report` is detected, skip the script setup and Steps 0–4 and jump straight to Step 5 (build-action-list.py reads whatever's already in ~/.cache/security-posture/). Don't gather any new data.


## Script Setup

All steps below delegate to scripts in `~/.claude/skills/security-posture/scripts/`. Use that literal tilde path for every script call — do **not** assign a `$SCRIPTS_DIR` variable and do **not** use `$HOME` in the command. Shell variable expansion (e.g. `"$SCRIPTS_DIR/check-sonar.sh"`) causes Claude Code to show a permission prompt labelled "Contains expansion" even when an allowlist entry is present; the literal `~/` prefix avoids this.

Verify the scripts directory exists before proceeding:

```bash
ls ~/.claude/skills/security-posture/scripts/
```

If the directory is missing, tell the user: "The security-posture skill scripts are not installed at `~/.claude/skills/security-posture/scripts/`. Re-install the skill to continue."

Throughout the rest of this skill, every script call uses the literal prefix. For example:

```bash
~/.claude/skills/security-posture/scripts/check-sonar.sh
```

Never write these as `"${HOME}/.claude/skills/..."`.

---

## Step 0: Clean Up Stale Cache Files

Remove any cache files left over from previous sessions before gathering new data. This prevents stale results from contaminating the report:

```bash
~/.claude/skills/security-posture/scripts/cleanup-cache.sh
```

---

## Step 1: Check Prerequisites

Both tools must be available before proceeding. If either check fails, stop immediately — do not produce a partial report.

**Tip:** On the first run in a new project, Claude Code will prompt for permission on several shell commands. Running `/fewer-permission-prompts` beforehand (then restarting the session) eliminates most of those prompts.

### 1a: SonarQube CLI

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

### 1b: Snyk CLI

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

The script prints the project key to stdout. Use that value wherever `<PROJECT_KEY>` appears in subsequent steps. If this fails, stop and tell the user:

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

Steps 4a–4d can all run in parallel. Within 4e, the three scripts must run in sequence. Step 4f runs after both 4d and 4e complete.

### 4a: Security Quality Gate

Call the MCP tool directly — this cannot be scripted:

```
mcp__sonarqube__get_project_quality_gate_status(projectKey: <PROJECT_KEY>)
```

If Step 3 returned `pr:<number>`, add `pullRequest: <number>`. After the MCP call completes, use the **Write tool** to save the full JSON result to `~/.cache/security-posture/sonar_quality_gate.json` so `build-action-list.py` can read it.

### 4b: Security Hotspots

Call the MCP tool directly:

```
mcp__sonarqube__search_security_hotspots(projectKey: <PROJECT_KEY>, statuses: ["TO_REVIEW"])
```

If Step 3 returned `pr:<number>`, add `pullRequest: <number>`. After the MCP call completes, use the **Write tool** to save the full JSON result to `~/.cache/security-posture/sonar_hotspots.json` so `build-action-list.py` can read it.

### 4c: SonarQube Vulnerability Issues

Gather raw issues, then filter to vulnerabilities only (the SonarQube CLI has no --types flag):

```bash
~/.claude/skills/security-posture/scripts/gather-sonar-issues.sh -p "<PROJECT_KEY>"
~/.claude/skills/security-posture/scripts/filter-sonar-vulnerabilities.py
```

Replace `<PROJECT_KEY>` with the value resolved in Step 2. If Step 3 returned `pr:<number>`, append `--pr <number>` to the gather command. If Step 3 returned `default`, pass no additional arguments.

If either script fails, note the error, continue to Step 5, and append this warning after the report output:

```
⚠ SonarQube vulnerability data unavailable — <reason>. Run /sonar-integrate if this is an auth or configuration issue.
```

### 4d: Snyk OSS Dependencies

Gather raw issues and deduplicate the results:

```bash
~/.claude/skills/security-posture/scripts/gather-snyk-oss.sh
~/.claude/skills/security-posture/scripts/deduplicate-snyk-oss.py
```

Non-zero exit from the gather script is expected when vulnerabilities exist — always run deduplication regardless.

If deduplication fails, or if the gather script fails for a reason other than found vulnerabilities (e.g. missing `package.json`, network error, auth failure), note the error, continue to Step 5, and append this warning after the report output:

```
⚠ Snyk OSS data unavailable — <reason>. Check that snyk is authenticated (`snyk whoami`) and that a package manifest exists.
```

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

## Step 5: Produce the Report

### Build the action list

Run after all data-gathering steps are complete:

```bash
~/.claude/skills/security-posture/scripts/build-action-list.py
```

The script writes two files:
- `~/.cache/security-posture/action_list.json` — structured data (used by drill-down in Step 6)
- `~/.cache/security-posture/security_posture_report.md` — the fully pre-rendered markdown report

### Output the report

Read `~/.cache/security-posture/security_posture_report.md` and output its contents verbatim. Do not reformat, reorder, renumber, or paraphrase — the script has already produced the correct markdown. Output the file contents exactly as-is.

---
