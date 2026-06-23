# Contributing

Thanks for your interest in contributing to `security-posture`.

## How to Test Changes Locally

The skill runs inside Claude Code. To test a change:

1. Clone the repo and symlink the skill into your Claude Code skills directory:

   ```bash
   git clone https://github.com/DanSessions/security-posture-skill.git
   ln -s "$(pwd)/security-posture-skill/skills/security-posture" ~/.claude/skills/security-posture
   ```

2. Edit files under `skills/security-posture/` — changes are picked up immediately on the next invocation (no restart needed for skill file edits; restart required if you change MCP config).

3. Run `/security-posture` from a project that has both SonarQube and Snyk configured. See the [Prerequisites](../README.md#prerequisites) section in the README.

If you don't have SonarQube or Snyk set up, you can still test the scripts directly:

```bash
cd skills/security-posture/scripts
python3 filter-sonar-vulnerabilities.py < sample-input.json   # if you have sample data
```

## Making Changes

- **One logical change per commit.** If you're fixing a bug and also tidying a script, split them.
- **Test before opening a PR.** Run the skill end-to-end against a real project if you can.
- **Keep the skill file self-contained.** `SKILL.md` is what Claude reads at invocation — it must work without the contributor reading any other file first.
- **Python scripts**: no external dependencies beyond the standard library. The scripts run in the user's shell environment without a virtual environment.
- **Shell scripts**: POSIX-compatible where possible; avoid bash-isms unless necessary.

## Pull Requests

- Target the `main` branch.
- Describe what changed and why in the PR description. If it fixes an issue, link it with `Fixes #N`.
- Keep the scope tight. Refactors unrelated to the fix belong in a separate PR.

## Reporting Issues

Use the issue templates — they prompt for the information needed to reproduce problems quickly (Claude Code version, OS, which tool failed, full error output).
