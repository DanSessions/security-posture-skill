#!/usr/bin/env python3
"""
Builds the unified action list for the security posture report.

Merges Snyk recommendations and SonarQube findings into a single priority-sorted
list, computes the status emoji and counts.

Reads:
  snyk_recommendations.json    — from extract-snyk-recommendations.py
  sonar_vulnerabilities.json   — from filter-sonar-vulnerabilities.py
  sonar_hotspots.json          — saved by Claude from MCP result (Step 4b)
  sonar_quality_gate.json      — saved by Claude from MCP result (Step 4a)
  snyk_oss.json                — for suppressed count
  snyk_container_deduped.json  — for suppressed count

Writes action_list.json and security_posture_report.md.
"""
import json
import os
import subprocess
from collections import defaultdict

CACHE_DIR = os.path.expanduser("~/.cache/security-posture")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

SONAR_SEVERITY_MAP = {
    "BLOCKER": "critical",
    "CRITICAL": "critical",
    "MAJOR": "high",
    "MINOR": "medium",
    "INFO": "low",
}

HOTSPOT_SEVERITY_MAP = {
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

METRIC_SHORT_NAMES = {
    "new_security_rating": "Security Rating",
    "security_rating": "Security Rating",
    "new_security_hotspots_reviewed": "Hotspots Reviewed",
    "security_hotspots_reviewed": "Hotspots Reviewed",
}

RATING_LETTERS = {"1": "A", "2": "B", "3": "C", "4": "D", "5": "E"}


def _fmt_counts(breakdown, levels=("critical", "high", "medium", "low")):
    labels = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
    return ", ".join(f"{breakdown[s]} {labels[s]}" for s in levels if breakdown.get(s))


def _fmt_loc(file_, line):
    return f"{file_}:{line}" if line else file_


def _fmt_df_list(paths):
    """Format a list of Dockerfile paths as a natural-language inline list with backticks."""
    ticked = [f"`{p}`" for p in paths]
    if len(ticked) == 1:
        return ticked[0]
    if len(ticked) == 2:
        return f"{ticked[0]} and {ticked[1]}"
    return ", ".join(ticked[:-1]) + f", and {ticked[-1]}"


def _fmt_rule(rule):
    return f" ({rule})" if rule else ""


def read_project_key():
    if not os.path.exists("sonar-project.properties"):
        return "unknown"
    with open("sonar-project.properties") as f:
        for line in f:
            if line.strip().startswith("sonar.projectKey="):
                return line.strip().split("=", 1)[1].strip()
    return "unknown"


def read_branch():
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            branch = result.stdout.strip()
            return branch if branch not in ("HEAD", "") else ""
    except Exception:
        pass
    return ""


def load(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path) as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return default


items = []
suppressed = defaultdict(int)
notes = []


# ── Quality gate (computed first so hotspot promotion can reference it) ────────

gate_status = None
gate_conditions = []
gate_fails_on_hotspots = False

gate_data = load(os.path.join(CACHE_DIR, "sonar_quality_gate.json"), {})
# Handle both {"projectStatus": {...}} and the direct format {"status": ..., "conditions": [...]}
raw_ps = gate_data.get("projectStatus")
project_status = raw_ps if raw_ps is not None else (gate_data if "status" in gate_data else {})

if project_status:
    gate_status = "PASSED" if project_status.get("status") == "OK" else "FAILED"
    for cond in project_status.get("conditions", []):
        if "security" not in cond.get("metricKey", ""):
            continue
        if cond.get("status") == "ERROR":
            metric_key = cond["metricKey"]
            short_name = METRIC_SHORT_NAMES.get(metric_key, metric_key.replace("_", " ").title())
            raw_actual = cond.get("actualValue", "?")
            raw_threshold = cond.get("errorThreshold", "?")
            is_pct = "hotspot" in metric_key.lower() and "reviewed" in metric_key.lower()
            if is_pct:
                actual = f"{float(raw_actual):.0f}%" if raw_actual != "?" else "?"
                threshold = f"{float(raw_threshold):.0f}%" if raw_threshold != "?" else "?"
            else:
                actual = RATING_LETTERS.get(str(raw_actual), str(raw_actual))
                threshold = RATING_LETTERS.get(str(raw_threshold), str(raw_threshold))
            gate_conditions.append({"metric": short_name, "actual": actual, "threshold": threshold})
            if "hotspot" in metric_key.lower():
                gate_fails_on_hotspots = True


# ── Snyk recommendations ──────────────────────────────────────────────────────

for rec in load(os.path.join(CACHE_DIR, "snyk_recommendations.json"), []):
    sev = rec.get("top_severity") or "high"
    breakdown = rec.get("severity_breakdown") or {}

    if sev in ("medium", "low"):
        for s, n in breakdown.items():
            suppressed[s] += n
        continue

    items.append({
        "severity": sev,
        "source": f"snyk_{rec['type']}",
        "type": rec["type"],
        "action": rec["action"],
        "detail": rec.get("detail", ""),
        "services": rec.get("services", []),
        "fixes_count": rec.get("fixes_count"),
        "fixes_breakdown": breakdown,
        "resolves": rec.get("resolves", []),
        "package_manager": rec.get("package_manager"),
        "upgrade_options": rec.get("upgrade_options", []),
        "base_image": rec.get("base_image"),
        "family": rec.get("family"),
        "dockerfiles": rec.get("dockerfiles", {}),
    })


# ── SonarQube vulnerabilities ─────────────────────────────────────────────────
# Group findings that share the same message text into a single action item.
# Findings with a unique message remain as individual items.

_vuln_by_message = defaultdict(list)
for v in load(os.path.join(CACHE_DIR, "sonar_vulnerabilities.json"), []):
    sev = SONAR_SEVERITY_MAP.get(v.get("severity", "MAJOR"), "medium")
    if sev in ("medium", "low"):
        suppressed[sev] += 1
        continue
    component = v.get("component", "")
    _vuln_by_message[v.get("message", "SonarQube vulnerability")].append({
        "severity": sev,
        "file": component.split(":", 1)[-1] if ":" in component else component,
        "line": v.get("line"),
        "rule": v.get("rule", ""),
    })

for message, findings in _vuln_by_message.items():
    if len(findings) == 1:
        f = findings[0]
        items.append({
            "severity": f["severity"],
            "source": "sonar_vulnerability",
            "type": "code_fix",
            "action": message,
            "file": f["file"],
            "line": f["line"],
            "rule": f["rule"],
        })
    else:
        top_sev = min(findings, key=lambda f: SEVERITY_RANK.get(f["severity"], 3))["severity"]
        items.append({
            "severity": top_sev,
            "source": "sonar_vulnerability",
            "type": "code_fix_group",
            "action": message,
            "findings": findings,
        })


# ── SonarQube hotspots ────────────────────────────────────────────────────────
# Hotspots are kept in a separate list — they are not code fixes and get their
# own lettered section in the report.

hotspot_items = []
hotspots_raw = load(os.path.join(CACHE_DIR, "sonar_hotspots.json"), {})
hotspots = hotspots_raw if isinstance(hotspots_raw, list) else hotspots_raw.get("hotspots", [])

for h in hotspots:
    sev = HOTSPOT_SEVERITY_MAP.get(h.get("vulnerabilityProbability", "MEDIUM"), "medium")
    if h.get("status") != "TO_REVIEW":
        suppressed[sev] += 1
        continue
    # Suppress medium/low hotspots unless they are directly blocking the quality gate
    if sev in ("medium", "low") and not gate_fails_on_hotspots:
        suppressed[sev] += 1
        continue
    component = h.get("component", "")
    hotspot_items.append({
        "severity": sev,
        "source": "sonar_hotspot",
        "type": "review",
        "action": h.get("message", "Security hotspot"),
        "file": component.split(":", 1)[-1] if ":" in component else component,
        "line": h.get("line"),
        "rule": h.get("ruleKey"),
        "gate_blocking": gate_fails_on_hotspots,
    })

for i, item in enumerate(hotspot_items):
    item["letter"] = chr(ord("a") + i)


# ── Sort ──────────────────────────────────────────────────────────────────────
# base_image_outdated always first (concrete, high-signal action),
# then by severity, then Snyk upgrades before SonarQube findings.

def sort_key(item):
    sev = SEVERITY_RANK.get(item.get("severity", "low"), 3)
    type_rank = 0 if item.get("type") in ("base_image_outdated", "base_image_upgrade") else 1
    source_rank = 0 if item["source"].startswith("snyk_") else 1
    return (sev, type_rank, source_rank)

items.sort(key=sort_key)

# Link package_upgrade items to their base_image_upgrade parent so the report
# can show which OS package issues the base image upgrade would also resolve.
_upgrade_by_base = {
    item["base_image"]: item
    for item in items
    if item["type"] == "base_image_upgrade" and item.get("base_image")
}
for item in items:
    if item["type"] == "package_upgrade" and item.get("base_image"):
        parent = _upgrade_by_base.get(item["base_image"])
        if parent is not None:
            parent.setdefault("also_resolves", []).append({
                "family": item.get("family", ""),
                "fixes_breakdown": item.get("fixes_breakdown", {}),
            })

# Suppress package_upgrade items that have a base_image_upgrade parent — they are
# already referenced in the parent's "Also resolves" note and the OS-package
# remediation command (npm install) would be incorrect.
items = [
    item for item in items
    if not (item["type"] == "package_upgrade" and item.get("base_image") in _upgrade_by_base)
]
for i, item in enumerate(items, 1):
    item["n"] = i


# ── Suppressed counts from raw vuln files ─────────────────────────────────────

oss = load(os.path.join(CACHE_DIR, "snyk_oss.json"), {})
if isinstance(oss, dict):
    for v in oss.get("vulnerabilities", []):
        sev = v.get("severity", "low").lower()
        if sev in ("medium", "low"):
            suppressed[sev] += 1

for group in load(os.path.join(CACHE_DIR, "snyk_container_deduped.json"), []):
    for v in group.get("vulnerabilities", []):
        sev = v.get("severity", "low").lower()
        if sev in ("medium", "low"):
            suppressed[sev] += 1


# ── Status emoji and counts ───────────────────────────────────────────────────

critical_count = sum(1 for i in items if i.get("severity") == "critical")
high_count = sum(1 for i in items if i.get("severity") == "high")
hotspot_count = len(hotspot_items)

if critical_count > 0 or high_count > 0 or gate_status == "FAILED":
    status_emoji = "🔴"
elif hotspot_count > 0 or suppressed.get("medium", 0) > 0:
    status_emoji = "🟡"
else:
    status_emoji = "🟢"


# ── Write output ──────────────────────────────────────────────────────────────

output = {
    "project_key": read_project_key(),
    "branch": read_branch(),
    "status_emoji": status_emoji,
    "critical_count": critical_count,
    "high_count": high_count,
    "hotspot_count": hotspot_count,
    "quality_gate": gate_status,
    "gate_conditions": gate_conditions,
    "items": items,
    "hotspot_items": hotspot_items,
    "suppressed": dict(suppressed),
    "notes": notes,
}

with open(os.path.join(CACHE_DIR, "action_list.json"), "w") as f:
    json.dump(output, f, indent=2)


# ── Pre-render markdown report ────────────────────────────────────────────────

def _sev_label(item):
    sev = item.get("severity", "low").upper()
    if item.get("gate_blocking"):
        return f"{sev} · blocking gate"
    return sev


def _explain(item):
    """Return a 2–3 sentence plain-English explanation for an item."""
    t = item.get("type", "")
    sev = item.get("severity", "low").upper()

    if t == "base_image_outdated":
        resolves = item.get("resolves", [])
        parts = []
        for r in resolves:
            pkg = r.get("family", "unknown")
            breakdown = r.get("severity_breakdown", {})
            counts = _fmt_counts(breakdown)
            if counts:
                parts.append(f"{pkg} has {counts} CVEs")
        services = item.get("services", [])
        svc_str = f" across {', '.join(services)}" if services else ""
        pkg_sentences = "; ".join(parts) + "." if parts else ""
        dockerfiles = item.get("dockerfiles", {})
        df_values = list(dockerfiles.values())
        if df_values:
            df_note = f"Edit {_fmt_df_list(df_values)} — update the FROM line to the latest digest, then run `docker compose build`."
        else:
            df_note = "Update the FROM line in your Dockerfile to the latest digest, then run `docker compose build`."
        return (
            f"{pkg_sentences} "
            f"Pulling the latest patch and rebuilding resolves all of these{svc_str} — "
            f"no code changes required.\n\n"
            f"{df_note}"
        ).strip()

    if t == "base_image_upgrade":
        services = item.get("services", [])
        also = item.get("also_resolves", [])
        also_families = [r["family"] for r in also if r.get("family")]

        if services:
            svc_list = ", ".join(services)
            svc_noun = "service" if len(services) == 1 else "services"
            lead = f"Affects: {svc_list} {svc_noun}. Rebuild-only — no application code changes."
        else:
            lead = "Rebuild-only — no application code changes."

        # Sort options by remaining vulns ascending; fewest remaining = recommended
        opts = sorted(item.get("upgrade_options", []), key=lambda o: o.get("remaining_count", 0))
        option_letters = "ABCDEFGHIJ"
        dockerfiles = item.get("dockerfiles", {})
        df_values = list(dockerfiles.values())
        option_blocks = []
        for i, opt in enumerate(opts):
            fixes = opt.get("fixes_breakdown", {})
            counts = _fmt_counts(fixes, ("critical", "high", "medium"))
            remaining = opt.get("remaining_count", 0)
            is_alt = opt["section"] == "alternative"
            verb = "switch to" if is_alt else "upgrade to"
            rec_str = " (recommended)" if i == 0 else ""
            header = f"Option {option_letters[i]}{rec_str}: {verb} `{opt['image']}`"
            if df_values:
                instruction = f"Edit {_fmt_df_list(df_values)} — change the FROM line to `{opt['image']}`, then run `docker compose build`."
            else:
                instruction = f"Update the FROM line in your Dockerfile to `{opt['image']}`, then rebuild with `docker compose build`."
            fixes_str = f"Fixes {counts} ({remaining} vulns remain)."
            if also_families:
                families_str = " and ".join(also_families) if len(also_families) <= 2 else ", ".join(also_families[:-1]) + f" and {also_families[-1]}"
                os_note = f"Eliminates {families_str} OS package CVEs." if is_alt else "May only partially address OS package CVEs."
                detail = f"{fixes_str} {os_note}"
            else:
                detail = fixes_str
            option_blocks.append(f"{header}\n{instruction}\n{detail}")

        return f"{lead}\n\n" + "\n\n".join(option_blocks)

    if t == "oss_upgrade":
        detail = item.get("detail", "")
        breakdown = item.get("fixes_breakdown", {})
        counts = _fmt_counts(breakdown, ("critical", "high", "medium"))
        count_str = f" — fixes {counts}" if counts else ""
        return f"Upgrade to {detail}{count_str}." if detail else "Upgrade the package to resolve the listed CVEs."

    if t in ("dependency", "upgrade", "package_upgrade"):
        detail = item.get("detail", "")
        services = item.get("services", [])
        svc_str = f" (run inside the {services[0]} container)" if len(services) == 1 else ""
        return f"{detail}{svc_str}".strip() if detail else "Upgrade the package to resolve the listed CVEs."

    if t == "code_fix_group":
        findings = item.get("findings", [])
        count = len(findings)
        rule = findings[0].get("rule", "") if findings else ""
        rule_str = f" ({rule})" if rule else ""
        finding_lines = []
        for f in findings:
            loc = f"{f['file']}:{f['line']}" if f.get("line") else f.get("file", "")
            finding_lines.append(f"- `{loc}`")
        locations = "\n".join(finding_lines)
        return (
            f"{item.get('action', '')}\n\n"
            f"{count} {'location' if count == 1 else 'locations'}{rule_str}:\n\n"
            f"{locations}\n\n"
            f"Reply \"{item['n']}\" to work through these with sonar-fix-issue."
        )

    if t == "code_fix":
        msg = item.get("action", "")
        loc = _fmt_loc(item.get("file", ""), item.get("line"))
        rule_str = _fmt_rule(item.get("rule", ""))
        return (
            f"{msg}\n\n"
            f"`{loc}`{rule_str}\n\n"
            f"Reply \"{item['n']}\" to fix with sonar-fix-issue."
        ).strip()

    if t == "review":
        msg = item.get("action", "")
        loc = _fmt_loc(item.get("file", ""), item.get("line"))
        rule_str = _fmt_rule(item.get("rule", ""))
        prefix = (
            f"This is a {sev} severity hotspot but it is directly causing the quality gate to fail. "
            if item.get("gate_blocking") else ""
        )
        return (
            f"{prefix}"
            f"SonarQube flagged {loc}{rule_str} as a security hotspot. "
            f"{msg} "
            f"A reviewer needs to confirm whether this is exploitable or a false positive, "
            f"then mark it Safe or update the code."
        ).strip()

    detail = item.get("detail", "")
    return detail if detail else item.get("action", "")


def _shell_command(item):
    """Return the concrete shell command for the → line, or None to fall back to action text."""
    t = item.get("type", "")
    detail = item.get("detail", "")

    if t == "base_image_outdated":
        return ""  # instruction is in detail; no shell command to show

    if t == "base_image_upgrade":
        return ""  # options are embedded in _explain; suppress the → line

    if t in ("code_fix", "code_fix_group"):
        return ""  # drill-in instruction is embedded in _explain; suppress the → line

    if t in ("oss_upgrade", "package_upgrade", "dependency"):
        pkg_mgr = item.get("package_manager") or "npm"
        services = item.get("services", [])
        if services:
            return f"docker compose run --rm {services[0]} {pkg_mgr} install {detail}"
        return f"{pkg_mgr} install {detail}"

    return None


def render_report(data):
    project_key = data.get("project_key", "unknown")
    branch = data.get("branch", "")
    ctx = f"{project_key} ({branch})" if branch else project_key
    emoji = data.get("status_emoji", "🔴")
    crit = data.get("critical_count", 0)
    high = data.get("high_count", 0)
    gate = data.get("quality_gate")
    gate_conds = data.get("gate_conditions", [])
    sup = data.get("suppressed", {})
    report_notes = data.get("notes", [])
    report_items = data.get("items", [])
    report_hotspots = data.get("hotspot_items", [])
    hs_count = len(report_hotspots)

    lines = []
    lines.append(f"## Security Posture — {ctx}")
    lines.append("")

    # Build header counts — Quality Gate status is shown in its own block below
    parts = []
    if crit:
        parts.append(f"{crit} Critical")
    if high:
        parts.append(f"{high} High")
    if hs_count:
        hs_label = f"{hs_count} security hotspot{'s' if hs_count != 1 else ''} unreviewed"
        parts.append(hs_label)

    if parts:
        lines.append(f"{emoji} Action Required — {' · '.join(parts)}")
    elif gate == "FAILED":
        lines.append(f"{emoji} Action Required — Quality Gate FAILED")
    else:
        lines.append(f"{emoji} No Critical or High findings")
    lines.append("")

    if report_items:
        lines.append("### What Needs Fixing")
        lines.append("")
        for item in report_items:
            n = item["n"]
            label = _sev_label(item)
            title = item.get("title") or item.get("action", "")
            explanation = _explain(item)
            action = item.get("action", "")

            lines.append(f"**{n}. [{label}] {title}**")
            lines.append("")
            lines.append(explanation)
            lines.append("")
            cmd = _shell_command(item)
            if cmd:
                lines.append(f"→ `{cmd}`")
            elif cmd is None:
                if action and not action.startswith("→"):
                    lines.append(f"→ `{action}`")
                else:
                    lines.append(f"→ {action}")
            # cmd == "" → suppress the → line (options embedded in explanation)
            lines.append("")
    else:
        lines.append("### No Critical or High findings — the project is clean.")
        lines.append("")

    if report_hotspots:
        lines.append("### Hotspots Requiring Review")
        lines.append("")
        lines.append(
            "These require human review, not code changes — confirm whether each is "
            "exploitable or a false positive, then mark it Reviewed in SonarQube."
        )
        lines.append("")
        for item in report_hotspots:
            loc = _fmt_loc(item.get("file", ""), item.get("line"))
            rule_str = _fmt_rule(item.get("rule", ""))
            msg = item.get("action", "")
            label = "[Blocking gate]" if item.get("gate_blocking") else f"[{item.get('severity', 'high').upper()}]"
            lines.append(f"**{label}** `{loc}`{rule_str} — {msg}")
        lines.append("")

    if gate == "FAILED":
        lines.append("### Quality Gate: FAILED")
        if gate_conds:
            max_name = max(len(c["metric"]) for c in gate_conds)
            for c in gate_conds:
                lines.append(f"  {c['metric'].ljust(max_name)}  {c['actual']}  (need {c['threshold']})")
        lines.append("")

    med = sup.get("medium", 0)
    low = sup.get("low", 0)
    if med or low:
        lines.append(
            f"{med} Medium and {low} Low severity findings are not shown — "
            f"address the items above first, then re-run /security-posture to reassess."
        )
        lines.append("")

    for note in report_notes:
        lines.append(f"· {note}")
    if report_notes:
        lines.append("")

    lines.append("---")
    if report_hotspots:
        lines.append('Reply with a number to drill into any item, a letter (e.g. "a") to drill into any hotspot, or "go" to work through them in order.')
    else:
        lines.append('Reply with a number to drill into any item, or "go" to work through them in order.')

    return "\n".join(lines)


report_md = render_report(output)
with open(os.path.join(CACHE_DIR, "security_posture_report.md"), "w") as f:
    f.write(report_md)

total = critical_count + high_count
print(f"Action list: {total} item(s) ({critical_count} Critical, {high_count} High) + {hotspot_count} hotspot(s) → {os.path.join(CACHE_DIR, 'action_list.json')}")
print(f"Report rendered → {os.path.join(CACHE_DIR, 'security_posture_report.md')}")
