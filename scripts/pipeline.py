#!/usr/bin/env python3
"""Digital Ads & Paid Social Performance Skill Pipeline Orchestrator & Security Scanner.

Zero-dependency Python 3 CLI for inspecting, planning, safely fetching
(markdown-only), and statically security-auditing the 3-stage Digital Ads & Paid Social Performance
skill pipeline.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "pipeline.json"
CACHE_DIR = ROOT / ".skills-cache"

SECURITY_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "CRITICAL",
        "Remote pipe-to-shell execution (curl/wget | sh/bash)",
        re.compile(r"(curl|wget)\s+[^\n|]*\|\s*(ba)?sh\b", re.IGNORECASE),
    ),
    (
        "HIGH",
        "Suspicious base64 decode piped to execution",
        re.compile(r"base64\s+(-d|--decode)[^\n|]*\|\s*((ba)?sh|eval)\b", re.IGNORECASE),
    ),
    (
        "HIGH",
        "Potential secret/token exfiltration command",
        re.compile(
            r"(?:\b(?:cat|printenv)\b[^\n]*(?:\.env|id_rsa|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|FIREBASE_TOKEN)|\benv\b\s*\|)",
            re.IGNORECASE,
        ),
    ),
    (
        "MEDIUM",
        "Hidden Unicode bidi or zero-width characters (prompt injection risk)",
        re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f]"),
    ),
    (
        "HIGH",
        "Prompt-injection override phrase detected",
        re.compile(r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+(all\s+)?prior\s+instructions)", re.IGNORECASE),
    ),
]

PROFILES: dict[str, dict[str, Any]] = {
    "paid-social": {
        "label": "Meta / Instagram / TikTok Paid Social Campaigns",
        "focus": "UGC 15s Ads, Static Carousels & Hook Testing",
        "priority_repos": [
            "ScrapeCreators/social-media-research-skills",
            "mrpaidsocial/arcads-claude-code-mrpaidsocial",
            "nexu-io/opentv",
            "claude-office-skills/skills",
            "coreyhaines31/marketingskills",
            "gooseworks-ai/goose-skills"
        ]
    },
    "ugc-video-ads": {
        "label": "High-Velocity UGC 15s Video Ad Sprints",
        "focus": "Ad Cloning, Aspect Reframing & Video Hooks",
        "priority_repos": [
            "ScrapeCreators/social-media-research-skills",
            "nexu-io/opentv",
            "mrpaidsocial/arcads-claude-code-mrpaidsocial",
            "gooseworks-ai/goose-skills"
        ]
    },
    "audit-roas": {
        "label": "Ad Policy Compliance, Spend Check & Campaign Audit",
        "focus": "Zero Policy Rejections & Wasted Spend Elimination",
        "priority_repos": [
            "Ryze-AI-Adgent/open-seo-mcp-claude-skills",
            "gooseworks-ai/goose-skills",
            "tinyfish-io/tinyfish-cookbook",
            "github/awesome-copilot"
        ]
    }
}


def load_manifest() -> dict[str, Any]:
    with MANIFEST_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def scan_text(content: str) -> list[dict[str, str]]:
    """Run static security checks on skill markdown content."""
    findings: list[dict[str, str]] = []
    for severity, desc, pattern in SECURITY_PATTERNS:
        if pattern.search(content):
            findings.append({"severity": severity, "rule": desc})
    return findings


def cmd_status(_args: argparse.Namespace) -> int:
    data = load_manifest()
    print(f"Pipeline: {data['name']} v{data['version']} (audited {data['audited_at']})")
    print(f"Source:   {data['source_catalogue']}\n")
    total_entries = 0
    by_source = {"saved": 0, "workbook_addition": 0, "outside_addition": 0}
    by_tier = {"A": 0, "B": 0, "C": 0}
    for stage in data["stages"]:
        repos = stage["skills"]
        total_entries += len(repos)
        for s in repos:
            by_source[s["source"]] = by_source.get(s["source"], 0) + 1
            by_tier[s["tier"]] = by_tier.get(s["tier"], 0) + 1
        print(f"Stage {stage['order']}: {stage['title']} ({len(repos)} repos)")
        print(f"  Goal: {stage['goal']}")
        for s in repos:
            tag = {
                "saved": "SAVED",
                "workbook_addition": "BOOK+",
                "outside_addition": "EXTRA",
            }[s["source"]]
            print(f"  - [{tag}][Tier {s['tier']}] {s['repo']:44s} (★{s['stars']:,}) — {s['role']}")
        print()
    print(
        f"Summary: {total_entries} routed entries | "
        f"Saved={by_source['saved']}, Workbook+={by_source['workbook_addition']}, Outside+={by_source['outside_addition']} | "
        f"Tiers: A={by_tier['A']}, B={by_tier['B']}, C={by_tier['C']}"
    )
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    data = load_manifest()
    profile = PROFILES[args.type]
    priority = set(profile["priority_repos"])

    print(f"# Digital Ads & Paid Social Performance Plan: {args.project}")
    print(f"- **Track:** {profile['label']} (`{args.type}`)")
    print(f"- **Focus:** {profile['focus']}\n")

    for stage in data["stages"]:
        print(f"## Stage {stage['order']}: {stage['title']}")
        print(f"**Goal:** {stage['goal']}\n")
        selected = [s for s in stage["skills"] if s["repo"] in priority]
        if not selected:
            selected = stage["skills"][:2]
        print("**Routed Skills:**")
        for s in selected:
            paths = ", ".join(f"`{p}`" for p in s["skill_paths"]) or "*(repo root / browse)*"
            print(f"- `{s['repo']}` (Tier {s['tier']}) — {s['role']} | Paths: {paths}")
        print("\n**Exit Gate:**")
        for g in stage["exit_gate"]:
            print(f"- [ ] {g}")
        print()
    return 0


def fetch_github_file(repo: str, path: str) -> str:
    proc = subprocess.run(
        ["gh", "api", f"repos/{repo}/contents/{path}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"gh api failed for {repo}/{path}")
    payload = json.loads(proc.stdout)
    if payload.get("encoding") == "base64":
        return base64.b64decode(payload["content"]).decode("utf-8", errors="replace")
    raise RuntimeError(f"Unexpected encoding for {repo}/{path}: {payload.get('encoding')}")


def cmd_fetch(args: argparse.Namespace) -> int:
    data = load_manifest()
    allowed_tiers = {"A"} if args.tier == "A" else ({"A", "B"} if args.tier == "B" else {"A", "B", "C"})
    target_stages = (
        data["stages"]
        if args.stage == "all"
        else [s for s in data["stages"] if str(s["order"]) == args.stage or s["id"] == args.stage]
    )
    if not target_stages:
        print(f"Error: stage '{args.stage}' not found.", file=sys.stderr)
        return 1

    fetched = 0
    flagged = 0
    for stage in target_stages:
        for skill in stage["skills"]:
            if skill["tier"] not in allowed_tiers:
                continue
            for rel_path in skill["skill_paths"]:
                if not rel_path.endswith(".md"):
                    continue
                dest = CACHE_DIR / stage["id"] / skill["repo"].replace("/", "__") / rel_path
                if args.dry_run:
                    print(f"[DRY-RUN] Tier {skill['tier']} | {skill['repo']}:{rel_path} -> {dest.relative_to(ROOT)}")
                    fetched += 1
                    continue
                try:
                    content = fetch_github_file(skill["repo"], rel_path)
                except RuntimeError as exc:
                    print(f"[SKIP] {skill['repo']}:{rel_path} ({exc})", file=sys.stderr)
                    continue
                findings = scan_text(content)
                if any(f["severity"] == "CRITICAL" for f in findings):
                    print(f"[BLOCKED] {skill['repo']}:{rel_path} — {findings}", file=sys.stderr)
                    flagged += 1
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
                status = "WARN" if findings else "OK"
                if findings:
                    flagged += 1
                print(f"[{status}] Saved {dest.relative_to(ROOT)} ({len(content):,} bytes)")
                fetched += 1

    print(f"\nDone: {fetched} markdown skill file(s) processed, {flagged} security warning/block(s).")
    return 0


def cmd_audit(_args: argparse.Namespace) -> int:
    if not CACHE_DIR.exists():
        print("No cached skills found in .skills-cache/. Run `fetch` first.")
        return 0
    files = sorted(CACHE_DIR.rglob("*.md"))
    if not files:
        print("No markdown files in .skills-cache/.")
        return 0
    issues = 0
    for path in files:
        findings = scan_text(path.read_text(encoding="utf-8", errors="replace"))
        if findings:
            issues += 1
            print(f"[FLAG] {path.relative_to(ROOT)} -> {findings}")
        else:
            print(f"[PASS] {path.relative_to(ROOT)}")
    print(f"\nAudited {len(files)} file(s); {issues} flagged.")
    return 1 if issues else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Digital Ads & Paid Social Performance Skill Pipeline CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Show all pipeline stages, routed repos, and security tiers")
    p_plan = sub.add_parser("plan", help="Generate a tailored stage-by-stage plan")
    p_plan.add_argument("--project", required=True, help="Target project name")
    p_plan.add_argument("--type", choices=sorted(PROFILES.keys()), default="paid-social")
    p_fetch = sub.add_parser("fetch", help="Safely fetch verified SKILL.md files into .skills-cache/")
    p_fetch.add_argument("--stage", default="all")
    p_fetch.add_argument("--tier", choices=["A", "B", "C"], default="B")
    p_fetch.add_argument("--dry-run", action="store_true")
    sub.add_parser("audit", help="Run static security audit on cached skill markdown files")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return {"status": cmd_status, "plan": cmd_plan, "fetch": cmd_fetch, "audit": cmd_audit}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
