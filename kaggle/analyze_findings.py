#!/usr/bin/env python3
"""Analyse Nuclei findings (JSONL) — ScopeGuard Lab.

Scanning runs on YOUR machine/VPS inside an authorized scope.
This script only analyses the results file. It never scans anything.

Usage:
    python analyze_findings.py findings.jsonl
Output:
    findings_ranked.csv + summary in the terminal.
"""
import csv
import json
import sys
from collections import Counter

SEV_WEIGHT = {"critical": 100, "high": 70, "medium": 40, "low": 15, "info": 5, "unknown": 10}


def load(path):
    rows, seen, dupes, bad = [], set(), 0, 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            r = {
                "template": o.get("template-id", "unknown"),
                "name": (o.get("info") or {}).get("name", o.get("template-id", "Unnamed")),
                "severity": str((o.get("info") or {}).get("severity", "unknown")).lower(),
                "host": o.get("host", o.get("matched-at", "")),
                "matched_at": o.get("matched-at", o.get("host", "")),
            }
            key = (r["template"], r["matched_at"])
            if key in seen:
                dupes += 1
                continue
            seen.add(key)
            score = SEV_WEIGHT.get(r["severity"], 10)
            if any(k in r["matched_at"].lower() for k in (".env", "config", "backup", ".git", "admin", "login")):
                score += 10
            r["priority"] = min(110, score)
            rows.append(r)
    rows.sort(key=lambda r: -r["priority"])
    return rows, dupes, bad


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "findings.jsonl"
    rows, dupes, bad = load(path)
    print(f"Unique findings: {len(rows)}  (duplicates removed: {dupes}, unreadable lines: {bad})")
    print("By severity:", dict(Counter(r["severity"] for r in rows)))
    print("Host risk ranking:")
    host_score = Counter()
    for r in rows:
        host_score[r["host"]] += r["priority"]
    for host, score in host_score.most_common():
        print(f"  {score:>4}  {host}")
    print("Most frequent templates:", Counter(r["template"] for r in rows).most_common(5))
    with open("findings_ranked.csv", "w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, fieldnames=["priority", "severity", "name", "host", "matched_at", "template"])
        wr.writeheader()
        wr.writerows(rows)
    print("Wrote findings_ranked.csv — verify every finding by hand before reporting.")


if __name__ == "__main__":
    main()
