#!/usr/bin/env python3
"""ScopeGuard Power — Kaggle findings analysis (analysis only, never scanning).
Usage: python analyze_findings.py findings.jsonl
Outputs: findings_ranked.csv, host_risk.csv, summary printed.
"""
import csv, json, sys
from collections import Counter, defaultdict
from pathlib import Path

WEIGHT = {"critical": 100, "high": 75, "medium": 50, "low": 25, "info": 5, "unknown": 10}

def load(path):
    rows, bad = [], 0
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            continue
        info = o.get("info") or {}
        severity = str(info.get("severity") or o.get("severity") or "unknown").lower()
        matched = o.get("matched-at") or o.get("matched_at") or o.get("url") or o.get("host") or ""
        rows.append({
            "template_id": o.get("template-id") or o.get("template_id") or "unknown",
            "name": info.get("name") or o.get("name") or "Finding",
            "severity": severity,
            "host": o.get("host") or matched,
            "matched_at": matched,
            "score": WEIGHT.get(severity, 10) + (8 if any(x in matched for x in (".env", ".git", "admin", "login", "api")) else 0),
        })
    return rows, bad

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "findings.jsonl"
    rows, bad = load(path)
    deduped = {(r["template_id"], r["matched_at"]): r for r in rows}
    ranked = sorted(deduped.values(), key=lambda r: -r["score"])
    with open("findings_ranked.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["severity", "score", "name", "host", "matched_at", "template_id"])
        w.writeheader(); w.writerows(ranked)
    hosts = defaultdict(lambda: {"host": "", "open": 0, "critical": 0, "high": 0, "max_score": 0})
    for r in ranked:
        h = hosts[r["host"]]; h["host"] = r["host"]; h["open"] += 1
        h["max_score"] = max(h["max_score"], r["score"])
        if r["severity"] in ("critical", "high"):
            h[r["severity"]] += 1
    with open("host_risk.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["host", "open", "critical", "high", "max_score"])
        w.writeheader(); w.writerows(sorted(hosts.values(), key=lambda x: -x["max_score"]))
    print("Severity:", dict(Counter(r["severity"] for r in ranked)))
    print(f"Rows in: {len(rows)} | deduped: {len(ranked)} | bad lines: {bad} | hosts: {len(hosts)}")
    print("Top templates:", Counter(r["template_id"] for r in ranked).most_common(10))
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        counts = Counter(r["severity"] for r in ranked)
        order = [s for s in ("critical", "high", "medium", "low", "info") if counts[s]]
        plt.figure(figsize=(7, 4)); plt.bar(order, [counts[s] for s in order])
        plt.title("Findings by severity"); plt.tight_layout(); plt.savefig("severity_chart.png", dpi=150)
        print("Chart: severity_chart.png")
    except Exception as e:
        print("Chart skipped:", e)

if __name__ == "__main__":
    main()
