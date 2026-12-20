# ScopeGuard Lab — Ethical Hacking & Bug Bounty with Nuclei

A free, authorized-only lab for ethical hackers and bug bounty hunters, built around
[ProjectDiscovery Nuclei](https://github.com/projectdiscovery/nuclei) (MIT licensed).

**Golden rule:** test only your own systems, systems with written permission, official
bug bounty program scope, or CTF/practice labs. No permission = no testing.

## What is inside

| Section | What it does |
|---|---|
| Scope checker | Documents permission basis + targets; refuses to proceed without authorization |
| Command builder | Builds a polite Nuclei command (low rate limit, host back-off, intrusive tags excluded) |
| Template studio | Generates detection-only YAML templates + 3 ready-made examples in `templates/` |
| Findings triage | Parses Nuclei JSONL in the browser: dedupe, severity stats, priority sort, CSV/Markdown export |
| Report builder | Clean Markdown bug bounty report |
| Learn | 10-lesson Nuclei roadmap with progress saved locally |
| Kaggle | Notebook + Python script to analyse `findings.jsonl` (charts, host ranking) |
| n8n | Importable workflows: scheduled re-scan with scope gate + findings intake webhook |

## Honest architecture

- **This website never scans anything.** Nuclei's own documentation warns that running
  it as a service poses security risks. The site builds commands/configs; scans run on
  your machine or VPS, under your identity and your scope.
- **Kaggle analyses results, it does not scan.** Scanning from Kaggle would abuse their
  platform and hide your identity from the program.
- **n8n runs on your own VPS** (self-hosted) with your own alert credentials. No
  credentials are included in the workflow files.

## Quick start

```bash
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates
# Use the Scope checker on the site → targets.txt
nuclei -config downloads/nuclei-safe-config.yaml -list targets.txt
python kaggle/analyze_findings.py findings.jsonl
```

## Files

- `index.html`, `style.css`, `app.js` — the static site (no build step, no tracking)
- `templates/` — detection-only example templates
- `downloads/` — safe Nuclei config + sample findings
- `kaggle/` — analysis notebook + script
- `n8n/` — automation workflows (import into self-hosted n8n)
- `tests/test.mjs` — `node tests/test.mjs`

Built by **Dipesh Karki, Nepal**. Independent learning tool — not affiliated with ProjectDiscovery.
