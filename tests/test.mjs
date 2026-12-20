import { readFileSync, existsSync } from "node:fs";
import { execSync } from "node:child_process";

let pass = 0, fail = 0;
const ok = (cond, name) => { cond ? pass++ : (fail++, console.error("FAIL:", name)); };
const read = (p) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

const html = read("index.html"), js = read("app.js"), css = read("style.css");

// Structure
for (const id of ["scope","command","templates","triage","report","learn","kaggle","n8n","rules"])
  ok(html.includes(`id="${id}"`), `section #${id}`);
ok(html.includes("Dipesh Karki"), "owner credit");
ok(html.includes("github.com/projectdiscovery/nuclei"), "nuclei credit link");
ok(html.includes("Authorized only") || html.includes("authorized"), "authorized-only messaging");
ok(!/admin@/i.test(html + js) && !/(?<!DB_)password\s*[:=]\s*["'][^"']+["']/i.test(js), "no admin email / password leak");

// Safety defaults in command builder
ok(js.includes("-exclude-tags dos,fuzz,intrusive,bruteforce"), "intrusive tags excluded");
ok(js.includes("-no-interactsh"), "OAST off option");
ok(js.includes("-host-backoff"), "host backoff");
ok(js.includes("-jsonl-export findings.jsonl"), "jsonl export");
ok(js.includes('basis === "none"'), "scope checker refuses no-permission");
ok(!js.includes("fetch("), "site makes no network calls (never scans)");

// Downloads exist and parse
for (const f of ["templates/missing-security-headers.yaml","templates/exposed-git-config.yaml",
  "templates/exposed-env-file.yaml","downloads/nuclei-safe-config.yaml",
  "downloads/sample-findings.jsonl","kaggle/analyze_findings.py",
  "kaggle/nuclei-findings-analysis.ipynb","n8n/nuclei-scheduled-rescan.json",
  "n8n/findings-intake-webhook.json","README.md","vercel.json"])
  ok(existsSync(new URL("../" + f, import.meta.url)), `file ${f}`);

const wf1 = JSON.parse(read("n8n/nuclei-scheduled-rescan.json"));
ok(wf1.nodes.some(n => n.name.includes("Scope gate")), "n8n scope gate node");
ok(wf1.nodes.some(n => n.type.includes("executeCommand")), "n8n nuclei execute node");
ok(!JSON.stringify(wf1).match(/api[_-]?key|password|token/i), "n8n workflow has no secrets");
const wf2 = JSON.parse(read("n8n/findings-intake-webhook.json"));
ok(wf2.nodes.some(n => n.type.includes("webhook")), "n8n webhook node");

const nb = JSON.parse(read("kaggle/nuclei-findings-analysis.ipynb"));
ok(nb.nbformat === 4 && nb.cells.length >= 6, "kaggle notebook valid");

const sample = read("downloads/sample-findings.jsonl").trim().split("\n").map(l => JSON.parse(l));
ok(sample.length === 6, "sample findings parse");

for (const t of ["missing-security-headers","exposed-git-config","exposed-env-file"]) {
  const y = read(`templates/${t}.yaml`);
  ok(y.includes(`id: ${t}`) && y.includes("matchers:") && y.includes("severity:"), `template ${t}`);
}
ok(read("downloads/nuclei-safe-config.yaml").includes("rate-limit: 30"), "safe config rate limit");

// Python analysis script actually runs on the sample
const out = execSync("python3 kaggle/analyze_findings.py downloads/sample-findings.jsonl",
  { cwd: new URL("..", import.meta.url).pathname }).toString();
ok(out.includes("Unique findings: 5"), "python dedupes 6 -> 5");
ok(out.includes("findings_ranked.csv"), "python writes csv");

// CSS sanity
ok(css.includes("@media (max-width:900px)"), "mobile responsive");
ok(css.includes("prefers-reduced-motion"), "reduced motion");

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
