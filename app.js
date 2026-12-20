"use strict";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

function download(name, text, type = "text/plain") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
async function copyText(text, btn) {
  try { await navigator.clipboard.writeText(text); }
  catch { const t = document.createElement("textarea"); t.value = text; document.body.appendChild(t); t.select(); document.execCommand("copy"); t.remove(); }
  if (btn) { const old = btn.textContent; btn.textContent = "Copied ✓"; setTimeout(() => btn.textContent = old, 1600); }
}

/* ---------- theme ---------- */
const savedTheme = localStorage.getItem("scopeguard-theme");
if (savedTheme) document.documentElement.dataset.theme = savedTheme;
$("themeBtn").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("scopeguard-theme", next);
  $("themeBtn").textContent = next === "dark" ? "Light" : "Dark";
});
if (document.documentElement.dataset.theme === "dark") $("themeBtn").textContent = "Light";

/* ---------- 1. scope checker ---------- */
let scopeResult = null;
function parseTargets(raw) {
  return raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(0, 50);
}
function targetProblem(t) {
  if (/\s/.test(t)) return "contains spaces";
  if (/[;|&$`\\]/.test(t)) return "contains shell characters — remove them";
  const host = t.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0];
  if (!host) return "empty host";
  if (host.startsWith("*.")) return "wildcard — only allowed if the program explicitly allows every subdomain";
  if (!/^[a-z0-9.-]+$/i.test(host)) return "host has invalid characters";
  if (host !== "localhost" && !host.includes(".")) return "host has no dot — is that a real in-scope host?";
  return null;
}
$("scopeForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const targets = parseTargets($("scopeTargets").value);
  const basis = $("scopeBasis").value;
  const ref = $("scopeRef").value.trim();
  const problems = [], warnings = [];
  if (!targets.length) problems.push("Add at least one target.");
  targets.forEach((t) => { const p = targetProblem(t); if (p) (p.startsWith("wildcard") ? warnings : problems).push(`“${t}”: ${p}.`); });
  if (!basis) problems.push("Choose why you are allowed to test this.");
  if (basis === "none") problems.push("No permission = no testing. Join a bug bounty program or get written permission first.");
  if ((basis === "bounty" || basis === "written") && ref.length < 4)
    problems.push("Add the program name / permission reference so your scope is documented.");
  if (!$("scopeRead").checked) problems.push("Confirm you read the full scope and out-of-scope list.");
  if (!$("scopeRate").checked) problems.push("Confirm you will respect rate limits and stop if the target slows.");
  if (!$("scopeData").checked) problems.push("Confirm the private-data rule: stop, do not download, report.");
  const box = $("scopeVerdict");
  if (problems.length) {
    scopeResult = null;
    box.className = "verdict bad";
    box.innerHTML = "<strong>✕ Not cleared to scan.</strong><ul>" + problems.map((p) => `<li>${esc(p)}</li>`).join("") + "</ul>";
  } else {
    scopeResult = { targets, basis, reference: ref, checkedAt: new Date().toISOString(),
      rules: { rateLimitRespected: true, privateDataStop: true, scopeRead: true } };
    box.className = "verdict ok";
    box.innerHTML = `<strong>✓ Scope documented for ${targets.length} target(s).</strong>` +
      (warnings.length ? "<ul>" + warnings.map((w) => `<li>⚠ ${esc(w)}</li>`).join("") + "</ul>" : "") +
      "<p>Download <code>targets.txt</code>, then build your command below. Re-check scope before every scan — programs change.</p>";
  }
  $("dlTargets").disabled = !scopeResult;
  $("dlScope").disabled = !scopeResult;
});
$("dlTargets").addEventListener("click", () => scopeResult && download("targets.txt", scopeResult.targets.join("\n") + "\n"));
$("dlScope").addEventListener("click", () => scopeResult && download("scope.json", JSON.stringify(scopeResult, null, 2), "application/json"));

/* ---------- 2. command builder ---------- */
function buildCommand() {
  const list = $("cmdList").value.trim() || "targets.txt";
  const sev = [...document.querySelectorAll("#cmdSeverity input:checked")].map((i) => i.value);
  const tags = $("cmdTags").value.trim().replace(/\s+/g, "");
  const rate = Math.min(150, Math.max(1, Number($("cmdRate").value) || 30));
  const conc = Math.min(50, Math.max(1, Number($("cmdConc").value) || 10));
  const bulk = Math.min(50, Math.max(1, Number($("cmdBulk").value) || 10));
  const timeout = Math.min(60, Math.max(3, Number($("cmdTimeout").value) || 10));
  const parts = ["nuclei", `-list ${list}`];
  if ($("cmdTemplate").value.trim()) parts.push(`-templates ${$("cmdTemplate").value.trim()}`);
  if (sev.length) parts.push(`-severity ${sev.join(",")}`);
  if (tags) parts.push(`-tags ${tags}`);
  if ($("cmdExclude").checked) parts.push("-exclude-tags dos,fuzz,intrusive,bruteforce");
  if ($("cmdNewOnly").checked) parts.push("-new-templates");
  parts.push(`-rate-limit ${rate}`, `-concurrency ${conc}`, `-bulk-size ${bulk}`,
    `-timeout ${timeout}`, "-retries 1");
  if ($("cmdBackoff").checked) parts.push("-host-backoff");
  if ($("cmdNoOast").checked) parts.push("-no-interactsh");
  parts.push("-jsonl-export findings.jsonl", "-markdown-export report-md", "-stats");
  $("cmdOut").textContent = parts.join(" \\\n  ");
  $("cmdNote").textContent = rate > 50
    ? "⚠ Rate limit above 50 req/sec is aggressive for bug bounty. Most programs expect slower — check the rules."
    : "Polite settings. Nuclei's default rate limit is 150 req/sec; you are running well below it. Good hunter behaviour.";
  return { list, sev, tags, rate, conc, bulk, timeout };
}
$("cmdForm").addEventListener("input", buildCommand);
buildCommand();
$("copyCmd").addEventListener("click", (e) => copyText($("cmdOut").textContent.replace(/ \\\n\s+/g, " "), e.target));
$("dlConfig").addEventListener("click", () => {
  const c = buildCommand();
  const yaml = [
    "# ScopeGuard Lab — safe Nuclei config (authorized targets only)",
    `rate-limit: ${c.rate}`,
    `concurrency: ${c.conc}`,
    `bulk-size: ${c.bulk}`,
    `timeout: ${c.timeout}`,
    "retries: 1",
    "exclude-tags: dos,fuzz,intrusive,bruteforce",
    "no-interactsh: true",
    "host-backoff: true",
    "jsonl-export: findings.jsonl",
    "markdown-export: report-md",
    "",
    "# Run: nuclei -config nuclei-config.yaml -list targets.txt",
    ""
  ].join("\n");
  download("nuclei-config.yaml", yaml);
});

/* ---------- 3. template studio ---------- */
const PRESETS = {
  headers: { id: "missing-security-headers", name: "Missing Security Headers", severity: "low", path: "/",
    words: "strict-transport-security, x-frame-options, x-content-type-options", logic: "negative",
    desc: "Checks whether the response is missing important security headers.",
    fix: "Add the missing security headers at the server or CDN level." },
  git: { id: "exposed-git-config", name: "Exposed .git/config", severity: "medium", path: "/.git/config",
    words: "[core], repositoryformatversion", logic: "positive",
    desc: "Checks whether the .git/config file is publicly readable, which can leak repository details.",
    fix: "Block access to .git paths at the web server and remove the .git folder from the web root." },
  env: { id: "exposed-env-file", name: "Exposed .env File", severity: "high", path: "/.env",
    words: "APP_KEY=, DB_PASSWORD=", logic: "positive",
    desc: "Checks whether a .env file with application secrets is publicly readable. Detection only: do not download or use any secret you see; report immediately.",
    fix: "Remove .env from the web root, block dotfile access, and rotate every exposed secret." }
};
function yamlQuote(s) { return '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"'; }
function buildTemplate() {
  const id = ($("tplId").value.trim().toLowerCase().replace(/[^a-z0-9-]/g, "-") || "my-template");
  const words = $("tplWords").value.split(",").map((w) => w.trim()).filter(Boolean);
  const negative = $("tplLogic").value === "negative";
  const lines = [
    `id: ${id}`,
    "",
    "info:",
    `  name: ${yamlQuote($("tplName").value.trim() || id)}`,
    `  author: ${$("tplAuthor").value.trim() || "anonymous"}`,
    `  severity: ${$("tplSeverity").value}`,
    `  description: ${yamlQuote($("tplDesc").value.trim())}`,
    `  remediation: ${yamlQuote($("tplFix").value.trim())}`,
    "  tags: exposure,misconfig,scopeguard",
    "",
    "http:",
    "  - method: GET",
    "    path:",
    `      - "{{BaseURL}}${$("tplPath").value.trim() || "/"}"`,
    "",
    "    matchers-condition: and",
    "    matchers:",
    "      - type: status",
    "        status:",
    "          - 200"
  ];
  if (words.length) {
    lines.push("      - type: word",
      "        part: " + (negative ? "header" : "body"),
      "        words:");
    words.forEach((w) => lines.push(`          - ${yamlQuote(w)}`));
    lines.push("        condition: " + (negative ? "and" : "or"));
    if (negative) lines.push("        negative: true");
  }
  lines.push("", "# Authorized targets only. Validate: nuclei -validate -t " + id + ".yaml", "");
  $("tplOut").textContent = lines.join("\n");
  return id;
}
$("tplPreset").addEventListener("change", () => {
  const p = PRESETS[$("tplPreset").value];
  if (!p) return;
  $("tplId").value = p.id; $("tplName").value = p.name; $("tplSeverity").value = p.severity;
  $("tplPath").value = p.path; $("tplWords").value = p.words; $("tplLogic").value = p.logic;
  $("tplDesc").value = p.desc; $("tplFix").value = p.fix;
  buildTemplate();
});
$("tplForm").addEventListener("input", buildTemplate);
$("tplPreset").dispatchEvent(new Event("change"));
$("copyTpl").addEventListener("click", (e) => copyText($("tplOut").textContent, e.target));
$("dlTpl").addEventListener("click", () => download(buildTemplate() + ".yaml", $("tplOut").textContent));

/* ---------- 4. findings triage ---------- */
const SEV_WEIGHT = { critical: 100, high: 70, medium: 40, low: 15, info: 5, unknown: 10 };
let triageRows = [];
const SAMPLE = [
  { "template-id": "exposed-env-file", info: { name: "Exposed .env File", severity: "high" }, host: "https://app.example.com", "matched-at": "https://app.example.com/.env" },
  { "template-id": "exposed-env-file", info: { name: "Exposed .env File", severity: "high" }, host: "https://app.example.com", "matched-at": "https://app.example.com/.env" },
  { "template-id": "missing-security-headers", info: { name: "Missing Security Headers", severity: "low" }, host: "https://app.example.com", "matched-at": "https://app.example.com/" },
  { "template-id": "tls-version", info: { name: "TLS Version Detection", severity: "info" }, host: "https://api.example.com", "matched-at": "https://api.example.com" },
  { "template-id": "cve-2021-example", info: { name: "Example CVE Check", severity: "critical" }, host: "https://api.example.com", "matched-at": "https://api.example.com/login" },
  { "template-id": "exposed-git-config", info: { name: "Exposed .git/config", severity: "medium" }, host: "https://www.example.com", "matched-at": "https://www.example.com/.git/config" }
].map((o) => JSON.stringify(o)).join("\n");

function priorityScore(r) {
  let s = SEV_WEIGHT[r.severity] ?? 10;
  const at = (r.matchedAt || "").toLowerCase();
  if (/\.env|config|backup|\.git|admin|login/.test(at)) s += 10;
  return Math.min(110, s);
}
function analyseTriage() {
  const raw = $("triageInput").value.trim();
  const seen = new Set(); const rows = []; let bad = 0, dupes = 0;
  raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).forEach((line) => {
    let o; try { o = JSON.parse(line); } catch { bad++; return; }
    const r = {
      template: o["template-id"] || o.templateID || "unknown",
      name: o.info?.name || o["template-id"] || "Unnamed finding",
      severity: String(o.info?.severity || "unknown").toLowerCase(),
      host: o.host || o["matched-at"] || "",
      matchedAt: o["matched-at"] || o.matchedAt || o.host || ""
    };
    const key = r.template + "|" + r.matchedAt;
    if (seen.has(key)) { dupes++; return; }
    seen.add(key); r.score = priorityScore(r); rows.push(r);
  });
  rows.sort((a, b) => b.score - a.score);
  triageRows = rows;
  const counts = {};
  rows.forEach((r) => counts[r.severity] = (counts[r.severity] || 0) + 1);
  const hosts = new Set(rows.map((r) => r.host)).size;
  $("triageStats").innerHTML =
    `<div class="stat"><b>${rows.length}</b>unique findings</div>` +
    ["critical", "high", "medium", "low", "info"].filter((s) => counts[s])
      .map((s) => `<div class="stat"><b class="sev-${s}">${counts[s]}</b>${s}</div>`).join("") +
    `<div class="stat"><b>${hosts}</b>hosts</div>` +
    (dupes ? `<div class="stat"><b>${dupes}</b>duplicates removed</div>` : "") +
    (bad ? `<div class="stat"><b>${bad}</b>unreadable lines</div>` : "");
  $("triageTable").querySelector("tbody").innerHTML = rows.length
    ? rows.map((r) => `<tr><td><strong>${r.score}</strong></td>
        <td><span class="pill sev-${esc(r.severity)}">${esc(r.severity)}</span></td>
        <td>${esc(r.name)}</td><td>${esc(r.host)}</td><td>${esc(r.matchedAt)}</td><td><code>${esc(r.template)}</code></td></tr>`).join("")
    : `<tr><td colspan="6" class="muted">No valid findings found. Check the JSONL format, or load the sample.</td></tr>`;
  $("triageCsv").disabled = !rows.length;
  $("triageMd").disabled = !rows.length;
}
$("triageRun").addEventListener("click", analyseTriage);
$("triageSample").addEventListener("click", () => { $("triageInput").value = SAMPLE; analyseTriage(); });
$("triageFile").addEventListener("change", async (e) => {
  const f = e.target.files[0]; if (!f) return;
  $("triageInput").value = await f.text(); analyseTriage();
});
$("triageCsv").addEventListener("click", () => {
  const csv = "priority,severity,finding,host,matched_at,template\n" + triageRows.map((r) =>
    [r.score, r.severity, r.name, r.host, r.matchedAt, r.template]
      .map((v) => '"' + String(v).replace(/"/g, '""') + '"').join(",")).join("\n");
  download("findings-triaged.csv", csv, "text/csv");
});
$("triageMd").addEventListener("click", () => {
  const md = "# Nuclei findings — triage\n\n| Priority | Severity | Finding | Host | Matched at | Template |\n|---|---|---|---|---|---|\n" +
    triageRows.map((r) => `| ${r.score} | ${r.severity} | ${r.name} | ${r.host} | ${r.matchedAt} | ${r.template} |`).join("\n") +
    "\n\nVerify every finding by hand before reporting. Generated with ScopeGuard Lab.\n";
  download("findings-triaged.md", md, "text/markdown");
});

/* ---------- 5. report builder ---------- */
function buildReport() {
  const steps = $("repSteps").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
    .map((s, i) => (/^\d+[.)]/.test(s) ? s : `${i + 1}. ${s}`)).join("\n");
  const md = [
    `# ${$("repTitle").value.trim() || "Vulnerability title"}`,
    "",
    `**Severity:** ${$("repSeverity").value}`,
    `**Asset:** ${$("repAsset").value.trim() || "https://…"}`,
    `**Date:** ${new Date().toISOString().slice(0, 10)}`,
    "",
    "## Summary",
    $("repSummary").value.trim() || "What is wrong, in 2–3 sentences.",
    "",
    "## Steps to reproduce",
    steps || "1. …",
    "",
    "## Proof",
    $("repProof").value.trim() || "Request/response or screenshot notes (secrets redacted).",
    "",
    "## Impact",
    $("repImpact").value.trim() || "What an attacker can really do, based on what you proved.",
    "",
    "## Suggested fix",
    $("repFix").value.trim() || "How the owner can fix it.",
    "",
    "---",
    "Tested only within the published program scope. No private data was accessed or retained.",
    ""
  ].join("\n");
  $("repOut").textContent = md;
  return md;
}
$("repForm").addEventListener("input", buildReport);
buildReport();
$("copyRep").addEventListener("click", (e) => copyText(buildReport(), e.target));
$("dlRep").addEventListener("click", () => download("bug-bounty-report.md", buildReport(), "text/markdown"));

/* ---------- 6. learn roadmap ---------- */
const LESSONS = [
  ["Install Nuclei and templates", "Install Go, then Nuclei, then download the community templates. Verify the version.", "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest\nnuclei -version\nnuclei -update-templates"],
  ["Understand scope and rules", "Read one real program page end to end. Write the in-scope and out-of-scope lists in your own words.", ""],
  ["First scan on your own lab", "Run Nuclei against a practice target you own. Start with info/low severity and a slow rate limit.", "nuclei -u http://localhost:3000 -severity info,low -rate-limit 20"],
  ["Filter like a hunter", "Use severity, tags and exclude-tags so you only run checks that fit the program rules.", "nuclei -list targets.txt -severity critical,high,medium -exclude-tags dos,fuzz,intrusive"],
  ["Read a community template", "Open one CVE template YAML. Find the request, the matchers, and what proves the finding.", ""],
  ["Write your first template", "Use the Template Studio above. Validate it, then test it on your lab target.", "nuclei -validate -t my-template.yaml"],
  ["Triage JSONL findings", "Export JSONL, dedupe, sort by severity, and verify each finding by hand before believing it.", "nuclei -list targets.txt -jsonl-export findings.jsonl"],
  ["Write a paid-quality report", "Use the Report Builder. Clear title, exact steps, real impact, honest severity.", ""],
  ["Analyse findings on Kaggle", "Run the Kaggle notebook on your findings.jsonl: charts, host ranking, priority list.", ""],
  ["Automate re-scans with n8n", "Import the n8n workflow, set the scope gate, and alert only on new high/critical findings.", ""]
];
const doneSet = new Set(JSON.parse(localStorage.getItem("scopeguard-learn") || "[]"));
function renderLearn() {
  $("learnList").innerHTML = LESSONS.map(([title, body, code], i) => `
    <li class="${doneSet.has(i) ? "done" : ""}">
      <label><input type="checkbox" data-lesson="${i}" ${doneSet.has(i) ? "checked" : ""}><span>${esc(title)}</span></label>
      <p>${esc(body)}</p>${code ? `<pre class="code">${esc(code)}</pre>` : ""}
    </li>`).join("");
  const pct = Math.round((doneSet.size / LESSONS.length) * 100);
  $("learnBar").style.width = pct + "%";
  $("learnText").textContent = `${doneSet.size} of ${LESSONS.length} lessons done (${pct}%).` +
    (pct === 100 ? " Roadmap complete — now hunt responsibly and keep learning." : "");
  document.querySelectorAll("[data-lesson]").forEach((cb) => cb.addEventListener("change", () => {
    const i = Number(cb.dataset.lesson);
    cb.checked ? doneSet.add(i) : doneSet.delete(i);
    localStorage.setItem("scopeguard-learn", JSON.stringify([...doneSet]));
    renderLearn();
  }));
}
renderLearn();
