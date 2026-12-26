"use strict";

const $ = (selector) => document.querySelector(selector);
const diffInput = $("#diff-input");
const diffFile = $("#diff-file");
const auditButton = $("#audit-button");
const githubPrForm = $("#github-pr-form");
const githubPrUrl = $("#github-pr-url");
const githubPrButton = $("#github-pr-button");
const clearButton = $("#clear-button");
const auditStatus = $("#audit-status");
const findingsList = $("#findings-list");
const riskFilter = $("#risk-filter");
const toast = $("#toast");
const themeToggle = $("#theme-toggle");
const themeStorageKey = "diffguard-theme";

function applyTheme(theme) {
  const normalizedTheme = theme === "light" ? "light" : "dark";
  const targetTheme = normalizedTheme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = normalizedTheme;
  themeToggle.querySelector("#theme-label").textContent = `${normalizedTheme[0].toUpperCase()}${normalizedTheme.slice(1)} theme`;
  themeToggle.setAttribute("aria-label", `Switch to ${targetTheme} theme`);
  themeToggle.title = `Switch to ${targetTheme} theme`;
  themeToggle.setAttribute("aria-pressed", String(normalizedTheme === "light"));
  $("#theme-color").content = getComputedStyle(document.documentElement).getPropertyValue("--bg").trim();
}

let initialTheme = "dark";
try {
  const storedTheme = localStorage.getItem(themeStorageKey);
  if (storedTheme === "light" || storedTheme === "dark") initialTheme = storedTheme;
} catch {
  // Keep the default theme when browser storage is unavailable.
}
applyTheme(initialTheme);

themeToggle.addEventListener("click", () => {
  const nextTheme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(nextTheme);
  try {
    localStorage.setItem(themeStorageKey, nextTheme);
  } catch {
    // The theme still changes for this page when browser storage is unavailable.
  }
});

const presets = {
  sql: `diff --git a/migrations/001.sql b/migrations/001.sql
--- a/migrations/001.sql
+++ b/migrations/001.sql
@@ -1 +1 @@
-SELECT 1;
+DROP TABLE customers;`,
  secret: `diff --git a/app/settings.py b/app/settings.py
--- a/app/settings.py
+++ b/app/settings.py
@@ -1 +1 @@
-API_KEY = load_api_key()
+API_KEY = "synthetic-example-token-value-123"`,
  auth: `diff --git a/app/config.py b/app/config.py
--- a/app/config.py
+++ b/app/config.py
@@ -1 +1,2 @@
-allow_origins = ["https://app.example.com"]
+allow_origins = ["*"]
+allow_anonymous = True`,
  safe: `diff --git a/app/utils.py b/app/utils.py
--- a/app/utils.py
+++ b/app/utils.py
@@ -1 +1 @@
-return value
+return value.strip()`,
};

let latestFindings = [];
let toastTimer;

function setStatus(message, kind = "") {
  auditStatus.textContent = message;
  auditStatus.className = `audit-status${kind ? ` is-${kind}` : ""}`;
}

function setLoading(loading, activeAction = "diff") {
  auditButton.disabled = loading;
  githubPrButton.disabled = loading;
  clearButton.disabled = loading;
  auditButton.querySelector(".button-label").textContent = loading ? "Auditing…" : "Audit diff";
  githubPrButton.querySelector(".button-label").textContent = loading && activeAction === "github"
    ? "Fetching…"
    : "Fetch & Audit";
  auditButton.setAttribute("aria-busy", String(loading));
  githubPrButton.setAttribute("aria-busy", String(loading && activeAction === "github"));
}

function updateDiffMeta() {
  const text = diffInput.value;
  if (!text) {
    $("#diff-meta").textContent = "Paste a unified diff to begin";
    return;
  }
  const lineCount = text.split(/\r\n|\r|\n/).length;
  $("#diff-meta").textContent = `${lineCount} line${lineCount === 1 ? "" : "s"} · ${new Blob([text]).size.toLocaleString()} bytes`;
}

function clearFindings(message = "Run an audit to see findings and evidence.") {
  latestFindings = [];
  $("#finding-count").textContent = "0";
  riskFilter.value = "ALL";
  riskFilter.disabled = true;
  findingsList.replaceChildren();
  const empty = document.createElement("div");
  empty.className = "empty-state";
  const mark = document.createElement("span");
  mark.className = "empty-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = "∅";
  const title = document.createElement("strong");
  title.textContent = "No findings to display";
  const description = document.createElement("span");
  description.textContent = message;
  empty.append(mark, title, description);
  findingsList.append(empty);
}

function setRisk(risk) {
  const riskValue = $("#risk-value");
  riskValue.textContent = risk || "—";
  riskValue.className = `risk-badge risk-${String(risk || "neutral").toLowerCase()}`;
}

function showEmptyAudit() {
  $("#result-state").textContent = "AWAITING DIFF";
  setRisk(null);
  $("#breaking-value").textContent = "—";
  $("#rules-value").textContent = "—";
  $("#latency-value").innerHTML = "—<small> ms</small>";
  clearFindings();
}

function textElement(tag, className, content) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.textContent = content;
  return element;
}

function renderFindings(findings) {
  latestFindings = Array.isArray(findings) ? findings : [];
  $("#finding-count").textContent = String(latestFindings.length);
  riskFilter.disabled = latestFindings.length === 0;
  applyFindingFilter();
}

function applyFindingFilter() {
  const selectedRisk = riskFilter.value;
  const filtered = latestFindings.filter(
    (finding) => selectedRisk === "ALL" || finding.risk_level === selectedRisk,
  );
  findingsList.replaceChildren();

  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    const title = document.createElement("strong");
    title.textContent = latestFindings.length ? "No findings match this filter" : "No findings detected";
    const description = document.createElement("span");
    description.textContent = latestFindings.length
      ? "Choose another risk level to view findings."
      : "The deterministic rules found no issues in this diff.";
    empty.append(title, description);
    findingsList.append(empty);
    return;
  }

  for (const finding of filtered) {
    const card = document.createElement("article");
    card.className = "finding-card";
    card.style.setProperty("--finding-color", riskColor(finding.risk_level));
    const top = document.createElement("div");
    top.className = "finding-top";
    const identity = document.createElement("div");
    identity.append(textElement("span", "rule-id", finding.rule_id));
    const location = document.createElement("div");
    location.className = "finding-location";
    const locationFile = textElement("span", "", finding.file_path);
    location.append(locationFile);
    if (finding.line_number !== null && finding.line_number !== undefined) {
      location.append(document.createTextNode(`:${finding.line_number}`));
    }
    identity.append(location);
    const badge = textElement(
      "span",
      `risk-badge risk-${String(finding.risk_level || "neutral").toLowerCase()}`,
      finding.risk_level || "UNKNOWN",
    );
    const copyButton = textElement("button", "copy-button", "Copy");
    copyButton.type = "button";
    copyButton.setAttribute("aria-label", `Copy evidence for ${finding.rule_id}`);
    copyButton.addEventListener("click", () => copyEvidence(finding));
    const tools = document.createElement("div");
    tools.style.display = "flex";
    tools.style.alignItems = "center";
    tools.style.gap = "6px";
    tools.append(badge, copyButton);
    top.append(identity, tools);
    card.append(top, textElement("p", "", finding.message || ""));
    card.append(textElement("pre", "evidence-block", finding.evidence || "No evidence provided."));
    if (finding.suggested_fix) {
      const fix = document.createElement("div");
      fix.className = "suggested-fix";
      fix.append(textElement("strong", "", "Suggested fix: "));
      fix.append(document.createTextNode(finding.suggested_fix));
      card.append(fix);
    }
    findingsList.append(card);
  }
}

function riskColor(risk) {
  return {
    CRITICAL: "var(--risk-critical-text)",
    HIGH: "var(--risk-high-text)",
    MEDIUM: "var(--risk-medium-text)",
    LOW: "var(--risk-low-text)",
  }[risk] || "var(--line-strong)";
}

async function copyEvidence(finding) {
  const text = [
    `${finding.rule_id} · ${finding.file_path}${finding.line_number ? `:${finding.line_number}` : ""}`,
    finding.message,
    `Evidence: ${finding.evidence || ""}`,
    finding.suggested_fix ? `Suggested fix: ${finding.suggested_fix}` : "",
  ].filter(Boolean).join("\n");
  try {
    await navigator.clipboard.writeText(text);
    showToast("Finding copied to clipboard.");
  } catch {
    const temporary = document.createElement("textarea");
    temporary.value = text;
    temporary.setAttribute("readonly", "");
    temporary.style.position = "fixed";
    temporary.style.opacity = "0";
    document.body.append(temporary);
    temporary.select();
    const copied = document.execCommand("copy");
    temporary.remove();
    showToast(copied ? "Finding copied to clipboard." : "Could not access the clipboard.");
  }
}

function showToast(message) {
  toast.textContent = message;
  toast.classList.add("is-visible");
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.classList.remove("is-visible"), 2200);
}

function renderAudit(result) {
  $("#result-state").textContent = "AUDIT COMPLETE";
  setRisk(result.risk_level);
  const breaking = $("#breaking-value");
  breaking.textContent = result.breaking_change_detected ? "Detected" : "None";
  breaking.style.color = result.breaking_change_detected ? "var(--orange)" : "var(--green)";
  $("#rules-value").textContent = String(result.rules_triggered);
  $("#latency-value").textContent = Number(result.latency_ms).toFixed(2);
  const unit = document.createElement("small");
  unit.textContent = " ms";
  $("#latency-value").append(unit);
  renderFindings(result.findings);
}

function renderError(error) {
  $("#result-state").textContent = "AUDIT FAILED";
  setRisk(null);
  $("#breaking-value").textContent = "—";
  $("#rules-value").textContent = "—";
  $("#latency-value").innerHTML = "—<small> ms</small>";
  clearFindings("Fix the input or server issue, then try again.");
  setStatus(error, "error");
}

async function auditDiff() {
  const diffText = diffInput.value;
  if (!diffText.trim()) {
    setStatus("Add a unified diff or choose a sample before auditing.", "error");
    diffInput.focus();
    return;
  }

  setLoading(true);
  setStatus("Parsing diff and running deterministic rules…");
  $("#result-state").textContent = "ANALYZING";
  try {
    const response = await fetch("/api/v1/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ diff_text: diffText, use_llm: $("#use-llm").checked }),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = typeof payload.detail === "string" ? payload.detail : `Request failed (${response.status}).`;
      throw new Error(detail);
    }
    renderAudit(payload);
    setStatus("Audit complete. Findings are based on the submitted diff.", "success");
  } catch (error) {
    const message = error instanceof TypeError
      ? "Could not reach DiffGuard. Check that the API server is running."
      : error.message || "The audit failed unexpectedly.";
    renderError(message);
  } finally {
    setLoading(false);
  }
}

async function auditGithubPR(event) {
  event.preventDefault();
  const prUrl = githubPrUrl.value.trim();
  if (!prUrl) {
    setStatus("Enter a GitHub pull request URL to fetch its diff.", "error");
    githubPrUrl.focus();
    return;
  }

  setLoading(true, "github");
  setStatus("Fetching the pull-request diff from GitHub…");
  $("#result-state").textContent = "FETCHING PR";
  try {
    const response = await fetch("/api/v1/audit/github-pr", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pr_url: prUrl, use_llm: $("#use-llm").checked }),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = typeof payload.detail === "string"
        ? payload.detail
        : `GitHub PR audit failed (${response.status}).`;
      throw new Error(detail);
    }
    renderAudit(payload);
    setStatus(`Fetched and audited ${prUrl}.`, "success");
  } catch (error) {
    const message = error instanceof TypeError
      ? "Could not reach DiffGuard. Check that the API server is running."
      : error.message || "The GitHub PR audit failed unexpectedly.";
    renderError(message);
  } finally {
    setLoading(false);
  }
}

async function loadBenchmarkSummary() {
  const container = $("#benchmark-content");
  try {
    const response = await fetch("/api/v1/benchmarks");
    if (!response.ok) throw new Error("Benchmark summary is not available yet.");
    const summary = await response.json();
    const metrics = summary.metrics || {};
    const definitions = [
      ["Precision", metrics.precision, (value) => Number(value).toFixed(4)],
      ["Recall", metrics.recall, (value) => Number(value).toFixed(4)],
      ["False positives", metrics.false_positives, (value) => String(value)],
      ["p50 latency", metrics.p50_latency_ms, (value) => `${Number(value).toFixed(3)} ms`],
      ["p95 latency", metrics.p95_latency_ms, (value) => `${Number(value).toFixed(3)} ms`],
    ];
    container.replaceChildren();
    for (const [label, value, format] of definitions) {
      const metric = document.createElement("div");
      metric.className = "benchmark-metric";
      metric.append(textElement("span", "", label));
      metric.append(textElement("strong", "", value === undefined || value === null ? "—" : format(value)));
      container.append(metric);
    }
  } catch {
    container.replaceChildren();
    const unavailable = textElement("div", "benchmark-empty", "Benchmark summary unavailable. Run the benchmark suite to generate results.");
    container.append(unavailable);
  }
}

document.querySelectorAll("[data-preset]").forEach((button) => {
  button.addEventListener("click", () => {
    diffInput.value = presets[button.dataset.preset] || "";
    document.querySelectorAll("[data-preset]").forEach((presetButton) => {
      presetButton.setAttribute("aria-pressed", String(presetButton === button));
    });
    updateDiffMeta();
    setStatus("");
    showEmptyAudit();
  });
});

diffInput.addEventListener("input", () => {
  document.querySelectorAll("[data-preset]").forEach((button) => button.setAttribute("aria-pressed", "false"));
  updateDiffMeta();
});

diffFile.addEventListener("change", async () => {
  const file = diffFile.files && diffFile.files[0];
  if (!file) return;
  if (!/\.(diff|patch)$/i.test(file.name)) {
    setStatus("Choose a .diff or .patch file.", "error");
    diffFile.value = "";
    return;
  }
  try {
    diffInput.value = await file.text();
    updateDiffMeta();
    setStatus(`Loaded ${file.name}.`, "success");
    showEmptyAudit();
  } catch {
    setStatus("Could not read the selected patch file.", "error");
  } finally {
    diffFile.value = "";
  }
});

auditButton.addEventListener("click", auditDiff);
githubPrForm.addEventListener("submit", auditGithubPR);
clearButton.addEventListener("click", () => {
  diffInput.value = "";
  diffFile.value = "";
  githubPrUrl.value = "";
  document.querySelectorAll("[data-preset]").forEach((button) => button.setAttribute("aria-pressed", "false"));
  updateDiffMeta();
  setStatus("");
  showEmptyAudit();
  diffInput.focus();
});
riskFilter.addEventListener("change", applyFindingFilter);
diffInput.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") auditDiff();
});

showEmptyAudit();
updateDiffMeta();
loadBenchmarkSummary();
