let currentFilter = "";
let metricsCache = null;
let lastScanResult = null;

// ==================== THEME ====================
function initTheme() {
  const saved = localStorage.getItem("theme") || "light";
  document.documentElement.setAttribute("data-theme", saved);
  updateThemeIcons(saved);
}

function toggleTheme() {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const next = current === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("theme", next);
  updateThemeIcons(next);
}

function updateThemeIcons(theme) {
  document.getElementById("themeIconSun").classList.toggle("hidden", theme === "dark");
  document.getElementById("themeIconMoon").classList.toggle("hidden", theme !== "dark");
}

// ==================== TABS ====================
function switchTab(tabName) {
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });

  if (tabName === "history") loadHistory();
  if (tabName === "modellab") loadModelLab();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

// ==================== TOAST ====================
let toastTimer = null;
function showToast(message) {
  const toast = document.getElementById("toast");
  toast.textContent = message;
  toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.add("hidden"), 2600);
}

// ==================== ESCAPE HTML ====================
function esc(text) {
  const div = document.createElement("div");
  div.textContent = String(text ?? "");
  return div.innerHTML;
}

// ==================== SCANNER ====================
const urlInput = document.getElementById("urlInput");
const clearInputBtn = document.getElementById("clearInputBtn");

urlInput.addEventListener("input", () => {
  clearInputBtn.classList.toggle("hidden", !urlInput.value);
  hideError();
});

function clearUrlInput() {
  urlInput.value = "";
  clearInputBtn.classList.add("hidden");
  hideError();
  urlInput.focus();
}

async function pasteFromClipboard() {
  try {
    const text = await navigator.clipboard.readText();
    if (text) {
      urlInput.value = text.trim();
      clearInputBtn.classList.remove("hidden");
      hideError();
      urlInput.focus();
    }
  } catch {
    showToast("Clipboard access denied — press Ctrl+V to paste.");
  }
}

function fillAndScan(url) {
  urlInput.value = url;
  clearInputBtn.classList.remove("hidden");
  analyzeUrl();
}

function showError(msg) {
  const el = document.getElementById("inputError");
  el.textContent = msg;
  el.classList.remove("hidden");
}

function hideError() {
  document.getElementById("inputError").classList.add("hidden");
}

function setLoading(loading) {
  const btn = document.getElementById("scanBtn");
  btn.disabled = loading;
  document.getElementById("scanBtnText").textContent = loading ? "Scanning..." : "Analyze URL";
  document.getElementById("scanSpinner").classList.toggle("hidden", !loading);
}

async function analyzeUrl() {
  const url = urlInput.value.trim();
  hideError();

  if (!url) {
    showError("Invalid URL: Please enter a URL to analyze.");
    return;
  }

  setLoading(true);
  try {
    const resp = await fetch("/api/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await resp.json();

    if (!resp.ok) {
      showError(data.error || "Unable to analyze this URL.");
      return;
    }

    lastScanResult = data;
    renderResult(data);
    loadStats();
  } catch (err) {
    showError("Connection failed. Make sure the Flask server is running.");
  } finally {
    setLoading(false);
  }
}

function renderResult(data) {
  const panel = document.getElementById("resultPanel");
  const banner = document.getElementById("resultBanner");
  const isPhish = data.prediction.toLowerCase() === "phishing";

  panel.classList.remove("hidden");
  banner.className = `result-banner ${isPhish ? "phishing" : "safe"}`;

  const iconWrap = document.getElementById("verdictIcon");
  iconWrap.innerHTML = isPhish
    ? `<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>`
    : `<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`;

  document.getElementById("verdictTitle").textContent = isPhish ? "Phishing Detected" : "Safe URL";
  document.getElementById("riskBadge").textContent = data.risk_level;
  document.getElementById("verdictUrl").textContent = data.url;
  document.getElementById("metaConfidence").textContent = `${data.confidence.toFixed(1)}%`;
  document.getElementById("metaTime").textContent = `${data.response_time_ms} ms`;

  // Gauge arc (semicircle length ~ 251.2)
  const score = Math.max(0, Math.min(100, Number(data.risk_score) || 0));
  const arcLen = 251.2;
  const offset = arcLen - (score / 100) * arcLen;
  const gaugeArc = document.getElementById("gaugeArc");
  gaugeArc.style.strokeDashoffset = String(offset);
  gaugeArc.style.stroke = score >= 65 ? "var(--phish)" : (score >= 40 ? "var(--amber)" : "var(--safe)");
  document.getElementById("gaugeScore").textContent = Math.round(score);

  // Breakdown bars
  const mlProb = Number(data.ml_probability) || 0;
  const lexScore = Number(data.lexical_score) || 0;
  document.getElementById("mlProbText").textContent = `${mlProb.toFixed(1)}%`;
  document.getElementById("lexScoreText").textContent = `${lexScore.toFixed(1)}%`;

  const mlBar = document.getElementById("mlProbBar");
  mlBar.style.width = `${mlProb}%`;
  mlBar.style.background = mlProb >= 60 ? "var(--phish)" : (mlProb >= 40 ? "var(--amber)" : "var(--safe)");

  const lexBar = document.getElementById("lexScoreBar");
  lexBar.style.width = `${lexScore}%`;
  lexBar.style.background = lexScore >= 60 ? "var(--phish)" : (lexScore >= 40 ? "var(--amber)" : "var(--safe)");

  // Reasons
  const reasonsList = document.getElementById("reasonsList");
  reasonsList.innerHTML = (data.reasons || [])
    .map(
      (r) => `<li><span class="reason-dot ${esc(r.type)}"></span><span>${esc(r.text)}</span></li>`
    )
    .join("");

  // Features grids
  const lexEntries = Object.entries(data.features || {});
  const uciEntries = Object.entries(data.uci_features || {});
  document.getElementById("featureCountLabel").textContent = ` (${lexEntries.length} lexical + ${uciEntries.length} dataset features)`;

  document.getElementById("lexicalFeaturesGrid").innerHTML = lexEntries
    .map(([k, v]) => {
      const num = Number(v);
      let cls = "";
      if (["is_https"].includes(k)) cls = num === 1 ? "pos" : "warn";
      if (["contains_ip", "rare_tld", "https_in_domain", "brand_typosquat", "missing_tld", "double_slash_redirect"].includes(k) && num === 1) {
        cls = "neg";
      }
      return `<div class="feat-item"><span class="feat-name">${esc(k)}</span><span class="feat-val ${cls}">${esc(v)}</span></div>`;
    })
    .join("");

  document.getElementById("uciFeaturesGrid").innerHTML = uciEntries
    .map(([k, v]) => {
      const label = v === 1 ? "1 (Legitimate)" : (v === -1 ? "-1 (Phishing)" : "0 (Suspicious)");
      const cls = v === 1 ? "pos" : (v === -1 ? "neg" : "warn");
      return `<div class="feat-item"><span class="feat-name">${esc(k)}</span><span class="feat-val ${cls}">${label}</span></div>`;
    })
    .join("");

  document.getElementById("rawJsonBox").textContent = JSON.stringify(
    {
      url: data.url,
      prediction: data.prediction,
      risk_score: data.risk_score,
      confidence: data.confidence,
      ml_probability: data.ml_probability,
      features: data.features,
      uci_features: data.uci_features,
    },
    null,
    2
  );

  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function toggleFeatures() {
  const content = document.getElementById("featuresContent");
  const chevron = document.getElementById("featuresChevron");
  const hidden = content.classList.toggle("hidden");
  chevron.style.transform = hidden ? "" : "rotate(180deg)";
}

function showFeatureSubtab(name, btn) {
  btn.parentElement.querySelectorAll(".mini-tab").forEach((b) => b.classList.remove("active"));
  btn.classList.add("active");
  document.getElementById("lexicalFeaturesGrid").classList.toggle("hidden", name !== "lexical");
  document.getElementById("uciFeaturesGrid").classList.toggle("hidden", name !== "uci");
  document.getElementById("rawJsonBox").classList.toggle("hidden", name !== "json");
}

// ==================== STATS ====================
async function loadStats() {
  try {
    const resp = await fetch("/api/stats");
    const s = await resp.json();
    document.getElementById("kpiTotal").textContent = s.total;
    document.getElementById("kpiSafe").textContent = s.safe_count;
    document.getElementById("kpiPhish").textContent = s.phishing_count;
    document.getElementById("kpiAvgRisk").textContent = `${s.avg_risk_score}%`;
    document.getElementById("dbEngineBadge").textContent = s.db_engine;
  } catch {
    // ignore transient error
  }
}

// ==================== HISTORY ====================
function setHistoryFilter(filterVal, btn) {
  currentFilter = filterVal;
  btn.parentElement.querySelectorAll(".filter-pill").forEach((p) => p.classList.remove("active"));
  btn.classList.add("active");
  loadHistory();
}

async function loadHistory() {
  const search = document.getElementById("historySearch").value.trim();
  const params = new URLSearchParams({ limit: "100" });
  if (search) params.set("search", search);
  if (currentFilter) params.set("result", currentFilter);

  const tbody = document.getElementById("historyBody");
  try {
    const resp = await fetch(`/api/history?${params.toString()}`);
    const data = await resp.json();
    const records = data.records || [];

    if (!records.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No scan records found. Try analyzing a URL in the Scanner tab.</td></tr>`;
      return;
    }

    tbody.innerHTML = records
      .map((r) => {
        const isPhish = r.result.toLowerCase() === "phishing";
        const badgeCls = isPhish ? "phishing" : "safe";
        const barColor = r.risk_score >= 65 ? "var(--phish)" : (r.risk_score >= 40 ? "var(--amber)" : "var(--safe)");
        return `
          <tr>
            <td class="url-cell" title="${esc(r.url)}">${esc(r.url)}</td>
            <td><span class="status-badge ${badgeCls}">${esc(r.result)}</span></td>
            <td>
              <div style="display:flex;align-items:center;gap:8px;">
                <div class="mini-progress" style="width:72px;"><div class="mini-bar" style="width:${r.risk_score}%;background:${barColor};"></div></div>
                <span class="small">${Number(r.risk_score).toFixed(0)}</span>
              </div>
            </td>
            <td>${Number(r.confidence).toFixed(1)}%</td>
            <td class="muted small">${esc(r.timestamp)}</td>
            <td class="text-right" style="white-space:nowrap;">
              <button class="table-action-btn" onclick='rescanUrl(${JSON.stringify(r.url)})'>Re-scan</button>
              <button class="table-action-btn del" onclick="deleteRecord(${r.id})">Delete</button>
            </td>
          </tr>
        `;
      })
      .join("");
  } catch {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Failed to load history from server.</td></tr>`;
  }
}

function rescanUrl(url) {
  switchTab("scanner");
  fillAndScan(url);
}

async function deleteRecord(id) {
  try {
    const resp = await fetch(`/api/history/${id}`, { method: "DELETE" });
    if (resp.ok) {
      showToast("Record deleted.");
      loadHistory();
      loadStats();
    }
  } catch {
    showToast("Could not delete record.");
  }
}

async function clearAllHistory() {
  if (!confirm("Delete all stored URL scan records from the database?")) return;
  try {
    const resp = await fetch("/api/history", { method: "DELETE" });
    if (resp.ok) {
      showToast("All history cleared.");
      loadHistory();
      loadStats();
    }
  } catch {
    showToast("Could not clear history.");
  }
}

// ==================== MODEL LAB ====================
async function loadModelLab() {
  if (metricsCache) return;
  try {
    const resp = await fetch("/api/metrics");
    metricsCache = await resp.json();
    renderModelLab(metricsCache);
  } catch {
    showToast("Could not load model metrics.");
  }
}

function renderModelLab(m) {
  const ds = m.dataset;
  document.getElementById("datasetSummaryGrid").innerHTML = `
    <div class="kpi-card"><div class="kpi-icon blue"><strong>#</strong></div><div><span class="kpi-label">Dataset Rows</span><strong class="kpi-value">${ds.total_rows.toLocaleString()}</strong></div></div>
    <div class="kpi-card"><div class="kpi-icon amber"><strong>F</strong></div><div><span class="kpi-label">Dataset Features</span><strong class="kpi-value">${ds.feature_count}</strong></div></div>
    <div class="kpi-card"><div class="kpi-icon green"><strong>✓</strong></div><div><span class="kpi-label">Legitimate Samples</span><strong class="kpi-value">${ds.safe_count.toLocaleString()}</strong></div></div>
    <div class="kpi-card"><div class="kpi-icon red"><strong>!</strong></div><div><span class="kpi-label">Phishing Samples</span><strong class="kpi-value">${ds.phishing_count.toLocaleString()}</strong></div></div>
  `;

  const models = [m.models.rf_full, m.models.lr_full, m.models.rf_url];
  document.getElementById("modelComparisonList").innerHTML = models
    .map(
      (mod) => `
      <div class="model-row">
        <div class="model-row-top">
          <span>${esc(mod.name)}</span>
          <span style="color:var(--primary);">${mod.accuracy}% Acc</span>
        </div>
        <div class="model-metrics-grid">
          <div class="metric-pill"><span>Accuracy</span><strong>${mod.accuracy}%</strong></div>
          <div class="metric-pill"><span>Precision</span><strong>${mod.precision}%</strong></div>
          <div class="metric-pill"><span>Recall</span><strong>${mod.recall}%</strong></div>
          <div class="metric-pill"><span>F1 Score</span><strong>${mod.f1_score}%</strong></div>
        </div>
      </div>`
    )
    .join("");

  // Confusion Matrix: rows = actual [-1, 1], cols = pred [-1, 1]
  const cm = m.models.rf_full.confusion_matrix;
  document.getElementById("confusionMatrixWrap").innerHTML = `
    <div class="cm-grid">
      <div></div>
      <div class="cm-header">Pred: Phish</div>
      <div class="cm-header">Pred: Safe</div>

      <div class="cm-header">Actual:<br/>Phish</div>
      <div class="cm-cell cm-good"><strong>${cm[0][0]}</strong><span>True Positive</span></div>
      <div class="cm-cell cm-err"><strong>${cm[0][1]}</strong><span>False Negative</span></div>

      <div class="cm-header">Actual:<br/>Safe</div>
      <div class="cm-cell cm-err"><strong>${cm[1][0]}</strong><span>False Positive</span></div>
      <div class="cm-cell cm-good"><strong>${cm[1][1]}</strong><span>True Negative</span></div>
    </div>
  `;

  // Top 12 feature importances
  const imps = m.feature_importances || [];
  const maxImp = Math.max(...imps.map((i) => i.importance), 1);
  document.getElementById("featureImportanceChart").innerHTML = imps
    .map(
      (item) => `
      <div class="imp-row">
        <span class="imp-label" title="${esc(item.feature)}">${esc(item.feature)}</span>
        <div class="imp-track"><div class="imp-fill" style="width:${(item.importance / maxImp) * 100}%"></div></div>
        <span class="imp-val">${item.importance}%</span>
      </div>`
    )
    .join("");

  // Interactive 30-feature grid
  const formGrid = document.getElementById("uciFormGrid");
  const defaultSample = m.samples.safe;
  formGrid.innerHTML = m.feature_names
    .map((fname) => {
      const val = defaultSample[fname] ?? 1;
      return `
        <div class="uci-field">
          <label for="uci_${esc(fname)}" title="${esc(fname)}">${esc(fname)}</label>
          <select id="uci_${esc(fname)}" data-feature="${esc(fname)}">
            <option value="1" ${val === 1 ? "selected" : ""}>1 — Legitimate</option>
            <option value="0" ${val === 0 ? "selected" : ""}>0 — Suspicious</option>
            <option value="-1" ${val === -1 ? "selected" : ""}>-1 — Phishing</option>
          </select>
        </div>`;
    })
    .join("");
}

function loadUciSample(kind) {
  if (!metricsCache) return;
  const sample = metricsCache.samples[kind];
  if (!sample) return;
  Object.entries(sample).forEach(([fname, val]) => {
    const sel = document.getElementById(`uci_${fname}`);
    if (sel) sel.value = String(val);
  });
  showToast(`Loaded real ${kind} sample from PhishingData.csv`);
  predictUciFeatures();
}

async function predictUciFeatures() {
  const features = {};
  document.querySelectorAll("#uciFormGrid select").forEach((sel) => {
    features[sel.dataset.feature] = Number(sel.value);
  });

  const out = document.getElementById("uciLabResult");
  try {
    const resp = await fetch("/api/predict-uci", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ features }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      showToast(data.error || "Prediction error.");
      return;
    }
    const isPhish = data.prediction.toLowerCase() === "phishing";
    out.className = `uci-result ${isPhish ? "phishing" : "safe"}`;
    out.innerHTML = `
      <span>Full 30-Feature RF Verdict: <strong>${esc(data.prediction)}</strong> (${esc(data.risk_level)})</span>
      <span>Confidence: <strong>${data.confidence}%</strong> &bull; Phishing Prob: <strong>${data.ml_probability}%</strong> &bull; ${data.response_time_ms} ms</span>
    `;
  } catch {
    showToast("Failed to run 30-feature model.");
  }
}

// ==================== INIT ====================
initTheme();
loadStats();
