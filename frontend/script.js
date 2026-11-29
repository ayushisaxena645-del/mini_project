/**
 * PhishGuard — Team 21
 * Frontend Console Controller (Connected to Flask /api/* endpoints)
 */

const $ = (id) => document.getElementById(id);

const THEME_KEY = "phishguard.theme";
const MODES = ["url", "message", "image"];

// ---------------------------------------------------------------------------
// Theme Management (Dark & Light Mode with localStorage Persistence)
// ---------------------------------------------------------------------------

function getSavedTheme() {
  try {
    const t = localStorage.getItem(THEME_KEY);
    return t === "light" || t === "dark" ? t : "dark";
  } catch (_e) {
    return "dark";
  }
}

function applyTheme(theme) {
  const next = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch (_e) {
    /* ignore storage failures */
  }

  const isLight = next === "light";
  $("themeIconSun").hidden = !isLight;
  $("themeIconMoon").hidden = isLight;
  $("themeToggleText").textContent = isLight ? "Light" : "Dark";

  $("selectDarkBtn").classList.toggle("active", !isLight);
  $("selectLightBtn").classList.toggle("active", isLight);
}

$("sidebarThemeToggle").addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") || "dark";
  applyTheme(current === "dark" ? "light" : "dark");
});

document.querySelectorAll("[data-set-theme]").forEach((btn) => {
  btn.addEventListener("click", () => applyTheme(btn.dataset.setTheme));
});

// ---------------------------------------------------------------------------
// Utilities & Safe JSON Fetch
// ---------------------------------------------------------------------------

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

function categoryClass(category) {
  const up = String(category || "").toUpperCase();
  if (up.includes("HIGH") || up === "PHISHING") return "cat-high";
  if (up.includes("MEDIUM") || up === "SUSPICIOUS") return "cat-medium";
  return "cat-low";
}

function formatTimestamp(ts) {
  if (!ts) return "-";
  const iso = ts.includes("T") ? ts : ts.replace(" ", "T") + "Z";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return ts;
  return dt.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

async function apiJson(url, options = {}) {
  let response;
  try {
    response = await fetch(url, { cache: "no-store", ...options });
  } catch (_err) {
    throw new Error(
      "Cannot reach the PhishGuard backend. Ensure app.py is running and open http://127.0.0.1:5000."
    );
  }

  const ct = response.headers.get("content-type") || "";
  if (!ct.includes("application/json")) {
    throw new Error(
      `Unexpected non-JSON response (HTTP ${response.status}) from ${url}. Verify that PhishGuard is running on this port.`
    );
  }

  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || data.message || `Request failed (HTTP ${response.status}).`);
  }
  return data;
}

function showLoading(visible, message = "Analyzing input...") {
  $("loadingText").textContent = message;
  $("loadingBar").hidden = !visible;
}

function showError(message) {
  $("errorBox").textContent = message;
  $("errorBox").hidden = false;
}

function clearFeedback() {
  $("errorBox").hidden = true;
  $("errorBox").textContent = "";
}

// ---------------------------------------------------------------------------
// Navigation & Sidebar
// ---------------------------------------------------------------------------

let activeNavKey = "overview";

function closeMobileSidebar() {
  $("sidebar").classList.remove("open");
  $("sidebarBackdrop").classList.remove("show");
}

function setActiveSidebarNav(navKey) {
  activeNavKey = navKey;
  document.querySelectorAll(".nav-item[data-nav]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.nav === navKey);
  });
}

function switchScanMode(modeName, updateNav = true) {
  const target = MODES.includes(modeName) ? modeName : "url";
  MODES.forEach((m) => {
    $("mode-" + m).hidden = m !== target;
  });
  document.querySelectorAll(".mode-tab[data-mode]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.mode === target);
  });

  if (updateNav && activeNavKey !== "investigation") {
    setActiveSidebarNav(target);
    const titles = {
      url: "URL Analysis",
      message: "Message Analysis",
      image: "Image / OCR Analysis",
    };
    $("topbarTitle").textContent = titles[target] || "New Investigation";
  }
  clearFeedback();
}

function navigateTo(navKey, modeOverride) {
  const isScanView = navKey === "investigation" || MODES.includes(navKey);
  $("view-overview").hidden = navKey !== "overview";
  $("view-investigation").hidden = !isScanView;
  $("view-history").hidden = navKey !== "history";
  $("view-about").hidden = navKey !== "about";

  setActiveSidebarNav(navKey);

  const titles = {
    overview: "Overview",
    investigation: "New Investigation",
    url: "URL Analysis",
    message: "Message Analysis",
    image: "Image / OCR Analysis",
    history: "Scan History",
    about: "About Project",
  };
  $("topbarTitle").textContent = titles[navKey] || "PhishGuard";
  $("topbarInvestigateBtn").hidden = isScanView;

  if (!isScanView) {
    $("evidenceWorkspace").hidden = true;
  }

  clearFeedback();
  closeMobileSidebar();

  if (isScanView) {
    const mode = modeOverride || (MODES.includes(navKey) ? navKey : "url");
    switchScanMode(mode, false);
  } else if (navKey === "overview") {
    loadOverview();
  } else if (navKey === "history") {
    loadHistoryTable();
  } else if (navKey === "about") {
    loadAboutBrands();
  }
}

document.querySelectorAll(".nav-item[data-nav]").forEach((btn) => {
  btn.addEventListener("click", () => navigateTo(btn.dataset.nav, btn.dataset.mode));
});

document.querySelectorAll(".mode-tab[data-mode]").forEach((btn) => {
  btn.addEventListener("click", () => switchScanMode(btn.dataset.mode, true));
});

$("topbarInvestigateBtn").addEventListener("click", () => navigateTo("investigation", "url"));
$("overviewNewBtn").addEventListener("click", () => navigateTo("investigation", "url"));
$("overviewHistoryBtn").addEventListener("click", () => navigateTo("history"));

$("collapseSidebarBtn").addEventListener("click", () => {
  $("sidebar").classList.toggle("collapsed");
});

$("mobileMenuBtn").addEventListener("click", () => {
  $("sidebar").classList.toggle("open");
  $("sidebarBackdrop").classList.toggle("show");
});

$("sidebarBackdrop").addEventListener("click", closeMobileSidebar);

$("closeEvidenceBtn").addEventListener("click", () => {
  $("evidenceWorkspace").hidden = true;
});

// ---------------------------------------------------------------------------
// Modals (Settings, Detail View, Custom Confirm)
// ---------------------------------------------------------------------------

function openSettingsModal() {
  $("settingsModal").hidden = false;
}

function closeSettingsModal() {
  $("settingsModal").hidden = true;
}

$("openSettingsBtn").addEventListener("click", openSettingsModal);
$("topbarSettingsBtn").addEventListener("click", openSettingsModal);
$("closeSettingsBtn").addEventListener("click", closeSettingsModal);
$("doneSettingsBtn").addEventListener("click", closeSettingsModal);
$("settingsModal").addEventListener("click", (e) => {
  if (e.target === $("settingsModal")) closeSettingsModal();
});

function closeDetailModal() {
  $("detailModal").hidden = true;
}

$("closeDetailBtn").addEventListener("click", closeDetailModal);
$("detailModal").addEventListener("click", (e) => {
  if (e.target === $("detailModal")) closeDetailModal();
});

let confirmResolver = null;

function askConfirm(title, message) {
  $("confirmModalTitle").textContent = title;
  $("confirmModalMessage").textContent = message;
  $("confirmModal").hidden = false;
  return new Promise((resolve) => {
    confirmResolver = resolve;
  });
}

function finishConfirm(result) {
  $("confirmModal").hidden = true;
  if (confirmResolver) {
    const fn = confirmResolver;
    confirmResolver = null;
    fn(result);
  }
}

$("confirmCancelBtn").addEventListener("click", () => finishConfirm(false));
$("confirmOkBtn").addEventListener("click", () => finishConfirm(true));
$("confirmModal").addEventListener("click", (e) => {
  if (e.target === $("confirmModal")) finishConfirm(false);
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (!$("confirmModal").hidden) finishConfirm(false);
    if (!$("detailModal").hidden) closeDetailModal();
    if (!$("settingsModal").hidden) closeSettingsModal();
  }
});

// ---------------------------------------------------------------------------
// System Status, Overview & History
// ---------------------------------------------------------------------------

async function loadHealth() {
  try {
    const data = await apiJson("/api/health");
    $("dbDot").className = data.database_ready ? "dot dot-low" : "dot dot-high";
    $("dbStatusText").textContent = data.database_ready ? "Connected" : "Unavailable";
    $("sidebarDbState").textContent = data.database_ready ? "SQLite Ready" : "DB Offline";

    if (data.ocr_available) {
      $("ocrDot").className = "dot dot-low";
      $("ocrStatusText").textContent = "Installed";
      $("ocrMissingNotice").hidden = true;
    } else {
      $("ocrDot").className = "dot dot-med";
      $("ocrStatusText").textContent = "Not Installed";
      $("ocrMissingNotice").hidden = false;
    }
  } catch (_err) {
    $("dbDot").className = "dot dot-high";
    $("dbStatusText").textContent = "Server Offline";
    $("ocrDot").className = "dot dot-high";
    $("ocrStatusText").textContent = "Unavailable";
    $("sidebarDbState").textContent = "Offline";
  }
}

function updateThreatDistribution(stats) {
  const high = stats.high_risk ?? 0;
  const med = stats.medium_risk ?? 0;
  const low = stats.low_risk ?? 0;
  const totalClassified = high + med + low;

  $("legHigh").textContent = high;
  $("legMed").textContent = med;
  $("legLow").textContent = low;

  if (totalClassified === 0) {
    $("distHigh").style.width = "0%";
    $("distMed").style.width = "0%";
    $("distLow").style.width = "0%";
    $("distSubtext").textContent = "No classified scans recorded yet.";
    return;
  }

  $("distHigh").style.width = `${((high / totalClassified) * 100).toFixed(1)}%`;
  $("distMed").style.width = `${((med / totalClassified) * 100).toFixed(1)}%`;
  $("distLow").style.width = `${((low / totalClassified) * 100).toFixed(1)}%`;
  $("distSubtext").textContent = `Based on ${totalClassified} classified scan(s) in SQLite.`;
}

async function loadOverview() {
  try {
    const data = await apiJson("/api/history?limit=6");
    const stats = data.stats || {};
    $("statTotal").textContent = stats.total_scans ?? 0;
    $("statHigh").textContent = stats.high_risk ?? 0;
    $("statMedium").textContent = stats.medium_risk ?? 0;
    $("statLow").textContent = stats.low_risk ?? 0;

    updateThreatDistribution(stats);
    renderHistoryRows(data.items || [], $("recentTableBody"), $("recentEmpty"), {
      overviewMode: true,
    });
  } catch (err) {
    showError(err.message);
  }
}

async function loadHistoryTable() {
  clearFeedback();
  try {
    const data = await apiJson("/api/history?limit=100");
    const items = data.items || [];
    const total = data.stats?.total_scans ?? items.length;
    $("historySubtext").textContent = `Showing ${items.length} of ${total} record(s) from SQLite (instance/history.db).`;
    renderHistoryRows(items, $("historyTableBody"), $("historyEmpty"), {
      overviewMode: false,
    });
  } catch (err) {
    showError(err.message);
  }
}

function renderHistoryRows(items, tbodyEl, emptyEl, opts) {
  emptyEl.hidden = items.length > 0;
  tbodyEl.innerHTML = items
    .map((item) => {
      const cat = item.risk_category || "LOW RISK";
      const catCls = categoryClass(cat);
      const scoreText = item.score == null ? "N/A" : `${item.score}/100`;

      if (opts.overviewMode) {
        return `
          <tr>
            <td>${esc(formatTimestamp(item.created))}</td>
            <td><span class="mode-badge">${esc(item.scan_type || "url")}</span></td>
            <td><span class="risk-badge ${catCls}">${esc(cat)}</span></td>
            <td><strong>${esc(scoreText)}</strong></td>
            <td class="preview-cell">${esc(item.target_preview || "")}</td>
            <td><button type="button" class="btn btn-secondary btn-sm view-scan-btn" data-scan-id="${item.id}">Details</button></td>
          </tr>
        `;
      }

      return `
        <tr>
          <td>#${item.id}</td>
          <td>${esc(formatTimestamp(item.created))}</td>
          <td><span class="mode-badge">${esc(item.scan_type || "url")}</span></td>
          <td class="preview-cell">${esc(item.target_preview || "")}</td>
          <td><strong>${esc(scoreText)}</strong></td>
          <td><span class="risk-badge ${catCls}">${esc(cat)}</span></td>
          <td>
            <div class="row-actions">
              <button type="button" class="btn btn-secondary btn-sm view-scan-btn" data-scan-id="${item.id}">Details</button>
              <button type="button" class="btn btn-danger btn-sm del-scan-btn" data-scan-id="${item.id}">Delete</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join("");
}

document.addEventListener("click", async (event) => {
  const viewBtn = event.target.closest(".view-scan-btn");
  if (viewBtn) {
    const scanId = viewBtn.dataset.scanId;
    if (!scanId) return;
    clearFeedback();
    showLoading(true, "Loading saved scan record...");
    try {
      const data = await apiJson(`/api/history/${scanId}`);
      openDetailModal(data);
    } catch (err) {
      showError(err.message);
    } finally {
      showLoading(false);
    }
    return;
  }

  const delBtn = event.target.closest(".del-scan-btn");
  if (delBtn) {
    const scanId = delBtn.dataset.scanId;
    if (!scanId) return;
    const confirmed = await askConfirm(
      "Delete Scan Record",
      `Permanently remove scan record #${scanId} from SQLite history?`
    );
    if (!confirmed) return;
    clearFeedback();
    try {
      await apiJson(`/api/history/${scanId}`, { method: "DELETE" });
      await Promise.all([loadHistoryTable(), loadOverview()]);
    } catch (err) {
      showError(err.message);
    }
  }
});

$("refreshHistoryBtn").addEventListener("click", () => loadHistoryTable());

$("clearHistoryBtn").addEventListener("click", async () => {
  const confirmed = await askConfirm(
    "Clear Scan History",
    "Delete all saved scan records from instance/history.db? This cannot be undone."
  );
  if (!confirmed) return;
  clearFeedback();
  try {
    await apiJson("/api/history", { method: "DELETE" });
    $("evidenceWorkspace").hidden = true;
    await Promise.all([loadHistoryTable(), loadOverview()]);
  } catch (err) {
    showError(err.message);
  }
});

// ---------------------------------------------------------------------------
// Evidence-Based Result Rendering (Inline Workspace + Detail Modal)
// ---------------------------------------------------------------------------

function normalizeIndicators(data) {
  if (Array.isArray(data.indicators)) return data.indicators;
  if (data.modules && typeof data.modules === "object") {
    const list = [];
    Object.entries(data.modules).forEach(([modKey, modVal]) => {
      if (modVal && Array.isArray(modVal.reasons)) {
        modVal.reasons.forEach((reason) => {
          list.push({
            name: `${modKey.toUpperCase()} module note`,
            source: modKey,
            severity: "low",
            weight: 0,
            reason,
          });
        });
      }
    });
    return list;
  }
  return [];
}

function buildEvidenceMarkup(data) {
  const score = data.risk_score == null ? "N/A" : data.risk_score;
  const category = data.risk_category || data.verdict || "LOW RISK";
  const catCls = categoryClass(category);
  const scanType = (data.scan_type || "url").toUpperCase();

  const meta = [];
  if (data.scanned_at) meta.push(data.scanned_at);
  else if (data.created) meta.push(formatTimestamp(data.created));
  if (data.seconds != null) meta.push(`${data.seconds}s`);
  if (data.scan_id != null) meta.push(`#${data.scan_id}`);

  let targetTitle = "Investigation Result";
  if (scanType === "URL") targetTitle = data.url || "URL Analysis";
  else if (scanType === "MESSAGE") targetTitle = `Message Analysis (${data.character_count ?? 0} chars)`;
  else if (scanType === "IMAGE") targetTitle = `Screenshot OCR: ${data.filename || "Uploaded Image"}`;

  const explanation = data.explanation || data.summary || data.note || "";
  const indicators = normalizeIndicators(data);

  const indHtml = indicators.length
    ? indicators
        .map((ind) => {
          const sev = ind.severity === "high" ? "sev-high" : ind.severity === "medium" ? "sev-medium" : "";
          const src = ind.source ? ` · ${esc(ind.source)}` : "";
          return `
            <div class="indicator-row ${sev}">
              <div class="indicator-top">
                <span class="indicator-name">${esc(ind.name)}${src}</span>
                <span class="indicator-pts">+${esc(ind.weight ?? 0)} pts</span>
              </div>
              <div class="indicator-reason">${esc(ind.reason)}</div>
            </div>
          `;
        })
        .join("")
    : `<div class="indicator-row"><div class="indicator-name">No phishing indicators triggered</div><div class="indicator-reason">No structural, social-engineering, or brand-spoofing patterns matched.</div></div>`;

  const recs = Array.isArray(data.recommendations) && data.recommendations.length
    ? data.recommendations
    : ["Verify links and requests through official channels before sharing credentials."];
  const recsHtml = recs.map((r) => `<li>${esc(r)}</li>`).join("");
  const methodNote = data.disclaimer || data.scoring_method || "Rule-based heuristic assessment (not machine learning).";

  let urlAnatomyHtml = "";
  if (data.domain) {
    urlAnatomyHtml = `
      <div class="evidence-subblock">
        <div class="section-label">Evidence · Parsed URL Anatomy</div>
        <div class="kv-grid">
          <div class="kv-cell"><span>Target URL</span><strong>${esc(data.url || "-")}</strong></div>
          <div class="kv-cell"><span>Protocol</span><strong>${esc((data.protocol || "-").toUpperCase())}</strong></div>
          <div class="kv-cell"><span>Hostname</span><strong>${esc(data.domain || "-")}</strong></div>
          <div class="kv-cell"><span>Registered Domain</span><strong>${esc(data.registered_domain || "-")}</strong></div>
          <div class="kv-cell"><span>Subdomain</span><strong>${esc(data.subdomain || "(None)")}</strong></div>
          <div class="kv-cell"><span>Path</span><strong>${esc(data.path || "/")}</strong></div>
        </div>
      </div>
    `;
  }

  let ocrHtml = "";
  if (scanType === "IMAGE") {
    ocrHtml = `
      <div class="evidence-subblock">
        <div class="section-label">Evidence · OCR Extracted Text</div>
        <pre class="ocr-box">${esc(data.extracted_text ? data.extracted_text : "(No readable text detected by OCR.)")}</pre>
        ${data.limitations ? `<p class="note-muted">${esc(data.limitations)}</p>` : ""}
      </div>
    `;
  }

  let extUrlsHtml = "";
  const extUrls = Array.isArray(data.url_results) ? data.url_results : [];
  if (extUrls.length > 0) {
    const itemsHtml = extUrls
      .map((u) => {
        const uCls = categoryClass(u.risk_category);
        const findings = (u.indicators || []).slice(0, 3).map((i) => i.name).join(", ") || "No structural warnings";
        return `
          <div class="extracted-row">
            <div class="extracted-head">
              <strong class="mono">${esc(u.url)}</strong>
              <span class="risk-badge ${uCls}">${esc(u.risk_category)} (${esc(u.risk_score)}/100)</span>
            </div>
            <div class="panel-sub">Domain: <code>${esc(u.registered_domain || u.domain)}</code> · Findings: ${esc(findings)}</div>
          </div>
        `;
      })
      .join("");
    extUrlsHtml = `
      <div class="evidence-subblock">
        <div class="section-label">Extracted Links &amp; URL Analysis (${extUrls.length})</div>
        <div class="extracted-stack">${itemsHtml}</div>
      </div>
    `;
  }

  return `
    <div class="evidence-header ${catCls}">
      <div class="evidence-score-group">
        <div class="score-pill-box ${catCls}">
          <span class="score-big">${esc(score)}</span>
          <span class="score-sub">/ 100</span>
        </div>
        <div>
          <div class="badge-row">
            <span class="risk-badge ${catCls}">${esc(category)}</span>
            <span class="mode-badge">${esc(scanType)}</span>
            <span class="meta-line">${esc(meta.join(" · "))}</span>
          </div>
          <div class="target-line">${esc(targetTitle)}</div>
          <div class="summary-line">${esc(explanation)}</div>
        </div>
      </div>
    </div>
    <div class="evidence-sections">
      <div class="evidence-col">
        <div class="section-label">Detected Indicators (${indicators.length})</div>
        <div class="indicator-stack">${indHtml}</div>
      </div>
      <div class="evidence-col">
        <div class="section-label">Recommendations</div>
        <ul class="recs-list">${recsHtml}</ul>
        <div class="method-note">${esc(methodNote)}</div>
      </div>
    </div>
    ${urlAnatomyHtml}
    ${ocrHtml}
    ${extUrlsHtml}
  `;
}

function showInlineEvidence(data) {
  const score = data.risk_score == null ? "N/A" : data.risk_score;
  const category = data.risk_category || data.verdict || "LOW RISK";
  const catCls = categoryClass(category);
  const scanType = (data.scan_type || "url").toUpperCase();

  $("evHeader").className = `evidence-header ${catCls}`;
  $("evScoreBox").className = `score-pill-box ${catCls}`;
  $("evScoreNum").textContent = score;
  $("evRiskBadge").className = `risk-badge ${catCls}`;
  $("evRiskBadge").textContent = category;
  $("evModeBadge").textContent = scanType;

  const meta = [];
  if (data.scanned_at) meta.push(data.scanned_at);
  if (data.seconds != null) meta.push(`${data.seconds}s`);
  if (data.scan_id != null) meta.push(`#${data.scan_id}`);
  $("evMetaLine").textContent = meta.join(" · ");

  if (scanType === "URL") $("evTargetLine").textContent = data.url || "URL Analysis";
  else if (scanType === "MESSAGE") $("evTargetLine").textContent = `Message Analysis (${data.character_count ?? 0} chars)`;
  else if (scanType === "IMAGE") $("evTargetLine").textContent = `Screenshot OCR: ${data.filename || "Uploaded Image"}`;
  else $("evTargetLine").textContent = "Investigation Result";

  $("evSummaryLine").textContent = data.explanation || data.summary || data.note || "";

  const indicators = normalizeIndicators(data);
  $("evIndCount").textContent = indicators.length;
  $("evIndList").innerHTML = indicators.length
    ? indicators
        .map((ind) => {
          const sev = ind.severity === "high" ? "sev-high" : ind.severity === "medium" ? "sev-medium" : "";
          const src = ind.source ? ` · ${esc(ind.source)}` : "";
          return `
            <div class="indicator-row ${sev}">
              <div class="indicator-top">
                <span class="indicator-name">${esc(ind.name)}${src}</span>
                <span class="indicator-pts">+${esc(ind.weight ?? 0)} pts</span>
              </div>
              <div class="indicator-reason">${esc(ind.reason)}</div>
            </div>
          `;
        })
        .join("")
    : `<div class="indicator-row"><div class="indicator-name">No phishing indicators triggered</div><div class="indicator-reason">No structural, social-engineering, or brand-spoofing patterns matched.</div></div>`;

  const recs = Array.isArray(data.recommendations) && data.recommendations.length
    ? data.recommendations
    : ["Verify links and requests independently through official channels."];
  $("evRecsList").innerHTML = recs.map((r) => `<li>${esc(r)}</li>`).join("");
  $("evMethodNote").textContent =
    data.disclaimer || data.scoring_method || "Rule-based heuristic assessment (not machine learning).";

  if (data.domain) {
    $("evUrlEvidence").hidden = false;
    $("evAnatUrl").textContent = data.url || "-";
    $("evAnatProtocol").textContent = (data.protocol || "-").toUpperCase();
    $("evAnatDomain").textContent = data.domain || "-";
    $("evAnatRegDomain").textContent = data.registered_domain || "-";
    $("evAnatSubdomain").textContent = data.subdomain || "(None)";
    $("evAnatPath").textContent = data.path || "/";
  } else {
    $("evUrlEvidence").hidden = true;
  }

  if (scanType === "IMAGE") {
    $("evOcrEvidence").hidden = false;
    $("evOcrText").textContent = data.extracted_text ? data.extracted_text : "(No readable text detected by OCR.)";
    $("evOcrLimitation").textContent = data.limitations || "";
  } else {
    $("evOcrEvidence").hidden = true;
  }

  const extUrls = Array.isArray(data.url_results) ? data.url_results : [];
  if (extUrls.length > 0) {
    $("evExtractedUrls").hidden = false;
    $("evExtCount").textContent = extUrls.length;
    $("evExtList").innerHTML = extUrls
      .map((u) => {
        const uCls = categoryClass(u.risk_category);
        const findings = (u.indicators || []).slice(0, 3).map((i) => i.name).join(", ") || "No structural warnings";
        return `
          <div class="extracted-row">
            <div class="extracted-head">
              <strong class="mono">${esc(u.url)}</strong>
              <span class="risk-badge ${uCls}">${esc(u.risk_category)} (${esc(u.risk_score)}/100)</span>
            </div>
            <div class="panel-sub">Domain: <code>${esc(u.registered_domain || u.domain)}</code> · Findings: ${esc(findings)}</div>
          </div>
        `;
      })
      .join("");
  } else {
    $("evExtractedUrls").hidden = true;
  }

  $("evidenceWorkspace").hidden = false;
  $("evidenceWorkspace").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function openDetailModal(data) {
  $("detailModalTitle").textContent = data.scan_id ? `Saved Investigation #${data.scan_id}` : "Saved Investigation";
  $("detailModalBody").innerHTML = `<div class="evidence-panel" style="margin-bottom:0">${buildEvidenceMarkup(data)}</div>`;
  $("detailModal").hidden = false;
}

// ---------------------------------------------------------------------------
// 1. URL Scanner Form
// ---------------------------------------------------------------------------

$("urlForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearFeedback();
  const url = $("urlInput").value.trim();
  if (!url) {
    showError("Please enter a URL to analyze.");
    return;
  }

  $("urlSubmitBtn").disabled = true;
  showLoading(true, "Inspecting URL syntax and brand spoofing rules...");
  try {
    const data = await apiJson("/api/analyze-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    showInlineEvidence(data);
    loadOverview();
  } catch (err) {
    showError(err.message);
  } finally {
    $("urlSubmitBtn").disabled = false;
    showLoading(false);
  }
});

$("urlClearBtn").addEventListener("click", () => {
  $("urlInput").value = "";
  clearFeedback();
  $("evidenceWorkspace").hidden = true;
  $("urlInput").focus();
});

document.querySelectorAll(".url-sample").forEach((btn) => {
  btn.addEventListener("click", () => {
    $("urlInput").value = btn.dataset.url || "";
    $("urlForm").dispatchEvent(new Event("submit"));
  });
});

// ---------------------------------------------------------------------------
// 2. Message Scanner Form
// ---------------------------------------------------------------------------

$("messageForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearFeedback();
  const message = $("messageInput").value.trim();
  if (!message) {
    showError("Please paste a message or text snippet to analyze.");
    return;
  }

  $("messageSubmitBtn").disabled = true;
  showLoading(true, "Analyzing social-engineering indicators and embedded URLs...");
  try {
    const data = await apiJson("/api/analyze-message", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message }),
    });
    showInlineEvidence(data);
    loadOverview();
  } catch (err) {
    showError(err.message);
  } finally {
    $("messageSubmitBtn").disabled = false;
    showLoading(false);
  }
});

$("messageClearBtn").addEventListener("click", () => {
  $("messageInput").value = "";
  clearFeedback();
  $("evidenceWorkspace").hidden = true;
  $("messageInput").focus();
});

document.querySelectorAll(".msg-sample").forEach((btn) => {
  btn.addEventListener("click", () => {
    $("messageInput").value = btn.dataset.msg || "";
    $("messageForm").dispatchEvent(new Event("submit"));
  });
});

// ---------------------------------------------------------------------------
// 3. Image / OCR Scanner Form
// ---------------------------------------------------------------------------

const imageInput = $("imageInput");
const dropzone = $("imageDropzone");
let selectedFile = null;

function setSelectedImage(file) {
  selectedFile = file || null;
  if (!selectedFile) {
    $("dropzoneIdle").hidden = false;
    $("imagePreviewWrap").hidden = true;
    $("imagePreviewImg").removeAttribute("src");
    return;
  }
  $("dropzoneIdle").hidden = true;
  $("imagePreviewWrap").hidden = false;
  $("imageFileName").textContent = selectedFile.name;
  $("imageFileSize").textContent = `${(selectedFile.size / 1024).toFixed(1)} KB`;

  const reader = new FileReader();
  reader.onload = (ev) => {
    $("imagePreviewImg").src = ev.target.result;
  };
  reader.readAsDataURL(selectedFile);
}

imageInput.addEventListener("change", () => {
  if (imageInput.files && imageInput.files[0]) {
    setSelectedImage(imageInput.files[0]);
  }
});

["dragover", "dragenter"].forEach((evt) => {
  dropzone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
});

["dragleave", "drop"].forEach((evt) => {
  dropzone.addEventListener(evt, (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
  });
});

dropzone.addEventListener("drop", (e) => {
  if (e.dataTransfer.files && e.dataTransfer.files[0]) {
    setSelectedImage(e.dataTransfer.files[0]);
  }
});

$("imageClearBtn").addEventListener("click", () => {
  imageInput.value = "";
  setSelectedImage(null);
  clearFeedback();
  $("evidenceWorkspace").hidden = true;
});

$("imageForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearFeedback();
  if (!selectedFile) {
    showError("Please upload an image or screenshot first.");
    return;
  }

  const fd = new FormData();
  fd.append("image", selectedFile);

  $("imageSubmitBtn").disabled = true;
  showLoading(true, "Preprocessing image with OpenCV and running Tesseract OCR...");
  try {
    const data = await apiJson("/api/analyze-image", {
      method: "POST",
      body: fd,
    });
    showInlineEvidence(data);
    loadOverview();
  } catch (err) {
    showError(err.message);
  } finally {
    $("imageSubmitBtn").disabled = false;
    showLoading(false);
  }
});

// ---------------------------------------------------------------------------
// About Configured Brands
// ---------------------------------------------------------------------------

async function loadAboutBrands() {
  const container = $("aboutBrandsList");
  if (container.dataset.loaded === "1") return;
  try {
    const data = await apiJson("/api/brands");
    const brands = data.brands || [];
    container.innerHTML = brands
      .map(
        (b) =>
          `<span class="brand-tag"><strong>${esc(b.display_name)}</strong> (${esc((b.official_domains || []).slice(0, 2).join(", "))})</span>`
      )
      .join("");
    container.dataset.loaded = "1";
  } catch (_err) {
    container.textContent = "Unable to load brands.json.";
  }
}

// ---------------------------------------------------------------------------
// Initial Boot
// ---------------------------------------------------------------------------

applyTheme(getSavedTheme());
loadHealth();
loadOverview();
