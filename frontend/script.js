/* ==========================================================================
   PhishGuard — Team 21 Frontend Controller
   Powers REPOMIND-inspired shell, 3D Showcase Carousel, ML + Heuristic
   Scanners (URL, Batch, Message, Image/OCR), and Searchable SQLite History.
   ========================================================================== */

(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const state = {
    currentView: "overview",
    currentMode: "url",
    selectedFile: null,
    showcaseIdx: 0,
    confirmCallback: null,
    historyTimer: null,
  };

  // ------------------------------------------------------------------------
  // Utilities
  // ------------------------------------------------------------------------
  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function riskClass(cat) {
    const u = (cat || "").toUpperCase();
    if (u.includes("HIGH")) return "high";
    if (u.includes("MED")) return "med";
    return "low";
  }

  function formatBytes(bytes) {
    if (!bytes) return "0 B";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  // ------------------------------------------------------------------------
  // Theme Management
  // ------------------------------------------------------------------------
  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    try {
      localStorage.setItem("phishguard.theme", t);
    } catch (_e) {}

    const isLight = t === "light";
    $("themeIconSun").hidden = !isLight;
    $("themeIconMoon").hidden = isLight;
    $("themeToggleText").textContent = isLight ? "Light" : "Dark";

    $("selectDarkBtn")?.classList.toggle("active", !isLight);
    $("selectLightBtn")?.classList.toggle("active", isLight);
  }

  function initTheme() {
    const current = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(current);

    $("sidebarThemeToggle")?.addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyTheme(next);
    });

    document.querySelectorAll("[data-set-theme]").forEach((btn) => {
      btn.addEventListener("click", () => applyTheme(btn.getAttribute("data-set-theme")));
    });
  }

  // ------------------------------------------------------------------------
  // Navigation & Modes
  // ------------------------------------------------------------------------
  const VIEW_TITLES = {
    overview: "Overview",
    investigation: "New Investigation",
    history: "Scan History",
    about: "Models & About",
  };

  function switchView(viewName, modeName) {
    const targetView = ["url", "batch", "message", "image"].includes(viewName)
      ? "investigation"
      : viewName;

    state.currentView = targetView;

    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.hidden = sec.id !== `view-${targetView}`;
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      const nav = btn.getAttribute("data-nav");
      const active =
        nav === viewName ||
        (targetView === "investigation" && nav === "investigation" && !modeName);
      btn.classList.toggle("active", active);
    });

    $("topbarTitle").textContent = VIEW_TITLES[targetView] || "PhishGuard";

    if (targetView === "investigation") {
      switchMode(modeName || (["url", "batch", "message", "image"].includes(viewName) ? viewName : state.currentMode));
    } else {
      hideEvidence();
    }

    if (targetView === "history") loadHistory();
    if (targetView === "overview") refreshDashboard();
    if (targetView === "about") loadAboutInfo();

    // Close mobile sidebar
    $("sidebar")?.classList.remove("mobile-open");
    $("sidebarBackdrop")?.classList.remove("active");
  }

  function switchMode(mode) {
    state.currentMode = mode;
    document.querySelectorAll(".mode-tab").forEach((tab) => {
      tab.classList.toggle("active", tab.getAttribute("data-mode") === mode);
    });
    ["url", "batch", "message", "image"].forEach((m) => {
      const panel = $(`mode-${m}`);
      if (panel) panel.hidden = m !== mode;
    });
    hideError();
  }

  // ------------------------------------------------------------------------
  // 3D Showcase Carousel
  // ------------------------------------------------------------------------
  function updateShowcase(idx) {
    const cards = Array.from(document.querySelectorAll(".showcase-card"));
    if (!cards.length) return;
    state.showcaseIdx = (idx + cards.length) % cards.length;
    cards.forEach((card, i) => {
      card.classList.toggle("active", i === state.showcaseIdx);
    });
    const activeCard = cards[state.showcaseIdx];
    const wm = activeCard.getAttribute("data-watermark") || "SCAN";
    $("showcaseWatermark").textContent = wm;
    activeCard.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
  }

  function initShowcase() {
    const cards = Array.from(document.querySelectorAll(".showcase-card"));
    cards.forEach((card, i) => {
      card.addEventListener("click", () => {
        if (state.showcaseIdx !== i) {
          updateShowcase(i);
          return;
        }
        const mode = card.getAttribute("data-action-mode");
        const nav = card.getAttribute("data-action-nav");
        if (mode) switchView(mode, mode);
        else if (nav) switchView(nav);
      });
    });

    $("showcasePrevBtn")?.addEventListener("click", () => updateShowcase(state.showcaseIdx - 1));
    $("showcaseNextBtn")?.addEventListener("click", () => updateShowcase(state.showcaseIdx + 1));
    updateShowcase(0);
  }

  // ------------------------------------------------------------------------
  // Feedback, Loading & Evidence Rendering
  // ------------------------------------------------------------------------
  function setLoading(show, text = "Analyzing input...") {
    $("loadingBar").hidden = !show;
    $("loadingText").textContent = text;
  }

  function showError(msg) {
    const box = $("errorBox");
    box.textContent = msg;
    box.hidden = false;
  }

  function hideError() {
    $("errorBox").hidden = true;
  }

  function hideEvidence() {
    $("evidenceWorkspace").hidden = true;
  }

  function renderEvidence(res) {
    hideError();
    const cls = riskClass(res.risk_category);
    const scoreBox = $("evScoreBox");
    scoreBox.className = `score-pill-box ${cls}`;
    $("evScoreNum").textContent = res.risk_score ?? 0;

    const riskBadge = $("evRiskBadge");
    riskBadge.className = `risk-badge ${cls}`;
    riskBadge.textContent = res.risk_category || "LOW RISK";

    $("evModeBadge").textContent = (res.scan_type || "url").toUpperCase();

    const mlBadge = $("evMlBadge");
    if (res.ml_score !== undefined && res.ml_score !== null) {
      mlBadge.hidden = false;
      mlBadge.textContent = `ML: ${res.ml_score}% (${res.ml_label || "n/a"})`;
    } else {
      mlBadge.hidden = true;
    }

    const metaParts = [];
    if (res.seconds !== undefined) metaParts.push(`${res.seconds}s`);
    if (res.scanned_at) metaParts.push(res.scanned_at);
    if (res.scan_id) metaParts.push(`ID #${res.scan_id}`);
    $("evMetaLine").textContent = metaParts.join(" · ");

    $("evTargetLine").textContent =
      res.url || res.message_preview || res.filename || "Investigation Result";
    $("evSummaryLine").textContent = res.explanation || res.summary || "";

    // Indicators
    const inds = res.indicators || [];
    $("evIndCount").textContent = inds.length;
    const indList = $("evIndList");
    if (!inds.length) {
      indList.innerHTML = `<div class="ind-card"><div class="ind-reason">No phishing or brand-spoofing indicators triggered.</div></div>`;
    } else {
      indList.innerHTML = inds
        .map(
          (ind) => `
          <div class="ind-card">
            <div class="ind-head">
              <span class="ind-title">${escapeHtml(ind.name)}</span>
              <span class="ind-weight">+${escapeHtml(ind.weight ?? 0)} · ${escapeHtml((ind.severity || "low").toUpperCase())}</span>
            </div>
            <div class="ind-reason">${escapeHtml(ind.reason)}</div>
          </div>`
        )
        .join("");
    }

    // Recommendations
    const recs = res.recommendations || [];
    $("evRecsList").innerHTML = recs.map((r) => `<li>${escapeHtml(r)}</li>`).join("");
    $("evMethodNote").textContent = res.scoring_method || "";

    // URL Anatomy
    const urlBlock = $("evUrlEvidence");
    if (res.scan_type === "url") {
      urlBlock.hidden = false;
      $("evAnatUrl").textContent = res.url || "";
      $("evAnatProtocol").textContent = (res.protocol || "").toUpperCase();
      $("evAnatDomain").textContent = res.hostname || res.domain || "";
      $("evAnatRegDomain").textContent = res.registered_domain || "(None)";
      $("evAnatSubdomain").textContent = res.subdomain || "(None)";
      $("evAnatPath").textContent = res.path || "/";
    } else {
      urlBlock.hidden = true;
    }

    // OCR Block
    const ocrBlock = $("evOcrEvidence");
    if (res.scan_type === "image") {
      ocrBlock.hidden = false;
      $("evOcrText").textContent = res.extracted_text || "(No readable text detected)";
      $("evOcrLimitation").textContent = res.limitations || "";
    } else {
      ocrBlock.hidden = true;
    }

    // Extracted URLs
    const extBlock = $("evExtractedUrls");
    const extUrls = res.url_results || [];
    if (extUrls.length) {
      extBlock.hidden = false;
      $("evExtCount").textContent = extUrls.length;
      $("evExtList").innerHTML = extUrls
        .map((u) => {
          const uc = riskClass(u.risk_category);
          return `
            <div class="ext-card">
              <div class="ind-head">
                <span class="mono" style="word-break:break-all;">${escapeHtml(u.url)}</span>
                <span class="risk-badge ${uc}">${escapeHtml(u.risk_category)} (${u.risk_score})</span>
              </div>
              <div class="ind-reason">${escapeHtml(u.explanation)}</div>
            </div>`;
        })
        .join("");
    } else {
      extBlock.hidden = true;
    }

    $("evidenceWorkspace").hidden = false;
    $("evidenceWorkspace").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  // ------------------------------------------------------------------------
  // API Actions
  // ------------------------------------------------------------------------
  async function handleUrlScan(e) {
    e.preventDefault();
    const url = $("urlInput").value.trim();
    if (!url) return showError("Please enter a URL to analyze.");

    hideError();
    hideEvidence();
    setLoading(true, "Running ML + static URL heuristics...");
    try {
      const resp = await fetch("/api/analyze-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.valid) {
        return showError(data.error || data.message || "URL analysis failed.");
      }
      renderEvidence(data);
      refreshDashboard();
    } catch (_err) {
      showError("Network error while contacting the URL analysis API.");
    } finally {
      setLoading(false);
    }
  }

  async function handleBatchScan(e) {
    e.preventDefault();
    const lines = $("batchInput")
      .value.split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!lines.length) return showError("Please enter at least one URL (one per line).");

    hideError();
    hideEvidence();
    setLoading(true, `Scanning ${lines.length} URL(s) in batch...`);
    try {
      const resp = await fetch("/api/analyze-batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls: lines }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.valid) {
        return showError(data.error || "Batch scan failed.");
      }
      $("batchResultsWrap").hidden = false;
      $("batchCount").textContent = data.count;
      $("batchTableBody").innerHTML = (data.results || [])
        .map((r) => {
          if (!r.valid) {
            return `<tr><td class="mono">${escapeHtml(r.url || "Invalid")}</td><td colspan="4">${escapeHtml(r.message)}</td></tr>`;
          }
          const cls = riskClass(r.risk_category);
          return `
            <tr>
              <td class="mono" style="max-width:300px;word-break:break-all;">${escapeHtml(r.url)}</td>
              <td><span class="risk-badge ${cls}">${escapeHtml(r.risk_category)}</span></td>
              <td class="mono"><strong>${r.risk_score}</strong>/100</td>
              <td class="mono">${r.ml_score != null ? r.ml_score + "%" : "—"}</td>
              <td>${r.indicators_count}</td>
            </tr>`;
        })
        .join("");
      refreshDashboard();
    } catch (_err) {
      showError("Network error while running batch scan.");
    } finally {
      setLoading(false);
    }
  }

  async function handleMessageScan(e) {
    e.preventDefault();
    const message = $("messageInput").value.trim();
    if (!message) return showError("Please paste a message or text snippet to analyze.");

    hideError();
    hideEvidence();
    setLoading(true, "Running NLP ML + social-engineering checks...");
    try {
      const resp = await fetch("/api/analyze-message", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message }),
      });
      const data = await resp.json();
      if (!resp.ok || !data.valid) {
        return showError(data.error || data.message || "Message analysis failed.");
      }
      renderEvidence(data);
      refreshDashboard();
    } catch (_err) {
      showError("Network error while contacting the message analysis API.");
    } finally {
      setLoading(false);
    }
  }

  async function handleImageScan(e) {
    e.preventDefault();
    if (!state.selectedFile) return showError("Please select or drop a screenshot image first.");

    hideError();
    hideEvidence();
    setLoading(true, "Preprocessing image with OpenCV & extracting OCR text...");
    try {
      const fd = new FormData();
      fd.append("image", state.selectedFile);
      const resp = await fetch("/api/analyze-image", { method: "POST", body: fd });
      const rawText = await resp.text();
      let data = null;
      try {
        data = rawText ? JSON.parse(rawText) : null;
      } catch (_parseErr) {
        data = null;
      }
      if (!resp.ok || !data || !data.valid) {
        return showError((data && (data.error || data.message)) || `OCR server error (HTTP ${resp.status}). Please retry.`);
      }
      renderEvidence(data);
      refreshDashboard();
    } catch (_err) {
      showError("Network error while uploading image for OCR.");
    } finally {
      setLoading(false);
    }
  }

  // ------------------------------------------------------------------------
  // Dashboard, Health, History & About
  // ------------------------------------------------------------------------
  async function refreshDashboard() {
    try {
      const [healthRes, histRes] = await Promise.all([
        fetch("/api/health"),
        fetch("/api/history?limit=8"),
      ]);

      if (healthRes.ok) {
        const h = await healthRes.json();
        const mlOk = Boolean(h.ml_available);
        $("topbarMlLabel").textContent = mlOk ? "ML + Heuristics Active" : "Heuristics Mode";
        $("mlUrlDot").className = `dot ${mlOk ? "dot-low" : "dot-med"}`;
        $("mlUrlStatus").textContent = mlOk ? "Ready (95% Unseen)" : "Unavailable";
        $("mlMsgDot").className = `dot ${mlOk ? "dot-low" : "dot-med"}`;
        $("mlMsgStatus").textContent = mlOk ? "Ready (TF-IDF)" : "Unavailable";

        const ocrOk = Boolean(h.ocr_available);
        $("ocrDot").className = `dot ${ocrOk ? "dot-low" : "dot-med"}`;
        $("ocrStatusText").textContent = h.ocr_engine || (ocrOk ? "Available" : "Unavailable");
        $("ocrMissingNotice").hidden = ocrOk;

        $("dbDot").className = `dot ${h.database_ready ? "dot-low" : "dot-high"}`;
        $("dbStatusText").textContent = h.database_ready ? "Connected (WAL)" : "Error";
      }

      if (histRes.ok) {
        const data = await histRes.json();
        const s = data.stats || {};
        const total = s.total_scans || 0;
        $("statTotal").textContent = total;
        $("statHigh").textContent = s.high_risk || 0;
        $("statMedium").textContent = s.medium_risk || 0;
        $("statLow").textContent = s.low_risk || 0;
        $("statAvgScore").textContent =
          s.average_score != null ? `Avg Risk: ${s.average_score}/100` : "Avg Risk: —";
        $("lastScanTag").textContent = s.last_scan_at ? `Last: ${s.last_scan_at}` : "Last: —";

        $("legHigh").textContent = s.high_risk || 0;
        $("legMed").textContent = s.medium_risk || 0;
        $("legLow").textContent = s.low_risk || 0;

        if (total > 0) {
          $("distHigh").style.width = `${((s.high_risk || 0) / total) * 100}%`;
          $("distMed").style.width = `${((s.medium_risk || 0) / total) * 100}%`;
          $("distLow").style.width = `${((s.low_risk || 0) / total) * 100}%`;
        } else {
          $("distHigh").style.width = "0%";
          $("distMed").style.width = "0%";
          $("distLow").style.width = "0%";
        }

        const items = data.items || [];
        $("recentEmpty").hidden = items.length > 0;
        $("recentTableBody").innerHTML = items
          .map((item) => {
            const cls = riskClass(item.risk_category);
            return `
              <tr>
                <td class="mono">${escapeHtml((item.created || "").slice(0, 16))}</td>
                <td><span class="mode-badge">${escapeHtml(item.scan_type)}</span></td>
                <td><span class="risk-badge ${cls}">${escapeHtml(item.risk_category)}</span></td>
                <td class="mono">${item.score ?? 0} ${item.ml_score != null ? `<small style="color:var(--accent)">(${item.ml_score}%)</small>` : ""}</td>
                <td style="max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(item.target_preview)}</td>
                <td><button type="button" class="btn btn-secondary btn-sm" onclick="window.__pgViewScan(${item.id})">Inspect</button></td>
              </tr>`;
          })
          .join("");
      }
    } catch (_e) {}
  }

  async function loadHistory() {
    const q = $("historySearchInput")?.value.trim() || "";
    const type = $("historyTypeFilter")?.value || "";
    const risk = $("historyRiskFilter")?.value || "";

    const params = new URLSearchParams({ limit: "100" });
    if (q) params.set("q", q);
    if (type) params.set("type", type);
    if (risk) params.set("risk", risk);

    try {
      const resp = await fetch(`/api/history?${params.toString()}`);
      if (!resp.ok) return;
      const data = await resp.json();
      const items = data.items || [];
      $("historyEmpty").hidden = items.length > 0;
      $("historyTableBody").innerHTML = items
        .map((item) => {
          const cls = riskClass(item.risk_category);
          return `
            <tr>
              <td class="mono">#${item.id}</td>
              <td class="mono">${escapeHtml(item.created || "")}</td>
              <td><span class="mode-badge">${escapeHtml(item.scan_type)}</span></td>
              <td style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(item.target_preview)}</td>
              <td class="mono"><strong>${item.score ?? 0}</strong>/100</td>
              <td class="mono">${item.ml_score != null ? item.ml_score + "%" : "—"}</td>
              <td><span class="risk-badge ${cls}">${escapeHtml(item.risk_category)}</span></td>
              <td style="display:flex;gap:6px;">
                <button type="button" class="btn btn-secondary btn-sm" onclick="window.__pgViewScan(${item.id})">View</button>
                <button type="button" class="btn btn-danger btn-sm" onclick="window.__pgDeleteScan(${item.id})">Delete</button>
              </td>
            </tr>`;
        })
        .join("");
    } catch (_e) {}
  }

  async function loadAboutInfo() {
    try {
      const [brandsRes, modelRes] = await Promise.all([
        fetch("/api/brands"),
        fetch("/api/model-info"),
      ]);
      if (brandsRes.ok) {
        const b = await brandsRes.json();
        $("aboutBrandCount").textContent = b.count || 0;
        $("aboutBrandsList").innerHTML = (b.brands || [])
          .map((br) => `<span class="brand-tag">${escapeHtml(br.display_name)}</span>`)
          .join("");
      }
      if (modelRes.ok) {
        const m = await modelRes.json();
        if (!m.ml_available) {
          $("aboutModelInfo").innerHTML = `<div class="model-card">ML models disabled (${escapeHtml(m.reason || "unavailable")}).</div>`;
        } else {
          $("aboutModelInfo").innerHTML = `
            <div class="model-card">
              <div class="ind-head"><span class="ind-title">URL Phishing Classifier</span><span class="ml-badge">${m.url_model?.n_estimators || 200} Trees</span></div>
              <div class="ind-reason">${escapeHtml(m.url_model?.model_type)} · ${m.url_model?.feature_count} features · Trained: ${m.url_model?.model_trained ? "Yes" : "No"}</div>
            </div>
            <div class="model-card">
              <div class="ind-head"><span class="ind-title">Message NLP Classifier</span><span class="ml-badge">${m.message_model?.max_features || 3000} Features</span></div>
              <div class="ind-reason">${escapeHtml(m.message_model?.model_type)} · Trained: ${m.message_model?.model_trained ? "Yes" : "No"}</div>
            </div>`;
        }
      }
    } catch (_e) {}
  }

  // ------------------------------------------------------------------------
  // Modals & History Row Actions
  // ------------------------------------------------------------------------
  window.__pgViewScan = async function (scanId) {
    try {
      const resp = await fetch(`/api/history/${scanId}`);
      if (!resp.ok) return;
      const item = await resp.json();
      const cls = riskClass(item.risk_category);
      $("detailModalBody").innerHTML = `
        <div class="badge-row" style="margin-bottom:10px;">
          <span class="risk-badge ${cls}">${escapeHtml(item.risk_category)} (${item.risk_score ?? item.score ?? 0}/100)</span>
          <span class="mode-badge">${escapeHtml(item.scan_type)}</span>
          ${item.ml_score != null ? `<span class="ml-badge">ML: ${item.ml_score}%</span>` : ""}
        </div>
        <p style="font-weight:700;word-break:break-all;margin-bottom:8px;">${escapeHtml(item.url || item.message_preview || item.filename || "")}</p>
        <p style="color:var(--text-secondary);margin-bottom:14px;">${escapeHtml(item.explanation || item.summary || "")}</p>
        <div class="section-label">Indicators (${(item.indicators || []).length})</div>
        <div class="indicator-stack">
          ${(item.indicators || []).map((i) => `<div class="ind-card"><div class="ind-head"><span class="ind-title">${escapeHtml(i.name)}</span><span class="ind-weight">+${i.weight}</span></div><div class="ind-reason">${escapeHtml(i.reason)}</div></div>`).join("") || "<div class='ind-card'>None</div>"}
        </div>`;
      $("detailModal").hidden = false;
    } catch (_e) {}
  };

  window.__pgDeleteScan = function (scanId) {
    openConfirm(`Delete scan record #${scanId}?`, async () => {
      await fetch(`/api/history/${scanId}`, { method: "DELETE" });
      loadHistory();
      refreshDashboard();
    });
  };

  function openConfirm(message, onConfirm) {
    state.confirmCallback = onConfirm;
    $("confirmModalMessage").textContent = message;
    $("confirmModal").hidden = false;
  }

  // ------------------------------------------------------------------------
  // Event Wiring
  // ------------------------------------------------------------------------
  function initEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchView(btn.getAttribute("data-nav"), btn.getAttribute("data-mode"));
      });
    });

    document.querySelectorAll(".mode-tab").forEach((tab) => {
      tab.addEventListener("click", () => switchMode(tab.getAttribute("data-mode")));
    });

    $("topbarInvestigateBtn")?.addEventListener("click", () => switchView("investigation", "url"));
    $("overviewNewBtn")?.addEventListener("click", () => switchView("investigation", "url"));
    $("overviewHistoryBtn")?.addEventListener("click", () => switchView("history"));

    $("collapseSidebarBtn")?.addEventListener("click", () => {
      $("sidebar").classList.toggle("collapsed");
    });

    $("mobileMenuBtn")?.addEventListener("click", () => {
      $("sidebar").classList.add("mobile-open");
      $("sidebarBackdrop").classList.add("active");
    });

    $("sidebarBackdrop")?.addEventListener("click", () => {
      $("sidebar").classList.remove("mobile-open");
      $("sidebarBackdrop").classList.remove("active");
    });

    // Settings & Modals
    $("openSettingsBtn")?.addEventListener("click", () => ($("settingsModal").hidden = false));
    $("topbarSettingsBtn")?.addEventListener("click", () => ($("settingsModal").hidden = false));
    $("closeSettingsBtn")?.addEventListener("click", () => ($("settingsModal").hidden = true));
    $("doneSettingsBtn")?.addEventListener("click", () => ($("settingsModal").hidden = true));
    $("closeDetailBtn")?.addEventListener("click", () => ($("detailModal").hidden = true));
    $("closeEvidenceBtn")?.addEventListener("click", hideEvidence);

    $("confirmCancelBtn")?.addEventListener("click", () => {
      $("confirmModal").hidden = true;
      state.confirmCallback = null;
    });
    $("confirmOkBtn")?.addEventListener("click", async () => {
      $("confirmModal").hidden = true;
      if (state.confirmCallback) await state.confirmCallback();
      state.confirmCallback = null;
    });

    // Forms
    $("urlForm")?.addEventListener("submit", handleUrlScan);
    $("urlClearBtn")?.addEventListener("click", () => {
      $("urlInput").value = "";
      hideError();
      hideEvidence();
    });

    $("batchForm")?.addEventListener("submit", handleBatchScan);
    $("batchClearBtn")?.addEventListener("click", () => {
      $("batchInput").value = "";
      $("batchResultsWrap").hidden = true;
      hideError();
    });

    $("messageForm")?.addEventListener("submit", handleMessageScan);
    $("messageClearBtn")?.addEventListener("click", () => {
      $("messageInput").value = "";
      hideError();
      hideEvidence();
    });

    // Quick sample buttons
    document.querySelectorAll(".url-sample").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("urlInput").value = btn.getAttribute("data-url") || "";
      });
    });
    document.querySelectorAll(".msg-sample").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("messageInput").value = btn.getAttribute("data-msg") || "";
      });
    });

    // Image upload & drag-drop
    const imageInput = $("imageInput");
    const dropzone = $("imageDropzone");
    function setSelectedFile(file) {
      if (!file) return;
      state.selectedFile = file;
      $("imageFileName").textContent = file.name;
      $("imageFileSize").textContent = formatBytes(file.size);
      const reader = new FileReader();
      reader.onload = (ev) => {
        $("imagePreviewImg").src = ev.target.result;
        $("dropzoneIdle").hidden = true;
        $("imagePreviewWrap").hidden = false;
      };
      reader.readAsDataURL(file);
    }

    imageInput?.addEventListener("change", () => setSelectedFile(imageInput.files[0]));
    dropzone?.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone?.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone?.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer.files[0]) setSelectedFile(e.dataTransfer.files[0]);
    });

    $("imageForm")?.addEventListener("submit", handleImageScan);
    $("imageClearBtn")?.addEventListener("click", () => {
      state.selectedFile = null;
      imageInput.value = "";
      $("dropzoneIdle").hidden = false;
      $("imagePreviewWrap").hidden = true;
      hideError();
      hideEvidence();
    });

    // History filters & clear
    $("refreshHistoryBtn")?.addEventListener("click", loadHistory);
    $("historyTypeFilter")?.addEventListener("change", loadHistory);
    $("historyRiskFilter")?.addEventListener("change", loadHistory);
    $("historySearchInput")?.addEventListener("input", () => {
      clearTimeout(state.historyTimer);
      state.historyTimer = setTimeout(loadHistory, 220);
    });

    $("clearHistoryBtn")?.addEventListener("click", () => {
      openConfirm("Clear all saved scan history from SQLite?", async () => {
        await fetch("/api/history", { method: "DELETE" });
        loadHistory();
        refreshDashboard();
      });
    });
  }

  // ------------------------------------------------------------------------
  // Bootstrap
  // ------------------------------------------------------------------------
  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initEvents();
    initShowcase();
    refreshDashboard();
  });
})();
