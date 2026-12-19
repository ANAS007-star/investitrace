/* InvestiTrace — Interactive Forensic Correlation Workstation */

(() => {
  "use strict";

  const state = {
    data: null,
    activeTab: "assessment",
    filters: {
      search: "",
      source: "all",
      status: "all",
      windowOnly: false,
    },
    highlightedEventId: null,
    aiStatus: null,
    aiBrief: null,
    chatHistory: [],
  };

  // ---------- Helpers ----------
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatTime(iso) {
    if (!iso || iso.length < 16) return iso || "";
    return iso.slice(11, 19);
  }
  function formatTimeShort(iso) {
    if (!iso || iso.length < 16) return iso || "";
    return iso.slice(11, 16);
  }
  function formatDate(iso) {
    if (!iso || iso.length < 10) return "";
    return iso.slice(0, 10);
  }
  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }
  function formatDelta(sec) {
    if (sec === null || sec === undefined) return "";
    const abs = Math.round(Math.abs(sec));
    if (abs < 60) return `+${abs}s`;
    const m = Math.floor(abs / 60);
    const s = abs % 60;
    if (m < 60) return s ? `+${m}m ${s}s` : `+${m}m`;
    const h = Math.floor(m / 60);
    const rm = m % 60;
    return rm ? `+${h}h ${rm}m` : `+${h}h`;
  }

  function showToast(msg, kind = "ok") {
    const el = $("#toast");
    el.textContent = msg;
    el.className = `toast ${kind === "err" ? "toast-err" : "toast-ok"}`;
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.add("hidden"), 3200);
  }

  async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  // ---------- Tabs ----------
  function switchTab(tabName) {
    state.activeTab = tabName;
    $$(".tab").forEach((btn) => btn.classList.toggle("active", btn.dataset.tab === tabName));
    $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
    if (tabName === "report" && state.data) renderReport();
  }

  function jumpToEvent(eventId) {
    if (!eventId) return;
    state.filters = { search: "", source: "all", status: "all", windowOnly: false };
    syncFilterUI();
    state.highlightedEventId = eventId;
    switchTab("timeline");
    renderTimeline();
    requestAnimationFrame(() => {
      const node = document.getElementById(`ev-card-${eventId}`);
      if (node) {
        node.scrollIntoView({ behavior: "smooth", block: "center" });
        const det = node.querySelector("details");
        if (det) det.open = true;
      }
      setTimeout(() => {
        state.highlightedEventId = null;
        if (node) node.classList.remove("highlight");
      }, 2600);
    });
  }

  // ---------- Master Render ----------
  function setData(data) {
    state.data = data;
    if (data.ai_status) state.aiStatus = data.ai_status;
    renderHeader();
    renderAIStatus();
    renderAssessment();
    renderSwimlane();
    renderTimeline();
    renderEvidenceVault();
    renderReport();
  }

  function renderAIStatus() {
    const st = state.aiStatus;
    if (!st) return;
    const pill = $("#btn-ai-settings");
    const badge = $("#ai-mode-badge");
    const label = st.is_live_llm
      ? `${st.active_provider === "gemini" ? "Gemini" : "LLM"} Live`
      : "Local AI";
    $("#ai-pill-label").textContent = label;
    pill.classList.toggle("live", Boolean(st.is_live_llm));
    if (badge) {
      badge.textContent = st.label;
      badge.classList.toggle("live", Boolean(st.is_live_llm));
    }
  }

  function formatAITextWithCitations(text) {
    // Safe HTML-escaped mini-markdown renderer with clickable [EV-xxx] badges
    let s = esc(text);
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/`([^`]+)`/g, `<code class="mono" style="font-size:11.5px;">$1</code>`);
    s = s.replace(/\*([^*]+)\*/g, "<em>$1</em>");
    s = s.replace(/\b(EV-\d{3}(?:-E\d{2})?)\b/g, (m) => {
      return `<span class="ai-cite" data-cite-ev="${m}" title="Jump to ${m}">${m}</span>`;
    });
    return s;
  }

  function formatChatMarkdown(text) {
    const lines = String(text || "").split("\n");
    let html = "";
    let inList = false;
    for (const raw of lines) {
      const ln = raw.trim();
      if (ln.startsWith("- ") || ln.startsWith("* ")) {
        if (!inList) { html += `<ul style="margin:6px 0;padding-left:18px;">`; inList = true; }
        html += `<li>${formatAITextWithCitations(ln.slice(2))}</li>`;
      } else {
        if (inList) { html += `</ul>`; inList = false; }
        if (ln) html += `<p style="margin:4px 0;">${formatAITextWithCitations(ln)}</p>`;
      }
    }
    if (inList) html += `</ul>`;
    return html || formatAITextWithCitations(text);
  }

  function bindCitationClicks(root) {
    root.querySelectorAll("[data-cite-ev]").forEach((el) =>
      el.addEventListener("click", () => {
        const ref = el.dataset.citeEv;
        if (ref.includes("-E")) {
          jumpToEvent(ref);
        } else {
          state.filters = { search: ref, source: "all", status: "all", windowOnly: false };
          syncFilterUI();
          switchTab("timeline");
          renderTimeline();
        }
      })
    );
  }

  function renderAIBrief(res) {
    const statusEl = $("#ai-brief-status");
    const bodyEl = $("#ai-brief-content");
    if (!res || !res.brief) return;
    const b = res.brief;
    const cit = res.citations || {};
    const ok = cit.all_verified !== false;
    const citedCount = (cit.cited_evidence_ids || []).length + (cit.cited_event_ids || []).length;
    statusEl.className = `ai-audit-bar ${ok && !res.fallback_note ? "" : "warn"}`;
    statusEl.innerHTML = `
      <span>Mode: <strong class="mono">${esc(res.mode)}</strong></span>
      <span>·</span>
      <span>${ok ? `✓ Grounding check passed (${citedCount} verified citation(s))` : `⚠ Unverified refs: ${esc((cit.unknown_evidence_ids || []).join(", "))}`}</span>
      ${res.fallback_note ? `<span style="display:block;width:100%;font-size:11px;">${esc(res.fallback_note)}</span>` : ""}
    `;
    const listHtml = (arr) =>
      `<ul>${(arr || []).map((item) => `<li>${formatAITextWithCitations(item)}</li>`).join("")}</ul>`;

    bodyEl.innerHTML = `
      <div class="ai-section">
        <h3>Executive Summary</h3>
        <p style="margin:0;">${formatAITextWithCitations(b.executive_summary || "")}</p>
      </div>
      <div class="ai-section corr">
        <h3>Key Corroborations</h3>
        ${listHtml(b.key_corroborations)}
      </div>
      <div class="ai-section contra">
        <h3>Key Contradictions &amp; Anomalies</h3>
        ${listHtml(b.key_contradictions)}
      </div>
      <div class="ai-section alt">
        <h3>Alternative Hypotheses (Objective Review)</h3>
        ${listHtml(b.alternative_hypotheses)}
      </div>
      <div class="ai-section">
        <h3>Recommended Next Steps</h3>
        ${listHtml(b.recommended_next_steps)}
      </div>
      <div class="disclaimer-box" style="margin-top:0;">${esc(res.disclaimer || "")}</div>
    `;
    bindCitationClicks(bodyEl);
  }

  function renderChatLog() {
    const log = $("#ai-chat-log");
    if (!state.chatHistory.length) {
      log.innerHTML = `<div class="empty-state" style="padding:24px 12px;">Ask any question about this case's timeline, conflicts, timezone conversions, or chain-of-custody hashes.</div>`;
      return;
    }
    log.innerHTML = state.chatHistory
      .map((m) => {
        if (m.role === "user") {
          return `<div class="chat-msg user">${esc(m.content)}</div>`;
        }
        const cit = m.citations || {};
        const verifiedCount = (cit.cited_evidence_ids || []).length + (cit.cited_event_ids || []).length;
        const auditText = verifiedCount
          ? (cit.all_verified ? `✓ ${verifiedCount} citation(s) verified` : `⚠ Check citations`)
          : "Case context grounded";
        return `
          <div class="chat-msg assistant">
            <div>${formatChatMarkdown(m.content)}</div>
            <div class="chat-meta">
              <span class="mono">${esc(m.mode || "local")}</span>
              <span>· ${esc(auditText)}</span>
              ${m.fallback_note ? `<span style="color:var(--warn);">· ${esc(m.fallback_note)}</span>` : ""}
            </div>
          </div>
        `;
      })
      .join("");
    bindCitationClicks(log);
    log.scrollTop = log.scrollHeight;
  }

  function renderHeader() {
    const { case: c, evidence, timeline, sample_cases } = state.data;
    $("#nav-case-id").textContent = c.case_id;
    $("#nav-case-title").textContent = c.title;
    $("#tab-count-events").textContent = timeline.length;
    $("#tab-count-evidence").textContent = evidence.length;

    const sel = $("#case-select");
    const opts = [
      ...(sample_cases || []).map(
        (s) => `<option value="sample:${esc(s.slug)}">${esc(s.case_id)} — ${esc(s.title)}</option>`
      ),
    ];
    sel.innerHTML = opts.join("") || `<option value="">Active Case</option>`;
    const match = (sample_cases || []).find((s) => s.case_id === c.case_id);
    if (match) sel.value = `sample:${match.slug}`;
  }

  // ---------- Assessment Tab ----------
  function renderAssessment() {
    const { claim, evidence, assessment } = state.data;
    const banner = $("#verdict-banner");
    banner.className = "verdict-banner";
    const vMap = {
      CORROBORATED: { cls: "verdict-corroborated", stroke: "var(--good)" },
      CONTRADICTED: { cls: "verdict-contradicted", stroke: "var(--bad)" },
      PARTIALLY_SUPPORTED: { cls: "verdict-partial", stroke: "var(--warn)" },
      INSUFFICIENT_EVIDENCE: { cls: "verdict-insufficient", stroke: "var(--text-dim)" },
    };
    const vm = vMap[assessment.verdict] || vMap.INSUFFICIENT_EVIDENCE;
    banner.classList.add(vm.cls);

    $("#verdict-label").textContent = assessment.verdict_label;
    $("#verdict-pill").textContent = assessment.verdict;
    $("#verdict-summary").textContent = assessment.executive_summary;

    const maxW = Math.max(assessment.support_weight, assessment.contradiction_weight, 3);
    $("#support-weight-val").textContent = assessment.support_weight.toFixed(2);
    $("#contra-weight-val").textContent = assessment.contradiction_weight.toFixed(2);
    $("#coverage-val").textContent = `${assessment.coverage_percent}%`;
    $("#support-bar").style.width = `${Math.min(100, (assessment.support_weight / maxW) * 100)}%`;
    $("#contra-bar").style.width = `${Math.min(100, (assessment.contradiction_weight / maxW) * 100)}%`;
    $("#coverage-bar").style.width = `${assessment.coverage_percent}%`;

    const circ = 2 * Math.PI * 46;
    const score = Math.max(0, Math.min(100, assessment.confidence_score));
    const fg = $("#score-ring-fg");
    fg.style.stroke = vm.stroke;
    fg.setAttribute("stroke-dasharray", circ.toFixed(1));
    fg.setAttribute("stroke-dashoffset", (circ * (1 - score / 100)).toFixed(1));
    $("#score-value").textContent = score;

    // KPIs
    const intactCount = evidence.filter((e) => e.integrity_ok).length;
    $("#kpi-evidence").textContent = evidence.length;
    $("#kpi-integrity").textContent = evidence.length
      ? `${intactCount}/${evidence.length} SHA-256 verified`
      : "No files ingested";
    $("#kpi-events").textContent = assessment.stats.total_events;
    $("#kpi-inwindow").textContent = `${assessment.stats.in_window_events} in claim window`;
    $("#kpi-corr").textContent = assessment.stats.corroborating_count;
    $("#kpi-sources").textContent = `${assessment.stats.unique_corroborating_sources} independent source type(s)`;
    $("#kpi-contra").textContent = assessment.stats.contradicting_count;
    $("#kpi-gaps").textContent = `${assessment.stats.gap_count} timeline gap(s)`;

    // Findings
    $("#findings-count").textContent = assessment.findings.length;
    const fList = $("#findings-list");
    if (!assessment.findings.length) {
      fList.innerHTML = `<div class="empty-state">No notable correlation findings yet. Upload evidence files or set a claim window.</div>`;
    } else {
      fList.innerHTML = assessment.findings
        .map((f) => {
          const evRef = (f.evidence_ids || []).map((id) => `<span class="meta-pill mono">${esc(id)}</span>`).join("");
          const tsRef = f.timestamp_iso ? `<span class="meta-pill mono">${formatTimeShort(f.timestamp_iso)}</span>` : "";
          const clickAttr = f.event_ids && f.event_ids.length ? `data-jump-ev="${esc(f.event_ids[0])}"` : "";
          return `
            <div class="finding-item sev-${esc(f.severity)}" ${clickAttr}>
              <div class="finding-top">
                <div class="finding-title">${esc(f.title)}</div>
                <span class="finding-cat">${esc(f.category.replace("_", " "))}</span>
              </div>
              <p class="finding-detail">${esc(f.detail)}</p>
              <div class="finding-meta">${tsRef}${evRef}</div>
            </div>
          `;
        })
        .join("");
      fList.querySelectorAll("[data-jump-ev]").forEach((el) =>
        el.addEventListener("click", () => jumpToEvent(el.dataset.jumpEv))
      );
    }

    // Methodology
    const meth = assessment.methodology || {};
    const weightsHtml = Object.entries(meth.source_weights || {})
      .map(([k, v]) => `<span class="weight-tag mono">${esc(k)}: ${Number(v).toFixed(2)}</span>`)
      .join("");
    const rationaleHtml = (assessment.rationale_lines || []).map((l) => `<li>${esc(l)}</li>`).join("");
    $("#methodology-content").innerHTML = `
      <p>${esc(meth.formula || "")}</p>
      <div class="weight-grid">${weightsHtml}</div>
      <ul style="margin:6px 0 0;padding-left:18px;">${rationaleHtml}</ul>
    `;
    $("#disclaimer-box").textContent = assessment.disclaimer;

    // Populate Claim Form
    $("#cl-statement").value = claim.statement || "";
    $("#cl-date").value = claim.date || "";
    $("#cl-start").value = claim.start_time || "";
    $("#cl-end").value = claim.end_time || "";
    $("#cl-location").value = claim.location || "";
    $("#cl-subject").value = claim.subject || "";
    $("#cl-aliases").value = (claim.location_aliases || []).join(", ");
    $("#cl-negated").value = (claim.negated_terms || []).join(", ");
    $("#cl-keywords").value = (claim.keywords || []).join(", ");
    $("#cl-tz").value = claim.timezone_offset || "+05:30";
    $("#cl-buffer").value = claim.window_buffer_minutes ?? 15;
    $("#cl-gap").value = claim.gap_threshold_minutes ?? 30;
    $("#cl-lat").value = claim.reference_lat ?? "";
    $("#cl-lon").value = claim.reference_lon ?? "";
    $("#cl-radius").value = claim.max_location_radius_km ?? 1.5;
  }

  // ---------- Interactive SVG Swimlane ----------
  function renderSwimlane() {
    const container = $("#swimlane-container");
    const events = state.data.timeline || [];
    const cw = state.data.assessment.claim_window || {};
    if (!events.length) {
      container.innerHTML = `<div class="empty-state">Swimlane will appear once timestamped evidence is ingested.</div>`;
      return;
    }

    const lanes = ["message", "wifi", "receipt", "photo", "log"].filter(
      (l) => l !== "log" || events.some((e) => e.source_type === "log" || e.source_type === "unknown")
    );
    const laneLabels = {
      message: "Messages",
      wifi: "Wi-Fi Logs",
      receipt: "Receipts",
      photo: "Photos / EXIF",
      log: "System Logs",
    };

    const epochs = events.map((e) => e.timestamp_epoch);
    let minE = Math.min(...epochs);
    let maxE = Math.max(...epochs);
    const cwStart = cw.start_iso ? Date.parse(cw.start_iso) / 1000 : null;
    const cwEnd = cw.end_iso ? Date.parse(cw.end_iso) / 1000 : null;
    if (cwStart !== null) minE = Math.min(minE, cwStart);
    if (cwEnd !== null) maxE = Math.max(maxE, cwEnd);
    const pad = Math.max(300, (maxE - minE) * 0.08);
    minE -= pad;
    maxE += pad;
    const span = Math.max(60, maxE - minE);

    const W = 980;
    const leftM = 112;
    const rightM = 28;
    const topM = 30;
    const rowH = 38;
    const H = topM + lanes.length * rowH + 26;
    const plotW = W - leftM - rightM;
    const xOf = (ep) => leftM + ((ep - minE) / span) * plotW;

    const statusColor = {
      corroborates: "#10b981",
      contradicts: "#f43f5e",
      partial: "#f59e0b",
      context: "#64748b",
    };

    // Claim window shading
    let windowRect = "";
    if (cwStart !== null && cwEnd !== null) {
      const x1 = xOf(cwStart);
      const x2 = xOf(cwEnd);
      windowRect = `
        <rect x="${x1.toFixed(1)}" y="${topM - 10}" width="${Math.max(4, x2 - x1).toFixed(1)}" height="${lanes.length * rowH + 10}"
              fill="rgba(56, 189, 248, 0.09)" stroke="rgba(56, 189, 248, 0.45)" stroke-dasharray="4 3" rx="4" />
        <text x="${((x1 + x2) / 2).toFixed(1)}" y="${topM - 15}" text-anchor="middle"
              fill="#38bdf8" font-size="10.5" font-weight="600">
          Claim Window (${formatTimeShort(cw.start_iso)}–${formatTimeShort(cw.end_iso)})
        </text>
      `;
    }

    // Gap highlights
    const gapRects = (state.data.assessment.gaps || [])
      .map((g) => {
        const x1 = xOf(Date.parse(g.start_iso) / 1000);
        const x2 = xOf(Date.parse(g.end_iso) / 1000);
        return `<rect x="${x1.toFixed(1)}" y="${topM - 4}" width="${Math.max(2, x2 - x1).toFixed(1)}" height="${lanes.length * rowH + 2}"
                      fill="rgba(245, 158, 11, 0.08)" stroke="rgba(245, 158, 11, 0.28)" stroke-dasharray="2 3" />`;
      })
      .join("");

    // Lane tracks
    const laneSvg = lanes
      .map((l, i) => {
        const y = topM + i * rowH + rowH / 2;
        return `
          <line x1="${leftM}" y1="${y}" x2="${W - rightM}" y2="${y}" stroke="currentColor" stroke-opacity="0.14" stroke-width="1"/>
          <text x="${leftM - 12}" y="${y + 4}" text-anchor="end" fill="currentColor" fill-opacity="0.72" font-size="11.5" font-weight="500">${laneLabels[l]}</text>
        `;
      })
      .join("");

    // Time ticks
    const tickCount = 6;
    const tzOffsetStr = state.data.claim.timezone_offset || "+05:30";
    const tzMins = parseTzOffsetMinutes(tzOffsetStr);
    const ticksSvg = Array.from({ length: tickCount + 1 }, (_, idx) => {
      const ep = minE + (span * idx) / tickCount;
      const x = xOf(ep);
      const localDate = new Date((ep + tzMins * 60) * 1000);
      const hh = String(localDate.getUTCHours()).padStart(2, "0");
      const mm = String(localDate.getUTCMinutes()).padStart(2, "0");
      return `
        <line x1="${x.toFixed(1)}" y1="${topM + lanes.length * rowH}" x2="${x.toFixed(1)}" y2="${topM + lanes.length * rowH + 5}" stroke="currentColor" stroke-opacity="0.25"/>
        <text x="${x.toFixed(1)}" y="${topM + lanes.length * rowH + 18}" text-anchor="middle" fill="currentColor" fill-opacity="0.55" font-size="10.5" font-family="ui-monospace,monospace">${hh}:${mm}</text>
      `;
    }).join("");

    // Nodes
    const nodesSvg = events
      .map((ev) => {
        const laneKey = lanes.includes(ev.source_type) ? ev.source_type : "log";
        const idx = lanes.indexOf(laneKey);
        const cx = xOf(ev.timestamp_epoch);
        const cy = topM + idx * rowH + rowH / 2;
        const fill = statusColor[ev.correlation_status] || "#64748b";
        const tip = `${formatTime(ev.timestamp_iso)} — ${ev.source_file}\n${ev.summary}\n[${ev.correlation_status.toUpperCase()}] ${ev.correlation_reason}`;
        return `
          <g class="swimlane-node" data-node-ev="${esc(ev.event_id)}">
            <title>${esc(tip)}</title>
            <circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="7" fill="${fill}" stroke="#0c1016" stroke-width="2" />
          </g>
        `;
      })
      .join("");

    container.innerHTML = `
      <svg class="swimlane-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Evidence swimlane timeline">
        ${windowRect}
        ${gapRects}
        ${laneSvg}
        ${ticksSvg}
        ${nodesSvg}
      </svg>
    `;
    container.querySelectorAll("[data-node-ev]").forEach((g) =>
      g.addEventListener("click", () => jumpToEvent(g.dataset.nodeEv))
    );
  }

  function parseTzOffsetMinutes(offsetStr) {
    const m = String(offsetStr || "+00:00").match(/^([+-])(\d{1,2}):?(\d{2})$/);
    if (!m) return 0;
    const sign = m[1] === "+" ? 1 : -1;
    return sign * (parseInt(m[2], 10) * 60 + parseInt(m[3], 10));
  }

  // ---------- Timeline Tab ----------
  function syncFilterUI() {
    $("#tl-search").value = state.filters.search;
    $("#tl-window-only").checked = state.filters.windowOnly;
    $$("[data-src]").forEach((c) => c.classList.toggle("active", c.dataset.src === state.filters.source));
    $$("[data-status]").forEach((c) => c.classList.toggle("active", c.dataset.status === state.filters.status));
  }

  function renderTimeline() {
    const container = $("#timeline-stream");
    const allEvents = state.data.timeline || [];
    const cw = state.data.assessment.claim_window || {};
    const bufStart = cw.buffered_start_iso ? Date.parse(cw.buffered_start_iso) / 1000 : null;
    const bufEnd = cw.buffered_end_iso ? Date.parse(cw.buffered_end_iso) / 1000 : null;
    const q = state.filters.search.trim().toLowerCase();

    const filtered = allEvents.filter((ev) => {
      if (state.filters.source !== "all" && ev.source_type !== state.filters.source) return false;
      if (state.filters.status !== "all" && ev.correlation_status !== state.filters.status) return false;
      if (state.filters.windowOnly && bufStart !== null && bufEnd !== null) {
        if (ev.timestamp_epoch < bufStart || ev.timestamp_epoch > bufEnd) return false;
      }
      if (q) {
        const hay = `${ev.event_id} ${ev.evidence_id} ${ev.source_file} ${ev.summary} ${ev.location} ${ev.actor} ${ev.device} ${ev.raw_snippet}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      container.innerHTML = `<div class="empty-state">No timeline events match the current filters.</div>`;
      return;
    }

    const gaps = state.data.assessment.gaps || [];
    let html = "";
    filtered.forEach((ev, idx) => {
      const prev = idx > 0 ? filtered[idx - 1] : null;
      if (prev) {
        const delta = ev.timestamp_epoch - prev.timestamp_epoch;
        const matchedGap = gaps.find((g) => {
          const gs = Date.parse(g.start_iso) / 1000;
          const ge = Date.parse(g.end_iso) / 1000;
          return prev.timestamp_epoch <= gs + 1 && ev.timestamp_epoch >= ge - 1;
        });
        if (matchedGap) {
          html += `<div class="tl-gap-row">Unobserved gap inside claim window: ${esc(matchedGap.duration_label)} (${formatTimeShort(matchedGap.start_iso)} → ${formatTimeShort(matchedGap.end_iso)})</div>`;
        } else if (delta > 0) {
          html += `<div class="tl-delta mono">${formatDelta(delta)} elapsed</div>`;
        }
      }

      const gpsPill =
        ev.latitude !== null && ev.longitude !== null
          ? `<span class="meta-pill mono">GPS ${ev.latitude.toFixed(4)}, ${ev.longitude.toFixed(4)}</span>`
          : "";
      const locPill = ev.location ? `<span class="meta-pill">Loc: ${esc(ev.location)}</span>` : "";
      const actorPill = ev.actor ? `<span class="meta-pill">Actor: ${esc(ev.actor)}</span>` : "";
      const devPill = ev.device ? `<span class="meta-pill mono">${esc(ev.device)}</span>` : "";
      const amtPill = ev.amount ? `<span class="meta-pill">${esc(ev.amount)}</span>` : "";
      const hl = state.highlightedEventId === ev.event_id ? "highlight" : "";

      html += `
        <article id="ev-card-${esc(ev.event_id)}" class="tl-card status-${esc(ev.correlation_status)} ${hl}">
          <div class="tl-time-col">
            <div class="tl-time mono">${formatTime(ev.timestamp_iso)}</div>
            <div class="tl-date mono">${formatDate(ev.timestamp_iso)}</div>
            <div class="tl-tz mono" title="Original timestamp: ${esc(ev.raw_timestamp)}">${esc(ev.timezone_note)}</div>
          </div>
          <div>
            <div class="tl-top">
              <span class="src-badge ${esc(ev.source_type)}">${esc(ev.source_label)}</span>
              <span class="meta-pill mono">${esc(ev.evidence_id)}</span>
              <span style="font-size:12px;color:var(--text-dim);">${esc(ev.source_file)}</span>
              <span class="status-badge ${esc(ev.correlation_status)}">${esc(ev.correlation_status)}</span>
            </div>
            <div class="tl-summary">${esc(ev.summary)}</div>
            <div class="tl-reason">${esc(ev.correlation_reason)}</div>
            <div class="tl-meta">${locPill}${gpsPill}${actorPill}${devPill}${amtPill}</div>
            <details class="tl-details">
              <summary>Inspect raw source snippet &amp; extracted fields</summary>
              <pre class="raw-code">Raw Timestamp: ${esc(ev.raw_timestamp)}\nEvent ID: ${esc(ev.event_id)}\n\n${esc(ev.raw_snippet)}\n\nExtracted Fields:\n${esc(JSON.stringify(ev.extracted_fields, null, 2))}</pre>
            </details>
          </div>
        </article>
      `;
    });
    container.innerHTML = html;
  }

  // ---------- Evidence Vault Tab ----------
  function renderEvidenceVault() {
    const tbody = $("#evidence-tbody");
    const evidence = state.data.evidence || [];
    $("#vault-summary").textContent = `${evidence.length} file${evidence.length === 1 ? "" : "s"}`;

    if (!evidence.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No evidence files ingested yet. Drop files above to start correlating.</td></tr>`;
      return;
    }

    const typeOptions = [
      ["message", "Message"],
      ["wifi", "Wi-Fi Log"],
      ["receipt", "Receipt"],
      ["photo", "Photo / EXIF"],
      ["log", "System Log"],
    ];

    tbody.innerHTML = evidence
      .map((rec) => {
        const opts = typeOptions
          .map(([v, lbl]) => `<option value="${v}" ${rec.source_type === v ? "selected" : ""}>${lbl}</option>`)
          .join("");
        const shortHash = `${rec.sha256.slice(0, 12)}…${rec.sha256.slice(-6)}`;
        const range =
          rec.first_timestamp && rec.last_timestamp
            ? rec.first_timestamp === rec.last_timestamp
              ? formatTimeShort(rec.first_timestamp)
              : `${formatTimeShort(rec.first_timestamp)}–${formatTimeShort(rec.last_timestamp)}`
            : "—";
        const warnBadge = rec.warnings && rec.warnings.length
          ? `<span class="warn-dot" title="${esc(rec.warnings.join("\n"))}">${rec.warnings.length} warn</span>`
          : "";
        return `
          <tr>
            <td class="mono" style="font-weight:600;">${esc(rec.evidence_id)}</td>
            <td>
              <div style="font-weight:600;">${esc(rec.filename)}${warnBadge}</div>
              <div style="font-size:11px;color:var(--text-dim);">${formatBytes(rec.size_bytes)} · ${esc(rec.parser_used)}</div>
            </td>
            <td>
              <select class="table-select" data-retype="${esc(rec.evidence_id)}">${opts}</select>
            </td>
            <td class="mono">${rec.event_count}</td>
            <td class="mono" style="font-size:11.5px;">${esc(range)}</td>
            <td>
              <div class="hash-cell">
                <span class="mono" style="font-size:11px;color:var(--text-muted);" title="${esc(rec.sha256)}">${shortHash}</span>
                <button class="btn btn-icon btn-sm" style="padding:2px 6px;font-size:10.5px;" data-copy-hash="${esc(rec.sha256)}" title="Copy full SHA-256">Copy</button>
              </div>
            </td>
            <td>${rec.integrity_ok ? `<span class="integrity-ok">Verified</span>` : `<span class="integrity-bad">Mismatch</span>`}</td>
            <td>
              <div class="btn-row" style="gap:5px;flex-wrap:nowrap;">
                <button class="btn btn-ghost btn-sm" data-inspect="${esc(rec.evidence_id)}">Inspect</button>
                <button class="btn btn-danger-ghost btn-sm" data-delete="${esc(rec.evidence_id)}">Remove</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("[data-retype]").forEach((sel) =>
      sel.addEventListener("change", async () => {
        try {
          const data = await apiFetch("/api/evidence/retype", {
            method: "POST",
            body: JSON.stringify({ evidence_id: sel.dataset.retype, source_type: sel.value }),
          });
          setData(data);
          showToast(`Re-parsed ${sel.dataset.retype} as ${sel.value}.`);
        } catch (err) {
          showToast(err.message, "err");
        }
      })
    );

    tbody.querySelectorAll("[data-copy-hash]").forEach((btn) =>
      btn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(btn.dataset.copyHash);
          showToast("SHA-256 digest copied to clipboard.");
        } catch {
          showToast("Could not access clipboard.", "err");
        }
      })
    );

    tbody.querySelectorAll("[data-inspect]").forEach((btn) =>
      btn.addEventListener("click", () => {
        const rec = state.data.evidence.find((e) => e.evidence_id === btn.dataset.inspect);
        if (!rec) return;
        $("#preview-title").textContent = `${rec.evidence_id} — ${rec.filename}`;
        $("#preview-meta").textContent = `SHA-256: ${rec.sha256} | Parser: ${rec.parser_used} | Ingested: ${rec.ingested_at}`;
        $("#preview-warnings").innerHTML = (rec.warnings || []).map((w) => `<div>⚠ ${esc(w)}</div>`).join("");
        $("#preview-raw").textContent = rec.raw_preview || "(No preview text)";
        $("#evidence-preview-card").classList.remove("hidden");
        $("#evidence-preview-card").scrollIntoView({ behavior: "smooth", block: "nearest" });
      })
    );

    tbody.querySelectorAll("[data-delete]").forEach((btn) =>
      btn.addEventListener("click", async () => {
        const id = btn.dataset.delete;
        if (!confirm(`Remove evidence file ${id} and its extracted events from this case?`)) return;
        try {
          const data = await apiFetch(`/api/evidence/${encodeURIComponent(id)}`, { method: "DELETE" });
          setData(data);
          $("#evidence-preview-card").classList.add("hidden");
          showToast(`Removed ${id}.`);
        } catch (err) {
          showToast(err.message, "err");
        }
      })
    );
  }

  // ---------- Report Preview ----------
  function renderReport() {
    const { case: c, claim, evidence, timeline, assessment, generated_at } = state.data;
    const evRows = evidence
      .map(
        (e) => `<tr>
          <td class="mono">${esc(e.evidence_id)}</td>
          <td>${esc(e.filename)}</td>
          <td>${esc(e.source_label)}</td>
          <td class="mono">${e.event_count}</td>
          <td class="mono" style="font-size:10px;word-break:break-all;">${esc(e.sha256)}</td>
        </tr>`
      )
      .join("");

    const findRows = (assessment.findings || [])
      .map(
        (f) => `<tr>
          <td class="mono">${esc(f.finding_id)}</td>
          <td style="text-transform:uppercase;font-size:10.5px;"><strong>${esc(f.severity)}</strong> · ${esc(f.category)}</td>
          <td><strong>${esc(f.title)}</strong><br/>${esc(f.detail)}</td>
          <td class="mono">${esc((f.evidence_ids || []).join(", "))}</td>
        </tr>`
      )
      .join("");

    const tlRows = timeline
      .map(
        (t) => `<tr>
          <td class="mono" style="white-space:nowrap;">${formatDate(t.timestamp_iso)}<br/><strong>${formatTime(t.timestamp_iso)}</strong></td>
          <td class="mono">${esc(t.evidence_id)}<br/>${esc(t.source_type)}</td>
          <td>${esc(t.summary)}${t.location ? `<br/><span style="color:#475569;font-size:10.5px;">Loc: ${esc(t.location)}</span>` : ""}</td>
          <td style="text-transform:uppercase;font-size:10.5px;"><strong>${esc(t.correlation_status)}</strong></td>
          <td style="font-size:10.5px;">${esc(t.correlation_reason)}</td>
        </tr>`
      )
      .join("");

    $("#report-sheet").innerHTML = `
      <div class="rep-header">
        <div>
          <h1>InvestiTrace — Preliminary Evidence Correlation Report</h1>
          <div style="font-size:13px;color:#334155;">${esc(c.title)}</div>
        </div>
        <div class="rep-meta mono">
          Case ID: ${esc(c.case_id)}<br/>
          Investigator: ${esc(c.investigator)}<br/>
          Generated: ${esc(generated_at)}
        </div>
      </div>

      <div class="rep-verdict-box">
        <div style="font-size:11px;font-weight:700;letter-spacing:.06em;color:#475569;">PRELIMINARY ASSESSMENT VERDICT</div>
        <div style="font-size:20px;font-weight:700;margin:2px 0 6px;">${esc(assessment.verdict_label)} <span class="mono" style="font-size:12px;color:#475569;">(${assessment.confidence_score}/100)</span></div>
        <div style="font-size:13px;">${esc(assessment.executive_summary)}</div>
        <ul style="font-size:11.5px;color:#334155;margin:8px 0 0;padding-left:18px;">
          ${(assessment.rationale_lines || []).map((r) => `<li>${esc(r)}</li>`).join("")}
        </ul>
      </div>

      <h2>1. Claim Under Examination</h2>
      <p style="margin:6px 0;font-size:13px;"><em>"${esc(claim.statement || "No claim statement entered.")}"</em></p>
      <p style="margin:4px 0;font-size:11.5px;color:#475569;">
        <strong>Window:</strong> ${esc(claim.date || "—")} ${esc(claim.start_time || "—")}–${esc(claim.end_time || "—")} (UTC${esc(claim.timezone_offset)}, ±${claim.window_buffer_minutes}m buffer) ·
        <strong>Location:</strong> ${esc(claim.location || "—")} ·
        <strong>Negated Terms:</strong> ${esc((claim.negated_terms || []).join(", ") || "None")}
      </p>

      <h2>2. Chain-of-Custody Evidence Manifest</h2>
      <table class="rep-table">
        <thead><tr><th>ID</th><th>Filename</th><th>Source Type</th><th>Events</th><th>SHA-256 Digest</th></tr></thead>
        <tbody>${evRows || `<tr><td colspan="5">No evidence ingested.</td></tr>`}</tbody>
      </table>

      <h2>3. Key Correlation Findings</h2>
      <table class="rep-table">
        <thead><tr><th>ID</th><th>Severity / Type</th><th>Finding</th><th>Evidence</th></tr></thead>
        <tbody>${findRows || `<tr><td colspan="4">No findings generated.</td></tr>`}</tbody>
      </table>

      <h2>4. Unified Chronological Event Timeline</h2>
      <table class="rep-table">
        <thead><tr><th>Timestamp</th><th>Source</th><th>Extracted Event</th><th>Status</th><th>Rationale</th></tr></thead>
        <tbody>${tlRows || `<tr><td colspan="5">No events extracted.</td></tr>`}</tbody>
      </table>

      ${state.aiBrief && state.aiBrief.brief ? `
      <h2>5. AI-Assisted Analytical Brief <span style="font-size:10.5px;font-weight:500;color:#64748b;">(${esc(state.aiBrief.mode)})</span></h2>
      <p style="font-size:12.5px;margin:4px 0 8px;">${esc(state.aiBrief.brief.executive_summary || "").replace(/\*\*/g, "")}</p>
      <p style="font-size:11.5px;margin:4px 0;"><strong>Alternative Hypotheses:</strong></p>
      <ul style="font-size:11.5px;margin:2px 0 8px;padding-left:18px;">${(state.aiBrief.brief.alternative_hypotheses || []).map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
      <p style="font-size:11.5px;margin:4px 0;"><strong>Recommended Next Steps:</strong></p>
      <ul style="font-size:11.5px;margin:2px 0 0;padding-left:18px;">${(state.aiBrief.brief.recommended_next_steps || []).map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
      ` : ""}

      <div class="rep-disclaimer"><strong>Important Forensic Disclaimer:</strong> ${esc(assessment.disclaimer)}</div>
    `;
  }

  // ---------- File Upload Helper ----------
  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(file);
    });
  }

  async function uploadFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    const overrideType = $("#upload-type").value;
    try {
      const payload = [];
      for (const f of files) {
        const b64 = await readFileAsBase64(f);
        payload.push({
          filename: f.name,
          source_type: overrideType,
          content_base64: b64,
        });
      }
      const data = await apiFetch("/api/evidence/upload", {
        method: "POST",
        body: JSON.stringify({ files: payload }),
      });
      setData(data);
      const totalNew = (data.added || []).reduce((acc, e) => acc + (e.event_count || 0), 0);
      showToast(`Ingested ${files.length} file(s) — extracted ${totalNew} event(s).`);
    } catch (err) {
      showToast(`Upload failed: ${err.message}`, "err");
    }
  }

  // ---------- Event Bindings ----------
  function bindEvents() {
    $$(".tab").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));

    // Case selector
    $("#case-select").addEventListener("change", async (e) => {
      const val = e.target.value;
      if (!val.startsWith("sample:")) return;
      try {
        const data = await apiFetch("/api/case/load-sample", {
          method: "POST",
          body: JSON.stringify({ slug: val.replace("sample:", "") }),
        });
        state.aiBrief = null;
        state.chatHistory = [];
        $("#ai-brief-status").classList.add("hidden");
        $("#ai-brief-content").innerHTML = `<div class="empty-state">Click <strong>Generate Brief</strong> to produce a citation-grounded executive summary.</div>`;
        renderChatLog();
        setData(data);
        showToast(`Loaded case ${data.case.case_id}.`);
      } catch (err) {
        showToast(err.message, "err");
      }
    });

    $("#btn-new-case").addEventListener("click", async () => {
      const title = prompt("New investigation case title:", "New Field Evidence Case");
      if (title === null) return;
      try {
        const data = await apiFetch("/api/case/new", {
          method: "POST",
          body: JSON.stringify({ title: title.trim() || "New Investigation Case" }),
        });
        state.aiBrief = null;
        state.chatHistory = [];
        $("#ai-brief-status").classList.add("hidden");
        $("#ai-brief-content").innerHTML = `<div class="empty-state">Click <strong>Generate Brief</strong> to produce a citation-grounded executive summary.</div>`;
        renderChatLog();
        setData(data);
        switchTab("evidence");
        showToast("Created blank case. Drop evidence files to begin.");
      } catch (err) {
        showToast(err.message, "err");
      }
    });

    // Verify hashes
    $("#btn-verify").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/verify");
        const vals = Object.values(res.integrity || {});
        const ok = vals.filter(Boolean).length;
        showToast(`Integrity check complete: ${ok}/${vals.length} SHA-256 digests verified.`, ok === vals.length ? "ok" : "err");
      } catch (err) {
        showToast(err.message, "err");
      }
    });

    // Export dropdown
    const expMenu = $("#export-menu");
    $("#btn-export-toggle").addEventListener("click", (e) => {
      e.stopPropagation();
      expMenu.classList.toggle("hidden");
    });
    document.addEventListener("click", () => expMenu.classList.add("hidden"));
    $("#exp-print").addEventListener("click", () => {
      renderReport();
      switchTab("report");
      setTimeout(() => window.print(), 120);
    });
    $("#btn-report-print").addEventListener("click", () => {
      renderReport();
      window.print();
    });

    // Theme toggle
    $("#btn-theme").addEventListener("click", () => {
      const html = document.documentElement;
      const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
      html.setAttribute("data-theme", next);
    });

    // Claim NL extraction
    $("#btn-parse-claim").addEventListener("click", async () => {
      const statement = $("#cl-statement").value.trim();
      if (!statement) {
        showToast("Enter a claim statement first.", "err");
        return;
      }
      try {
        const res = await apiFetch("/api/claim/parse", {
          method: "POST",
          body: JSON.stringify({ statement, timezone_offset: $("#cl-tz").value }),
        });
        const p = res.parsed;
        if (p.date) $("#cl-date").value = p.date;
        if (p.start_time) $("#cl-start").value = p.start_time;
        if (p.end_time) $("#cl-end").value = p.end_time;
        if (p.location) $("#cl-location").value = p.location;
        if (p.negated_terms && p.negated_terms.length) $("#cl-negated").value = p.negated_terms.join(", ");
        showToast("Extracted claim parameters. Click 'Re-Correlate Evidence' to apply.");
      } catch (err) {
        showToast(err.message, "err");
      }
    });

    // Claim submit
    $("#claim-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        statement: $("#cl-statement").value,
        date: $("#cl-date").value,
        start_time: $("#cl-start").value,
        end_time: $("#cl-end").value,
        location: $("#cl-location").value,
        subject: $("#cl-subject").value,
        location_aliases: $("#cl-aliases").value,
        negated_terms: $("#cl-negated").value,
        keywords: $("#cl-keywords").value,
        timezone_offset: $("#cl-tz").value,
        window_buffer_minutes: Number($("#cl-buffer").value || 15),
        gap_threshold_minutes: Number($("#cl-gap").value || 30),
        reference_lat: $("#cl-lat").value,
        reference_lon: $("#cl-lon").value,
        max_location_radius_km: Number($("#cl-radius").value || 1.5),
      };
      try {
        const data = await apiFetch("/api/claim", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        setData(data);
        showToast(`Re-correlated: ${data.assessment.verdict_label} (${data.assessment.confidence_score}/100).`);
      } catch (err) {
        showToast(err.message, "err");
      }
    });

    // Timeline filters
    $("#tl-search").addEventListener("input", (e) => {
      state.filters.search = e.target.value;
      renderTimeline();
    });
    $("#tl-window-only").addEventListener("change", (e) => {
      state.filters.windowOnly = e.target.checked;
      renderTimeline();
    });
    $$("[data-src]").forEach((btn) =>
      btn.addEventListener("click", () => {
        state.filters.source = btn.dataset.src;
        syncFilterUI();
        renderTimeline();
      })
    );
    $$("[data-status]").forEach((btn) =>
      btn.addEventListener("click", () => {
        state.filters.status = btn.dataset.status;
        syncFilterUI();
        renderTimeline();
      })
    );
    $("#tl-reset-filters").addEventListener("click", () => {
      state.filters = { search: "", source: "all", status: "all", windowOnly: false };
      syncFilterUI();
      renderTimeline();
    });

    // Drag & Drop upload
    const dz = $("#dropzone");
    const fi = $("#file-input");
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") fi.click();
    });
    fi.addEventListener("change", () => {
      uploadFiles(fi.files);
      fi.value = "";
    });
    ["dragenter", "dragover"].forEach((ev) =>
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.add("dragover");
      })
    );
    ["dragleave", "drop"].forEach((ev) =>
      dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.remove("dragover");
      })
    );
    dz.addEventListener("drop", (e) => {
      if (e.dataTransfer && e.dataTransfer.files) uploadFiles(e.dataTransfer.files);
    });

    // Paste evidence snippet
    $("#paste-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = $("#paste-text").value.trim();
      if (!text) {
        showToast("Paste some evidence text first.", "err");
        return;
      }
      const filename = $("#paste-name").value.trim() || "manual_snippet.txt";
      const source_type = $("#paste-type").value;
      try {
        const data = await apiFetch("/api/evidence/upload", {
          method: "POST",
          body: JSON.stringify({ files: [{ filename, source_type, content_text: text }] }),
        });
        setData(data);
        $("#paste-text").value = "";
        showToast(`Added ${filename} and updated timeline.`);
      } catch (err) {
        showToast(err.message, "err");
      }
    });

    $("#btn-close-preview").addEventListener("click", () => {
      $("#evidence-preview-card").classList.add("hidden");
    });

    // AI Extract Messy Text
    $("#btn-ai-extract").addEventListener("click", async () => {
      const raw_text = $("#paste-text").value.trim();
      if (!raw_text) {
        showToast("Paste messy evidence text first.", "err");
        return;
      }
      const filename = $("#paste-name").value.trim() || "ai_notes.txt";
      const btn = $("#btn-ai-extract");
      btn.disabled = true;
      btn.textContent = "Extracting…";
      try {
        const data = await apiFetch("/api/ai/extract-evidence", {
          method: "POST",
          body: JSON.stringify({ filename, raw_text }),
        });
        setData(data);
        $("#paste-text").value = "";
        const info = data.ai_extraction || {};
        showToast(`AI extracted ${info.event_count || 0} event(s) into ${info.evidence_id || "vault"} (${info.mode || "local"}).`);
      } catch (err) {
        showToast(err.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "AI Extract Messy Text";
      }
    });

    // AI Settings Modal
    const aiModal = $("#ai-modal");
    const openAIModal = () => {
      const st = state.aiStatus || {};
      $("#ai-cfg-provider").value = st.configured_provider || "auto";
      $("#ai-cfg-model").value = st.is_live_llm ? st.model : "";
      $("#ai-cfg-base").value = st.base_url || "";
      $("#ai-cfg-key").value = "";
      $("#ai-cfg-key").placeholder = st.has_api_key ? "Key configured (leave blank to keep)" : "AIza... or sk-...";
      aiModal.classList.remove("hidden");
    };
    const closeAIModal = () => aiModal.classList.add("hidden");
    $("#btn-ai-settings").addEventListener("click", openAIModal);
    $("#btn-ai-config-open").addEventListener("click", openAIModal);
    $("#btn-ai-modal-close").addEventListener("click", closeAIModal);
    $("#btn-ai-cfg-cancel").addEventListener("click", closeAIModal);
    aiModal.addEventListener("click", (e) => {
      if (e.target === aiModal) closeAIModal();
    });

    $("#ai-config-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const rawKey = $("#ai-cfg-key").value.trim();
      const payload = {
        provider: $("#ai-cfg-provider").value,
        api_key: rawKey ? rawKey : "__KEEP__",
        model: $("#ai-cfg-model").value.trim(),
        base_url: $("#ai-cfg-base").value.trim(),
      };
      try {
        const st = await apiFetch("/api/ai/config", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        state.aiStatus = st;
        renderAIStatus();
        closeAIModal();
        showToast(`AI mode updated: ${st.label}`);
      } catch (err) {
        showToast(err.message, "err");
      }
    });

    // AI Executive Brief
    $("#btn-gen-brief").addEventListener("click", async () => {
      const btn = $("#btn-gen-brief");
      btn.disabled = true;
      btn.textContent = "Generating…";
      try {
        const res = await apiFetch("/api/ai/brief", { method: "POST", body: "{}" });
        state.aiBrief = res;
        renderAIBrief(res);
        renderReport();
        showToast(`AI brief ready (${res.mode}).`);
      } catch (err) {
        showToast(`Brief failed: ${err.message}`, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "Regenerate Brief";
      }
    });

    // Ask the Evidence Chat
    const sendChatQuestion = async (question) => {
      const q = question.trim();
      if (!q) return;
      state.chatHistory.push({ role: "user", content: q });
      renderChatLog();
      $("#ai-question").value = "";
      try {
        const res = await apiFetch("/api/ai/ask", {
          method: "POST",
          body: JSON.stringify({
            question: q,
            history: state.chatHistory.map((m) => ({ role: m.role, content: m.content })),
          }),
        });
        state.chatHistory.push({
          role: "assistant",
          content: res.answer,
          mode: res.mode,
          citations: res.citations,
          fallback_note: res.fallback_note,
        });
        renderChatLog();
      } catch (err) {
        state.chatHistory.push({
          role: "assistant",
          content: `Error: ${err.message}`,
          mode: "error",
        });
        renderChatLog();
      }
    };

    $("#ai-chat-form").addEventListener("submit", (e) => {
      e.preventDefault();
      sendChatQuestion($("#ai-question").value);
    });
    $$(".ai-suggestions [data-ask]").forEach((chip) =>
      chip.addEventListener("click", () => {
        switchTab("ai");
        sendChatQuestion(chip.dataset.ask);
      })
    );
    $("#btn-clear-chat").addEventListener("click", () => {
      state.chatHistory = [];
      renderChatLog();
    });
  }

  // ---------- Boot ----------
  async function init() {
    bindEvents();
    renderChatLog();
    try {
      const data = await apiFetch("/api/state");
      setData(data);
    } catch (err) {
      showToast(`Failed to load InvestiTrace state: ${err.message}`, "err");
    }
  }

  init();
})();
