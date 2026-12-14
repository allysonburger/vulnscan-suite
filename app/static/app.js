(function () {
  const isHistoryPage = Boolean(document.getElementById("history-page"));
  const isScannerPage = Boolean(document.getElementById("scanner-page"));

  let allScans = [];
  let currentDetailId = null;
  let currentFindings = [];
  let pollTimer = null;
  let toastTimer = null;

  const MODE_LABELS = {
    server_full: "Full Audit",
    deep: "Deep Scan",
    standard: "Standard",
  };

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message) {
    const toast = document.getElementById("toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.add("hidden"), 4500);
  }

  function formatMode(mode) {
    return MODE_LABELS[mode] || String(mode || "standard").toUpperCase();
  }

  function renderProgressCell(scan) {
    const pct = Math.max(0, Math.min(100, Number(scan.progress || 0)));
    const statusCls = `status-${esc(scan.status || "queued")}`;
    const stepText = scan.current_step ? esc(scan.current_step) : "-";
    const errHtml = scan.error_message
      ? `<div class="error-text">${esc(scan.error_message)}</div>`
      : "";

    return `
      <div class="status-wrap">
        <div class="status-top">
          <span class="badge ${statusCls}">${esc(scan.status)}</span>
          <span class="muted pct-text">${pct}%</span>
        </div>
        <div class="progress-track">
          <div class="progress-fill ${statusCls}" style="width: ${pct}%"></div>
        </div>
        <div class="muted step-text">${stepText}</div>
        ${errHtml}
      </div>
    `;
  }

  function renderFindingsBadge(scan) {
    const total = Number(scan.total_findings || 0);
    const critHigh = Number(scan.crit_high || 0);
    const critBadge =
      critHigh > 0
        ? ` <span class="badge sev-High">${critHigh} Crit/High</span>`
        : "";
    return `<strong>${total}</strong>${critBadge}`;
  }

  function schedulePoll(scans) {
    clearTimeout(pollTimer);
    const hasActive = scans.some((s) => s.status === "queued" || s.status === "running");
    if (hasActive) {
      pollTimer = setTimeout(async () => {
        await loadScans(true);
        if (isHistoryPage && currentDetailId) {
          const activeScan = allScans.find((s) => s.id === currentDetailId);
          if (activeScan && (activeScan.status === "running" || activeScan.status === "queued" || activeScan.status === "completed")) {
            await loadScanDetail(currentDetailId, false);
          }
        }
      }, 3000);
    }
  }

  /* ===================== SCANNER PAGE (/) ===================== */
  function initScannerPage() {
    const hiddenMode = document.getElementById("mode-select");
    const cards = document.querySelectorAll("#mode-cards .mode-card");
    const form = document.getElementById("scan-form");

    function setMode(val) {
      if (hiddenMode) hiddenMode.value = val;
      cards.forEach((c) => c.classList.toggle("active", c.dataset.mode === val));
    }

    cards.forEach((card) => {
      card.addEventListener("click", () => setMode(card.dataset.mode));
    });

    if (form) {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const target = (document.getElementById("target-input")?.value || "").trim();
        const label = (document.getElementById("label-input")?.value || "").trim();
        const scanMode = hiddenMode ? hiddenMode.value : "server_full";
        const tools = Array.from(document.querySelectorAll('input[name="tool"]:checked')).map((el) => el.value);

        if (!target) {
          showToast("Masukkan target IP, domain, atau URL terlebih dahulu.");
          return;
        }
        if (tools.length === 0) {
          showToast("Pilih minimal satu engine scanner.");
          return;
        }

        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn) submitBtn.disabled = true;

        try {
          const res = await fetch("/api/scans", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              target,
              label: label || null,
              tools,
              scan_mode: scanMode,
            }),
          });
          const data = await res.json();
          if (!res.ok) {
            showToast(data.detail || "Gagal memulai pemindaian.");
            return;
          }
          showToast(`Pemindaian #${data.scan_id} dimulai (${formatMode(scanMode)}).`);
          form.reset();
          setMode("server_full");
          await loadScans();
        } catch (err) {
          showToast(`Terjadi kesalahan koneksi: ${err.message}`);
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    }
  }

  function renderRecentScans(scans) {
    const tbody = document.getElementById("recent-scans-tbody");
    if (!tbody) return;

    if (!scans.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Belum ada riwayat pemindaian. Mulai scan pertama Anda di form atas.</td></tr>`;
      return;
    }

    tbody.innerHTML = scans
      .map((s) => {
        const subLabel = s.label && s.label !== s.target ? `<div class="muted small-text">${esc(s.label)}</div>` : "";
        return `
          <tr>
            <td><strong>#${s.id}</strong></td>
            <td>
              <div><strong>${esc(s.target)}</strong></div>
              ${subLabel}
            </td>
            <td><span class="mode-badge">${esc(formatMode(s.scan_mode))}</span></td>
            <td>${renderProgressCell(s)}</td>
            <td>${renderFindingsBadge(s)}</td>
            <td>
              <div class="actions">
                <a class="btn btn-primary btn-sm" href="/history?scan_id=${s.id}">Lihat Hasil</a>
                <a class="btn btn-secondary btn-sm" href="/api/scans/${s.id}/report/html" target="_blank">HTML/PDF</a>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  /* ===================== HISTORY PAGE (/history) ===================== */
  function updateHistoryStats(scans) {
    const elTotal = document.getElementById("stat-total");
    const elComp = document.getElementById("stat-completed");
    const elRun = document.getElementById("stat-running");
    const elCrit = document.getElementById("stat-crithigh");
    if (!elTotal) return;

    const completed = scans.filter((s) => s.status === "completed").length;
    const running = scans.filter((s) => s.status === "running" || s.status === "queued").length;
    const critHighTotal = scans.reduce((acc, s) => acc + Number(s.crit_high || 0), 0);

    elTotal.textContent = String(scans.length);
    elComp.textContent = String(completed);
    elRun.textContent = String(running);
    elCrit.textContent = String(critHighTotal);
  }

  function getFilteredScans() {
    const q = (document.getElementById("filter-search")?.value || "").trim().toLowerCase();
    const st = document.getElementById("filter-status")?.value || "all";
    const md = document.getElementById("filter-mode")?.value || "all";

    return allScans.filter((s) => {
      if (st !== "all" && s.status !== st) return false;
      if (md !== "all" && s.scan_mode !== md) return false;
      if (q) {
        const hay = `#${s.id} ${s.target || ""} ${s.label || ""} ${(s.tools || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderHistoryTable() {
    const tbody = document.getElementById("scans-tbody");
    const countEl = document.getElementById("history-count");
    if (!tbody) return;

    const filtered = getFilteredScans();
    if (countEl) {
      countEl.textContent = `${filtered.length} dari ${allScans.length} pemindaian`;
    }

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">Tidak ada data riwayat yang cocok dengan filter saat ini.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((s) => {
        const subLabel = s.label && s.label !== s.target ? `<div class="muted small-text">${esc(s.label)}</div>` : "";
        const toolsHtml = (s.tools || [])
          .map((t) => `<span class="tool-pill-sm">${esc(t.toUpperCase())}</span>`)
          .join("");
        const timeMain = esc(s.created_at_wib || s.created_at || "-");
        const timeFin = s.finished_at_wib && s.finished_at_wib !== "-" ? `<div class="muted small-text">Selesai: ${esc(s.finished_at_wib)}</div>` : "";
        const rowCls = currentDetailId === s.id ? "row-selected" : "";

        return `
          <tr class="${rowCls}">
            <td><strong>#${s.id}</strong></td>
            <td>
              <div><strong>${esc(s.target)}</strong></div>
              ${subLabel}
            </td>
            <td>
              <div style="margin-bottom:5px;"><span class="mode-badge">${esc(formatMode(s.scan_mode))}</span></div>
              <div class="tool-pills-wrap">${toolsHtml}</div>
            </td>
            <td>
              <div class="small-text">${timeMain}</div>
              ${timeFin}
            </td>
            <td>${renderProgressCell(s)}</td>
            <td>${renderFindingsBadge(s)}</td>
            <td>
              <div class="actions">
                <a class="btn btn-secondary btn-sm" href="/api/scans/${s.id}/report/html" target="_blank">HTML/PDF</a>
                <a class="btn btn-secondary btn-sm" href="/api/scans/${s.id}/report/csv">CSV</a>
                <a class="btn btn-secondary btn-sm" href="/api/scans/${s.id}/report/json">JSON</a>
              </div>
            </td>
            <td>
              <div class="actions">
                <button type="button" class="btn btn-primary btn-sm" data-action="view" data-id="${s.id}">Lihat Hasil</button>
                <button type="button" class="btn btn-danger btn-sm" data-action="delete" data-id="${s.id}">Hapus</button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  async function loadScanDetail(scanId, scrollToSection = true) {
    const detailSection = document.getElementById("detail-section");
    if (!detailSection) return;

    try {
      const res = await fetch(`/api/scans/${scanId}`);
      if (!res.ok) {
        showToast("Detail pemindaian tidak ditemukan.");
        return;
      }
      const data = await res.json();
      const s = data.scan;
      const sm = data.summary || {};
      currentDetailId = s.id;
      currentFindings = data.findings || [];

      const url = new URL(window.location.href);
      url.searchParams.set("scan_id", String(s.id));
      window.history.replaceState({}, "", url.toString());

      document.getElementById("detail-title").textContent = `Hasil Pemindaian #${s.id} — ${s.label || s.target}`;
      document.getElementById("detail-subtitle").textContent =
        `Target: ${s.target} • Mode: ${formatMode(s.scan_mode)} • Status: ${String(s.status).toUpperCase()} • Mulai: ${s.started_at_wib || "-"} • Selesai: ${s.finished_at_wib || "-"}`;

      document.getElementById("report-buttons").innerHTML = `
        <a class="btn btn-success btn-sm" href="/api/scans/${s.id}/report/html" target="_blank">Buka Laporan HTML/PDF</a>
        <a class="btn btn-secondary btn-sm" href="/api/scans/${s.id}/report/csv">Unduh CSV</a>
        <a class="btn btn-secondary btn-sm" href="/api/scans/${s.id}/report/json">Unduh JSON</a>
      `;

      document.getElementById("detail-summary").innerHTML = `
        <div class="sev-card sev-border-Critical"><strong>${sm.Critical || 0}</strong><span>Critical</span></div>
        <div class="sev-card sev-border-High"><strong>${sm.High || 0}</strong><span>High</span></div>
        <div class="sev-card sev-border-Medium"><strong>${sm.Medium || 0}</strong><span>Medium</span></div>
        <div class="sev-card sev-border-Low"><strong>${sm.Low || 0}</strong><span>Low</span></div>
        <div class="sev-card sev-border-Info"><strong>${sm.Info || 0}</strong><span>Info</span></div>
      `;

      const findingsTbody = document.getElementById("findings-tbody");
      if (!currentFindings.length) {
        findingsTbody.innerHTML = `<tr><td colspan="5" class="empty-cell">Belum ada temuan kerentanan tercatat pada pemindaian ini.</td></tr>`;
      } else {
        findingsTbody.innerHTML = currentFindings
          .map((f, idx) => {
            const ids = [f.cve_id, f.cwe_id].filter(Boolean).join(" / ") || "-";
            return `
              <tr data-finding-index="${idx}">
                <td><span class="badge sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
                <td><span class="tool-pill-sm">${esc(f.tool)}</span></td>
                <td><strong>${esc(f.title)}</strong></td>
                <td class="mono-cell">${esc(f.target_location)}</td>
                <td class="small-text">${esc(ids)}</td>
              </tr>
            `;
          })
          .join("");
      }

      const portsTbody = document.getElementById("ports-tbody");
      const openPorts = s.open_ports || [];
      if (!openPorts.length) {
        portsTbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Tidak ada port terbuka tercatat.</td></tr>`;
      } else {
        portsTbody.innerHTML = openPorts
          .map(
            (p) => `
              <tr>
                <td>${esc(p.host)}</td>
                <td><strong>${esc(p.port)}/${esc(p.protocol || "tcp")}</strong></td>
                <td>${esc(p.service || "-")}</td>
                <td>${esc(p.banner || "-")}</td>
              </tr>
            `
          )
          .join("");
      }

      const hostsTbody = document.getElementById("hosts-tbody");
      const hosts = s.discovered_hosts || [];
      if (!hosts.length) {
        hostsTbody.innerHTML = `<tr><td colspan="5" class="empty-cell">Tidak ada endpoint web aktif tercatat dari Httpx.</td></tr>`;
      } else {
        hostsTbody.innerHTML = hosts
          .map(
            (h) => `
              <tr>
                <td class="mono-cell">${esc(h.url)}</td>
                <td><strong>${esc(h.status_code ?? "-")}</strong></td>
                <td>${esc(h.title || "-")}</td>
                <td>${esc(h.webserver || "-")}</td>
                <td>${esc((h.tech || []).join(", ") || "-")}</td>
              </tr>
            `
          )
          .join("");
      }

      const logsContainer = document.getElementById("logs-container");
      const logs = data.tool_logs || [];
      if (!logs.length) {
        logsContainer.innerHTML = `<p class="muted">Belum ada log eksekusi tool.</p>`;
      } else {
        logsContainer.innerHTML = logs
          .map((l) => {
            const toolName = (l.tool || l.tool_name || "tool").toUpperCase();
            const cmd = l.command || "";
            const dur = l.duration_sec ?? l.duration;
            const durTxt = dur !== undefined && dur !== null ? `${Number(dur).toFixed(1)}s` : "";
            const out = l.output || l.raw_output || "(tidak ada output)";
            return `
              <div class="log-card">
                <div class="log-head">
                  <strong>${esc(toolName)}</strong>
                  <span class="muted small-text">${esc(durTxt)}</span>
                </div>
                ${cmd ? `<div class="muted small-text log-cmd">${esc(cmd)}</div>` : ""}
                <pre>${esc(out)}</pre>
              </div>
            `;
          })
          .join("");
      }

      detailSection.classList.remove("hidden");
      renderHistoryTable();
      if (scrollToSection) {
        detailSection.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    } catch (err) {
      showToast(`Gagal memuat detail pemindaian: ${err.message}`);
    }
  }

  function openFindingModal(finding) {
    const modal = document.getElementById("modal");
    if (!modal || !finding) return;

    const sevEl = document.getElementById("modal-sev");
    sevEl.className = `badge sev-${finding.severity}`;
    sevEl.textContent = finding.severity;

    document.getElementById("modal-title").textContent = finding.title || "Detail Temuan";

    const metaParts = [
      `Tool: ${finding.tool || "-"}`,
      `Lokasi: ${finding.target_location || "-"}`,
    ];
    if (finding.cve_id) metaParts.push(`CVE: ${finding.cve_id}`);
    if (finding.cwe_id) metaParts.push(`CWE: ${finding.cwe_id}`);
    if (finding.cvss_score !== null && finding.cvss_score !== undefined) {
      metaParts.push(`CVSS: ${finding.cvss_score}`);
    }
    document.getElementById("modal-meta").textContent = metaParts.join("  •  ");
    document.getElementById("modal-desc").textContent = finding.description || "-";
    document.getElementById("modal-rec").textContent = finding.recommendation || "-";
    document.getElementById("modal-evidence").textContent = finding.evidence || "-";

    const refsWrap = document.getElementById("modal-refs-wrap");
    const refsList = document.getElementById("modal-refs");
    const refs = finding.references || [];
    if (refsWrap && refsList) {
      if (refs.length) {
        refsList.innerHTML = refs
          .map((r) => `<li><a href="${esc(r)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a></li>`)
          .join("");
        refsWrap.classList.remove("hidden");
      } else {
        refsWrap.classList.add("hidden");
      }
    }

    modal.classList.remove("hidden");
  }

  function closeFindingModal() {
    const modal = document.getElementById("modal");
    if (modal) modal.classList.add("hidden");
  }

  async function deleteScan(scanId) {
    if (!window.confirm(`Hapus riwayat pemindaian #${scanId} beserta seluruh temuannya?`)) return;
    try {
      const res = await fetch(`/api/scans/${scanId}`, { method: "DELETE" });
      if (!res.ok) {
        showToast("Gagal menghapus pemindaian.");
        return;
      }
      if (currentDetailId === scanId) {
        currentDetailId = null;
        document.getElementById("detail-section")?.classList.add("hidden");
        const url = new URL(window.location.href);
        url.searchParams.delete("scan_id");
        window.history.replaceState({}, "", url.toString());
      }
      showToast(`Pemindaian #${scanId} berhasil dihapus.`);
      await loadScans();
    } catch (err) {
      showToast(`Gagal menghapus: ${err.message}`);
    }
  }

  function initHistoryPage() {
    const searchEl = document.getElementById("filter-search");
    const statusEl = document.getElementById("filter-status");
    const modeEl = document.getElementById("filter-mode");
    const resetBtn = document.getElementById("btn-reset-filter");
    const tbody = document.getElementById("scans-tbody");
    const findingsTbody = document.getElementById("findings-tbody");
    const closeDetailBtn = document.getElementById("btn-close-detail");
    const modal = document.getElementById("modal");
    const modalClose = document.getElementById("modal-close");

    searchEl?.addEventListener("input", renderHistoryTable);
    statusEl?.addEventListener("change", renderHistoryTable);
    modeEl?.addEventListener("change", renderHistoryTable);

    resetBtn?.addEventListener("click", () => {
      if (searchEl) searchEl.value = "";
      if (statusEl) statusEl.value = "all";
      if (modeEl) modeEl.value = "all";
      renderHistoryTable();
    });

    tbody?.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-action]");
      if (!btn) return;
      const id = Number(btn.dataset.id);
      if (btn.dataset.action === "view") {
        loadScanDetail(id, true);
      } else if (btn.dataset.action === "delete") {
        deleteScan(id);
      }
    });

    findingsTbody?.addEventListener("click", (e) => {
      const row = e.target.closest("tr[data-finding-index]");
      if (!row) return;
      const idx = Number(row.dataset.findingIndex);
      openFindingModal(currentFindings[idx]);
    });

    closeDetailBtn?.addEventListener("click", () => {
      currentDetailId = null;
      document.getElementById("detail-section")?.classList.add("hidden");
      const url = new URL(window.location.href);
      url.searchParams.delete("scan_id");
      window.history.replaceState({}, "", url.toString());
      renderHistoryTable();
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(btn.dataset.tab)?.classList.add("active");
      });
    });

    modalClose?.addEventListener("click", closeFindingModal);
    modal?.addEventListener("click", (e) => {
      if (e.target === modal) closeFindingModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeFindingModal();
    });
  }

  /* ===================== SHARED LOADER & TOPBAR ===================== */
  async function loadScans(silent = false) {
    try {
      const limit = isHistoryPage ? 200 : 5;
      const res = await fetch(`/api/scans?limit=${limit}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const scans = await res.json();
      allScans = scans;

      if (isHistoryPage) {
        updateHistoryStats(scans);
        renderHistoryTable();
      } else if (isScannerPage) {
        renderRecentScans(scans);
      }

      schedulePoll(scans);
    } catch (err) {
      if (!silent) showToast(`Gagal memuat data pemindaian: ${err.message}`);
    }
  }

  function initSharedControls() {
    document.getElementById("btn-refresh")?.addEventListener("click", () => {
      loadScans();
      if (isHistoryPage && currentDetailId) {
        loadScanDetail(currentDetailId, false);
      }
      showToast("Data diperbarui.");
    });

    document.getElementById("btn-update-templates")?.addEventListener("click", async () => {
      try {
        const res = await fetch("/api/system/update-templates", { method: "POST" });
        const data = await res.json();
        showToast(data.message || "Update template Nuclei dimulai di background.");
      } catch (err) {
        showToast(`Gagal memicu update template: ${err.message}`);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    initSharedControls();
    if (isScannerPage) initScannerPage();
    if (isHistoryPage) initHistoryPage();

    await loadScans();

    if (isHistoryPage) {
      const scanIdParam = new URLSearchParams(window.location.search).get("scan_id");
      if (scanIdParam && !Number.isNaN(Number(scanIdParam))) {
        await loadScanDetail(Number(scanIdParam), true);
      }
    }
  });
})();