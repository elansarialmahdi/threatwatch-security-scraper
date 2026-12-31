/* ThreatWatch Dashboard Client */

const state = {
  q: "",
  source: "",
  severity: "",
  category: "",
  cve: "",
  cveOnly: false,
  cveQuery: "",
  limit: 30,
  offset: 0,
  total: 0,
  articles: [],
  stats: null,
};

const els = {
  syncText: document.getElementById("syncText"),
  statusDot: document.getElementById("statusDot"),
  btnScrape: document.getElementById("btnScrape"),
  btnScrapeLabel: document.getElementById("btnScrapeLabel"),
  scrapeSpinner: document.getElementById("scrapeSpinner"),
  btnHealth: document.getElementById("btnHealth"),
  btnExportCsv: document.getElementById("btnExportCsv"),
  btnExportJson: document.getElementById("btnExportJson"),
  kpiTotalArticles: document.getElementById("kpiTotalArticles"),
  kpiArticlesWithCves: document.getElementById("kpiArticlesWithCves"),
  kpiTotalCves: document.getElementById("kpiTotalCves"),
  kpiCriticalHigh: document.getElementById("kpiCriticalHigh"),
  kpiCriticalBreakdown: document.getElementById("kpiCriticalBreakdown"),
  kpiSources: document.getElementById("kpiSources"),
  kpiLastRunMeta: document.getElementById("kpiLastRunMeta"),
  severityBar: document.getElementById("severityBar"),
  severityLegend: document.getElementById("severityLegend"),
  sourceBars: document.getElementById("sourceBars"),
  searchInput: document.getElementById("searchInput"),
  sourceFilter: document.getElementById("sourceFilter"),
  severityFilter: document.getElementById("severityFilter"),
  categoryFilter: document.getElementById("categoryFilter"),
  cveOnlyToggle: document.getElementById("cveOnlyToggle"),
  activeFilters: document.getElementById("activeFilters"),
  feedTitle: document.getElementById("feedTitle"),
  feedCount: document.getElementById("feedCount"),
  articleList: document.getElementById("articleList"),
  paginationBar: document.getElementById("paginationBar"),
  btnLoadMore: document.getElementById("btnLoadMore"),
  cveSearchInput: document.getElementById("cveSearchInput"),
  cveList: document.getElementById("cveList"),
  cveListCount: document.getElementById("cveListCount"),
  healthModal: document.getElementById("healthModal"),
  healthModalBody: document.getElementById("healthModalBody"),
  btnCloseHealth: document.getElementById("btnCloseHealth"),
  toast: document.getElementById("toast"),
};

let toastTimer = null;

function showToast(message) {
  els.toast.textContent = message;
  els.toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    els.toast.hidden = true;
  }, 4200);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatRelativeTime(isoString) {
  if (!isoString) return "unknown";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSec < 60) return "just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay}d ago`;
  return date.toISOString().slice(0, 10);
}

function buildArticleParams(offset = 0) {
  const params = new URLSearchParams();
  if (state.q) params.set("q", state.q);
  if (state.source) params.set("source", state.source);
  if (state.severity) params.set("severity", state.severity);
  if (state.category) params.set("category", state.category);
  if (state.cve) params.set("cve", state.cve);
  if (state.cveOnly) params.set("cve_only", "true");
  params.set("limit", String(state.limit));
  params.set("offset", String(offset));
  return params;
}

async function fetchStats() {
  const res = await fetch("/api/stats");
  const stats = await res.json();
  state.stats = stats;
  renderStats(stats);
  populateFilterOptions(stats);
}

function renderStats(stats) {
  els.kpiTotalArticles.textContent = stats.total_articles.toLocaleString();
  els.kpiArticlesWithCves.textContent = `${stats.articles_with_cves} mention at least one CVE`;
  els.kpiTotalCves.textContent = stats.total_cves.toLocaleString();
  els.kpiCriticalHigh.textContent = stats.critical_high_count.toLocaleString();
  const sc = stats.severity_counts || {};
  els.kpiCriticalBreakdown.textContent = `${sc.critical || 0} critical · ${sc.high || 0} high`;

  const configuredCount = (stats.configured_sources || []).length;
  els.kpiSources.textContent = `${stats.sources.length} / ${configuredCount}`;

  const lastRun = stats.last_run;
  const sched = stats.scheduler || {};
  if (sched.is_scraping) {
    els.statusDot.className = "status-dot busy";
    els.syncText.textContent = "Scraping live feeds...";
  } else if (lastRun) {
    const okCount = (lastRun.source_results || []).filter((r) => r.status === "ok").length;
    const totalCount = (lastRun.source_results || []).length;
    els.statusDot.className = lastRun.status === "failed" ? "status-dot warn" : "status-dot";
    els.syncText.textContent = `Last sync ${formatRelativeTime(lastRun.finished_at || lastRun.started_at)} · auto ${sched.interval_minutes || 0}m`;
    els.kpiLastRunMeta.textContent = `Last run: ${okCount}/${totalCount} feeds OK (+${lastRun.new_articles} new)`;
  } else {
    els.statusDot.className = "status-dot warn";
    els.syncText.textContent = "No scrape run yet";
    els.kpiLastRunMeta.textContent = "Click 'Scrape Now' to collect feeds";
  }

  // Severity Bar & Legend
  const total = Math.max(stats.total_articles, 1);
  const levels = ["critical", "high", "medium", "info"];
  els.severityBar.innerHTML = levels
    .map((lvl) => {
      const count = sc[lvl] || 0;
      const pct = ((count / total) * 100).toFixed(1);
      return `<div class="sev-segment ${lvl}" style="width:${pct}%" title="${lvl.toUpperCase()}: ${count}" data-sev="${lvl}"></div>`;
    })
    .join("");

  els.severityLegend.innerHTML = levels
    .map((lvl) => {
      const count = sc[lvl] || 0;
      return `
        <button type="button" class="legend-btn" data-sev="${lvl}">
          <span class="legend-label"><span class="legend-dot ${lvl}"></span>${lvl}</span>
          <span class="legend-count">${count}</span>
        </button>`;
    })
    .join("");

  // Source Bars
  const maxSourceCount = Math.max(...stats.sources.map((s) => s.count), 1);
  if (!stats.sources.length) {
    els.sourceBars.innerHTML = `<div class="empty-state">No articles collected yet.</div>`;
  } else {
    els.sourceBars.innerHTML = stats.sources
      .map((s) => {
        const pct = Math.max(4, Math.round((s.count / maxSourceCount) * 100));
        return `
          <div class="source-bar-row" data-source-id="${escapeHtml(s.source_id)}" title="Filter by ${escapeHtml(s.source)}">
            <span class="source-bar-name">${escapeHtml(s.source)}</span>
            <div class="source-bar-track"><div class="source-bar-fill" style="width:${pct}%"></div></div>
            <span class="source-bar-val">${s.count}</span>
          </div>`;
      })
      .join("");
  }
}

function populateFilterOptions(stats) {
  const prevSource = state.source;
  const sources = stats.configured_sources || [];
  els.sourceFilter.innerHTML =
    `<option value="">All Sources</option>` +
    sources
      .map((s) => `<option value="${escapeHtml(s.source_id)}">${escapeHtml(s.name)}</option>`)
      .join("");
  els.sourceFilter.value = prevSource;

  const prevCat = state.category;
  const cats = stats.top_categories || [];
  els.categoryFilter.innerHTML =
    `<option value="">All Categories</option>` +
    cats
      .map((c) => `<option value="${escapeHtml(c.category)}">${escapeHtml(c.category)} (${c.count})</option>`)
      .join("");
  els.categoryFilter.value = prevCat;
}

async function fetchArticles(append = false) {
  const offset = append ? state.offset + state.limit : 0;
  const res = await fetch(`/api/articles?${buildArticleParams(offset)}`);
  const data = await res.json();

  state.offset = offset;
  state.total = data.total;
  state.articles = append ? [...state.articles, ...data.items] : data.items;

  renderActiveFilters();
  renderArticles();
}

function renderActiveFilters() {
  const chips = [];
  if (state.q) chips.push({ key: "q", label: `Search: "${state.q}"` });
  if (state.source) {
    const srcObj = (state.stats?.configured_sources || []).find((s) => s.source_id === state.source);
    chips.push({ key: "source", label: `Source: ${srcObj ? srcObj.name : state.source}` });
  }
  if (state.severity) chips.push({ key: "severity", label: `Severity: ${state.severity.toUpperCase()}` });
  if (state.category) chips.push({ key: "category", label: `Category: ${state.category}` });
  if (state.cve) chips.push({ key: "cve", label: `CVE: ${state.cve}` });
  if (state.cveOnly) chips.push({ key: "cveOnly", label: "CVEs Only" });

  els.activeFilters.innerHTML = chips
    .map(
      (c) => `
      <span class="filter-chip">
        ${escapeHtml(c.label)}
        <button type="button" data-clear="${c.key}" aria-label="Remove filter">×</button>
      </span>`
    )
    .join("");
}

function renderArticles() {
  els.feedCount.textContent = `${state.articles.length} of ${state.total} items`;
  els.feedTitle.textContent = state.cve
    ? `Articles mentioning ${state.cve}`
    : "Latest Security Intelligence";

  if (!state.articles.length) {
    els.articleList.innerHTML = `
      <div class="empty-state">
        No security articles match the current filters. Try clearing filters or clicking <strong>Scrape Now</strong>.
      </div>`;
    els.paginationBar.hidden = true;
    return;
  }

  els.articleList.innerHTML = state.articles
    .map((item) => {
      const sev = escapeHtml(item.severity || "info");
      const cvesHtml = (item.cves || [])
        .map(
          (c) => `
          <span class="cve-chip-group">
            <button type="button" class="cve-chip-btn" data-cve="${escapeHtml(c.cve_id)}" title="Filter feed by ${escapeHtml(c.cve_id)}">
              ${escapeHtml(c.cve_id)}
            </button>
            <a class="cve-nvd-link" href="${escapeHtml(c.nvd_url)}" target="_blank" rel="noopener noreferrer" title="Open in NIST NVD">NVD ↗</a>
          </span>`
        )
        .join("");

      const catsHtml = (item.categories || [])
        .map(
          (cat) =>
            `<button type="button" class="cat-tag" data-cat="${escapeHtml(cat)}">${escapeHtml(cat)}</button>`
        )
        .join("");

      return `
        <article class="article-card sev-${sev}">
          <div class="article-meta">
            <span class="badge badge-${sev}">${sev}</span>
            <span class="source-tag">${escapeHtml(item.source)}</span>
            <span class="time-tag" title="${escapeHtml(item.published_at)}">${escapeHtml(formatRelativeTime(item.published_at))}</span>
          </div>
          <h3 class="article-title">
            <a href="${escapeHtml(item.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(item.title)}</a>
          </h3>
          ${item.summary ? `<p class="article-summary">${escapeHtml(item.summary)}</p>` : ""}
          <div class="article-footer">
            ${cvesHtml}
            ${catsHtml}
          </div>
        </article>`;
    })
    .join("");

  els.paginationBar.hidden = state.articles.length >= state.total;
}

async function fetchCves() {
  const params = new URLSearchParams({ limit: "80" });
  if (state.cveQuery) params.set("q", state.cveQuery);
  const res = await fetch(`/api/cves?${params}`);
  const data = await res.json();
  renderCves(data.items || []);
}

function renderCves(items) {
  els.cveListCount.textContent = String(items.length);
  if (!items.length) {
    els.cveList.innerHTML = `<div class="empty-state">No CVEs tracked yet.</div>`;
    return;
  }

  els.cveList.innerHTML = items
    .map((c) => {
      const isActive = state.cve === c.cve_id ? "active" : "";
      const sev = escapeHtml(c.severity || "info");
      return `
        <div class="cve-item ${isActive}" data-cve="${escapeHtml(c.cve_id)}">
          <div class="cve-item-top">
            <span class="cve-code">${escapeHtml(c.cve_id)}</span>
            <span class="badge badge-${sev}">${c.article_count} ${c.article_count === 1 ? "ref" : "refs"}</span>
          </div>
          <div class="cve-item-meta">
            <span class="cve-sources" title="${escapeHtml(c.sources.join(", "))}">${escapeHtml(c.sources.join(", "))}</span>
            <a class="nvd-ext" href="${escapeHtml(c.nvd_url)}" target="_blank" rel="noopener noreferrer" onclick="event.stopPropagation()">NVD ↗</a>
          </div>
        </div>`;
    })
    .join("");
}

async function triggerScrape() {
  els.btnScrape.disabled = true;
  els.scrapeSpinner.classList.add("spinning");
  els.btnScrapeLabel.textContent = "Scraping...";
  els.statusDot.className = "status-dot busy";
  els.syncText.textContent = "Scraping live feeds...";

  try {
    const res = await fetch("/api/scrape", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ deep: false }),
    });
    const data = await res.json();
    if (res.status === 409) {
      showToast("A scrape run is already in progress.");
    } else {
      showToast(
        `Scrape complete: ${data.new_articles} new articles, ${data.cves_extracted} CVE links (${data.sources_succeeded}/${data.sources_total} sources OK).`
      );
    }
    await Promise.all([fetchStats(), fetchArticles(false), fetchCves()]);
  } catch (err) {
    showToast(`Scrape failed: ${err.message}`);
  } finally {
    els.btnScrape.disabled = false;
    els.scrapeSpinner.classList.remove("spinning");
    els.btnScrapeLabel.textContent = "Scrape Now";
  }
}

async function openHealthModal() {
  els.healthModal.hidden = false;
  els.healthModalBody.innerHTML = `<div class="empty-state">Loading scrape history...</div>`;
  const res = await fetch("/api/runs?limit=10");
  const data = await res.json();
  const runs = data.items || [];

  if (!runs.length) {
    els.healthModalBody.innerHTML = `<div class="empty-state">No scrape runs recorded yet.</div>`;
    return;
  }

  els.healthModalBody.innerHTML = runs
    .map((run) => {
      const badgeClass = run.status === "success" ? "badge-ok" : run.status === "partial" ? "badge-medium" : "badge-critical";
      const rows = (run.source_results || [])
        .map(
          (src) => `
          <tr>
            <td>${escapeHtml(src.source)}</td>
            <td><span class="badge ${src.status === "ok" ? "badge-ok" : "badge-critical"}">${escapeHtml(src.status)}</span></td>
            <td><code>${escapeHtml(src.method)}</code></td>
            <td>${src.fetched}</td>
            <td>${src.cves_found}</td>
            <td>${src.duration_ms} ms</td>
            <td class="error-text">${escapeHtml(src.error || "")}</td>
          </tr>`
        )
        .join("");

      return `
        <div class="run-card">
          <div class="run-card-header">
            <strong>Run #${run.id} · ${escapeHtml(formatRelativeTime(run.started_at))}</strong>
            <span>Fetched: ${run.articles_fetched} | New: ${run.new_articles} | CVE links: ${run.cves_extracted}</span>
            <span class="badge ${badgeClass}">${escapeHtml(run.status)}</span>
          </div>
          ${
            rows
              ? `<table class="run-table">
                  <thead>
                    <tr><th>Source</th><th>Status</th><th>Method</th><th>Items</th><th>CVEs</th><th>Time</th><th>Error</th></tr>
                  </thead>
                  <tbody>${rows}</tbody>
                </table>`
              : ""
          }
        </div>`;
    })
    .join("");
}

function downloadExport(format) {
  const params = buildArticleParams(0);
  params.set("format", format);
  window.location.href = `/api/export?${params.toString()}`;
}

function bindEvents() {
  let searchTimeout = null;
  els.searchInput.addEventListener("input", () => {
    clearTimeout(searchTimeout);
    searchTimeout = setTimeout(() => {
      state.q = els.searchInput.value.trim();
      fetchArticles(false);
    }, 250);
  });

  els.sourceFilter.addEventListener("change", () => {
    state.source = els.sourceFilter.value;
    fetchArticles(false);
  });

  els.severityFilter.addEventListener("change", () => {
    state.severity = els.severityFilter.value;
    fetchArticles(false);
  });

  els.categoryFilter.addEventListener("change", () => {
    state.category = els.categoryFilter.value;
    fetchArticles(false);
  });

  els.cveOnlyToggle.addEventListener("change", () => {
    state.cveOnly = els.cveOnlyToggle.checked;
    fetchArticles(false);
  });

  els.activeFilters.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-clear]");
    if (!btn) return;
    const key = btn.dataset.clear;
    if (key === "q") { state.q = ""; els.searchInput.value = ""; }
    if (key === "source") { state.source = ""; els.sourceFilter.value = ""; }
    if (key === "severity") { state.severity = ""; els.severityFilter.value = ""; }
    if (key === "category") { state.category = ""; els.categoryFilter.value = ""; }
    if (key === "cve") { state.cve = ""; fetchCves(); }
    if (key === "cveOnly") { state.cveOnly = false; els.cveOnlyToggle.checked = false; }
    fetchArticles(false);
  });

  // Severity bar & legend click
  const onSeverityClick = (e) => {
    const el = e.target.closest("[data-sev]");
    if (!el) return;
    const sev = el.dataset.sev;
    state.severity = state.severity === sev ? "" : sev;
    els.severityFilter.value = state.severity;
    fetchArticles(false);
  };
  els.severityBar.addEventListener("click", onSeverityClick);
  els.severityLegend.addEventListener("click", onSeverityClick);

  // Source bar click
  els.sourceBars.addEventListener("click", (e) => {
    const row = e.target.closest("[data-source-id]");
    if (!row) return;
    const sid = row.dataset.sourceId;
    state.source = state.source === sid ? "" : sid;
    els.sourceFilter.value = state.source;
    fetchArticles(false);
  });

  // Article CVE or category chip click
  els.articleList.addEventListener("click", (e) => {
    const cveBtn = e.target.closest("[data-cve]");
    if (cveBtn) {
      state.cve = state.cve === cveBtn.dataset.cve ? "" : cveBtn.dataset.cve;
      fetchArticles(false);
      fetchCves();
      return;
    }
    const catBtn = e.target.closest("[data-cat]");
    if (catBtn) {
      state.category = state.category === catBtn.dataset.cat ? "" : catBtn.dataset.cat;
      els.categoryFilter.value = state.category;
      fetchArticles(false);
    }
  });

  // CVE Watchlist sidebar
  let cveTimer = null;
  els.cveSearchInput.addEventListener("input", () => {
    clearTimeout(cveTimer);
    cveTimer = setTimeout(() => {
      state.cveQuery = els.cveSearchInput.value.trim();
      fetchCves();
    }, 200);
  });

  els.cveList.addEventListener("click", (e) => {
    const item = e.target.closest(".cve-item");
    if (!item) return;
    const code = item.dataset.cve;
    state.cve = state.cve === code ? "" : code;
    fetchArticles(false);
    fetchCves();
  });

  els.btnLoadMore.addEventListener("click", () => fetchArticles(true));
  els.btnScrape.addEventListener("click", triggerScrape);
  els.btnExportCsv.addEventListener("click", () => downloadExport("csv"));
  els.btnExportJson.addEventListener("click", () => downloadExport("json"));
  els.btnHealth.addEventListener("click", openHealthModal);
  els.btnCloseHealth.addEventListener("click", () => { els.healthModal.hidden = true; });
  els.healthModal.addEventListener("click", (e) => {
    if (e.target === els.healthModal) els.healthModal.hidden = true;
  });
}

async function init() {
  bindEvents();
  await Promise.all([fetchStats(), fetchArticles(false), fetchCves()]);

  // Poll softly if an initial scrape is running on startup
  setInterval(async () => {
    if (state.stats?.scheduler?.is_scraping) {
      await Promise.all([fetchStats(), fetchArticles(false), fetchCves()]);
    }
  }, 4000);
}

init();
