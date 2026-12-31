# ThreatWatch — Automated Security News Scraper & CVE Dashboard

[![CI](https://github.com/elansarialmahdi/threatwatch-security-scraper/actions/workflows/ci.yml/badge.svg)](https://github.com/elansarialmahdi/threatwatch-security-scraper/actions/workflows/ci.yml)

A Python-based cybersecurity news scraper, CVE extractor, SQLite threat database, and real-time threat monitoring dashboard.

## Screenshots

### Dashboard Overview & Threat Analytics
Live KPI metrics, clickable **Threat Severity Breakdown**, and **Coverage by Source** across all monitored cybersecurity feeds.

![ThreatWatch Dashboard Overview](docs/screenshots/dashboard-overview.png)

### Live Threat Feed & CVE Watchlist
Searchable, multi-facet threat feed paired with a sticky **CVE Watchlist** sidebar linking every extracted vulnerability directly to the NIST NVD.

![Threat Feed and CVE Watchlist](docs/screenshots/threat-feed-watchlist.png)

### Cross-Source CVE Correlation
Click any CVE in the watchlist or inside an article card to isolate every advisory and news story referencing that vulnerability across sources.

![Cross-Source CVE Filtering](docs/screenshots/cve-correlation-filter.png)

### Scraper Health & Run Diagnostics
Built-in run history modal displaying per-source status, scraping method (`rss`, `html_fallback`, `cisa_kev`), item counts, extracted CVEs, and response times.

![Scraper Health and Run History Modal](docs/screenshots/scraper-health-modal.png)

## Features

- **Multi-Source Web Scraping (`scraper/`)**: Collects security news and advisories from:
  - **Krebs on Security** (RSS + BeautifulSoup HTML fallback)
  - **The Hacker News** (RSS + BeautifulSoup HTML fallback)
  - **BleepingComputer** (RSS + BeautifulSoup HTML fallback)
  - **CISA Known Exploited Vulnerabilities (KEV)** (Official JSON feed)
  - **CISA Cybersecurity Advisories** (Official XML feed)
  - **Dark Reading** & **SecurityWeek** (RSS feeds)
- **CVE Extraction & Threat Classification (`scraper/parser.py`)**:
  - Regex-based extraction and normalization of `CVE-YYYY-NNNN` identifiers with direct NIST NVD links.
  - Automatic threat categorization (`Zero-Day`, `Ransomware`, `Vulnerability`, `Malware`, `Phishing`, `Data Breach`, `Supply Chain`, `APT / Espionage`, `Cloud & Identity`).
  - Rule-based severity scoring (`critical`, `high`, `medium`, `info`).
- **Relational SQLite Storage (`database/db.py`)**:
  - Deduplicates articles by URL, maintains a normalized many-to-many `articles` ↔ `cves` schema, and logs per-source scrape run diagnostics.
- **Automated Background Scheduler (`scraper/scheduler.py`)**:
  - Polls feeds automatically every 30 minutes (configurable via `SCRAPE_INTERVAL_MINUTES`), plus on-demand scraping via the dashboard or CLI.
- **Interactive Threat Dashboard (`app.py`, `templates/`, `static/`)**:
  - Live KPI cards, severity & source breakdown charts, full-text search, multi-facet filters, clickable CVE Watchlist, Scraper Health diagnostics modal, and CSV/JSON export.

## Quick Start

```powershell
# 1. Activate the virtual environment
.\.venv\Scripts\Activate.ps1

# 2. Run an initial scrape from the CLI (optional; the dashboard also auto-scrapes if empty)
python cli.py scrape

# 3. Start the web dashboard
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## CLI Usage

```powershell
python cli.py scrape                  # Scrape all enabled sources
python cli.py scrape --deep           # Also fetch full article HTML for deeper CVE extraction
python cli.py cves -q CVE-2026        # List tracked CVEs matching a prefix
python cli.py stats                   # Print summary database statistics
python cli.py export --format csv --output threats.csv
```

## Running Tests

```powershell
pytest -v
```

## Configuration (Environment Variables)

| Variable | Default | Description |
| --- | --- | --- |
| `THREAT_DB_PATH` | `data/threat_intel.db` | SQLite database file location |
| `SCRAPE_INTERVAL_MINUTES` | `30` | Background polling interval (`0` disables scheduler) |
| `MAX_ARTICLES_PER_SOURCE` | `25` | Max items ingested per source per run |
| `FETCH_ARTICLE_BODY` | `false` | If `true`, fetches article HTML pages for extra CVE mentions |
| `FLASK_PORT` | `5000` | Dashboard HTTP port |
