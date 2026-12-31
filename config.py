"""Application configuration loaded from environment variables with sensible defaults."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("THREAT_DB_PATH", str(DATA_DIR / "threat_intel.db")))

# HTTP scraping defaults
REQUEST_TIMEOUT_SECONDS = int(os.getenv("SCRAPER_TIMEOUT", "15"))
MAX_ARTICLES_PER_SOURCE = int(os.getenv("MAX_ARTICLES_PER_SOURCE", "25"))
FETCH_ARTICLE_BODY_FOR_CVES = os.getenv("FETCH_ARTICLE_BODY", "false").lower() == "true"
USER_AGENT = os.getenv(
    "SCRAPER_USER_AGENT",
    "ThreatWatch-SecurityScraper/1.0 (+https://localhost; educational threat monitor)",
)

# Automated scheduler interval (minutes). Set to 0 to disable background polling.
SCRAPE_INTERVAL_MINUTES = int(os.getenv("SCRAPE_INTERVAL_MINUTES", "30"))

# Flask server settings
FLASK_HOST = os.getenv("FLASK_HOST", "127.0.0.1")
FLASK_PORT = int(os.getenv("FLASK_PORT", "5000"))
FLASK_DEBUG = os.getenv("FLASK_DEBUG", "false").lower() == "true"
