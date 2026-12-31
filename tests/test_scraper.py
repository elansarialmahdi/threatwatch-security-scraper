"""Unit and integration tests for ThreatWatch parser, scraper, database, and Flask API."""

from __future__ import annotations

from pathlib import Path

from app import create_app
from database.db import ThreatDatabase
from scraper.engine import SecurityNewsScraper
from scraper.parser import (
    classify_categories,
    clean_html,
    estimate_severity,
    extract_cves,
    parse_datetime,
)
from scraper.sources import HtmlSelectors, SourceConfig


SAMPLE_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>The Hacker News</title>
    <item>
      <title>Critical Zero-Day RCE Flaw CVE-2026-12345 Exploited in the Wild</title>
      <link>https://thehackernews.com/2026/12/critical-zero-day.html</link>
      <pubDate>Thu, 31 Dec 2026 12:00:00 +0000</pubDate>
      <description><![CDATA[<p>Attackers are actively exploiting <b>cve-2026-12345</b> and CVE-2025-99999 via unauthenticated RCE.</p>]]></description>
    </item>
    <item>
      <title>New Phishing Campaign Targets Cloud Admins</title>
      <link>https://thehackernews.com/2026/12/phishing-cloud.html</link>
      <pubDate>Thu, 31 Dec 2026 10:00:00 +0000</pubDate>
      <description>Credential harvesting targeting Azure and Okta SSO accounts.</description>
    </item>
  </channel>
</rss>
"""

SAMPLE_HTML = """
<html><body>
  <article>
    <h2 class="entry-title"><a href="/2026/12/ransomware-alert/">LockBit Ransomware Exploits CVE-2026-54321</a></h2>
    <time class="entry-date" datetime="2026-12-30T18:30:00Z">December 30, 2026</time>
    <div class="entry-summary"><p>Ransomware affiliates are abusing CVE-2026-54321 for initial access.</p></div>
  </article>
</body></html>
"""

SAMPLE_CISA_KEV = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2026-77777",
            "vendorProject": "Acme",
            "product": "EdgeGateway",
            "vulnerabilityName": "Acme EdgeGateway Remote Code Execution",
            "dateAdded": "2026-12-30",
            "shortDescription": "Acme EdgeGateway contains an OS command injection vulnerability.",
            "requiredAction": "Apply mitigations per vendor instructions.",
            "knownRansomwareCampaignUse": "Known",
        }
    ]
}


def test_cve_extraction_and_normalization() -> None:
    cves = extract_cves(
        "Patch cve-2026-0001 and CVE-2025-44321 immediately!",
        "Duplicate CVE-2026-0001 should not repeat; invalid CVE-20-12 ignored.",
    )
    assert cves == ["CVE-2026-0001", "CVE-2025-44321"]


def test_html_cleaning_and_datetime_parsing() -> None:
    cleaned = clean_html("<div><script>alert(1)</script><p>Hello &amp; <b>world</b></p></div>")
    assert cleaned == "Hello & world"
    assert parse_datetime("Thu, 31 Dec 2026 12:00:00 +0000") == "2026-12-31T12:00:00+00:00"
    assert parse_datetime("2026-12-30") == "2026-12-30T00:00:00+00:00"


def test_severity_and_categories() -> None:
    cats = classify_categories(
        "Zero-Day Ransomware Campaign Exploits CVE-2026-11111",
        "Actively exploited vulnerability hitting cloud servers",
        ["CVE-2026-11111"],
    )
    assert "Zero-Day" in cats
    assert "Ransomware" in cats
    assert "Vulnerability" in cats
    assert estimate_severity("Zero-day actively exploited", "RCE flaw", ["CVE-2026-11111"]) == "critical"
    assert estimate_severity("Weekly security roundup", "General commentary", []) == "info"


def test_rss_html_and_kev_parsers(tmp_path: Path) -> None:
    db = ThreatDatabase(tmp_path / "test.db")
    scraper = SecurityNewsScraper(db)

    rss_source = SourceConfig(
        source_id="thehackernews",
        name="The Hacker News",
        homepage_url="https://thehackernews.com/",
        feed_url="https://feeds.feedburner.com/TheHackersNews",
    )
    rss_items = scraper.parse_rss_xml(SAMPLE_RSS, rss_source)
    assert len(rss_items) == 2
    assert rss_items[0]["cves"] == ["CVE-2026-12345", "CVE-2025-99999"]
    assert rss_items[0]["severity"] == "critical"
    assert "Cloud & Identity" in rss_items[1]["categories"]

    html_source = SourceConfig(
        source_id="krebs",
        name="Krebs on Security",
        homepage_url="https://krebsonsecurity.com/",
        feed_url="https://krebsonsecurity.com/feed/",
        html_fallback=HtmlSelectors(
            article_container="article",
            title="h2.entry-title a",
            link="h2.entry-title a",
            summary=".entry-summary p",
            date="time.entry-date",
        ),
    )
    html_items = scraper.parse_html_page(SAMPLE_HTML, html_source)
    assert len(html_items) == 1
    assert html_items[0]["url"] == "https://krebsonsecurity.com/2026/12/ransomware-alert/"
    assert html_items[0]["cves"] == ["CVE-2026-54321"]

    kev_source = SourceConfig(
        source_id="cisa_kev",
        name="CISA KEV",
        homepage_url="https://www.cisa.gov/",
        feed_url="https://www.cisa.gov/kev.json",
        source_type="cisa_kev",
    )
    kev_items = scraper.parse_cisa_kev_json(SAMPLE_CISA_KEV, kev_source)
    assert len(kev_items) == 1
    assert kev_items[0]["severity"] == "critical"
    assert "Ransomware" in kev_items[0]["categories"]
    assert kev_items[0]["cves"] == ["CVE-2026-77777"]


def test_database_deduplication_and_flask_api(tmp_path: Path) -> None:
    db_file = tmp_path / "api_test.db"
    app = create_app(db_path=db_file, start_scheduler=False)
    db: ThreatDatabase = app.config["THREAT_DB"]
    scraper: SecurityNewsScraper = app.config["THREAT_SCRAPER"]

    rss_source = SourceConfig(
        source_id="thehackernews",
        name="The Hacker News",
        homepage_url="https://thehackernews.com/",
        feed_url="https://feeds.feedburner.com/TheHackersNews",
    )
    items = scraper.parse_rss_xml(SAMPLE_RSS, rss_source)
    new1, _ = db.upsert_articles(items)
    new2, _ = db.upsert_articles(items)  # Duplicate insert
    assert new1 == 2
    assert new2 == 0

    client = app.test_client()
    assert client.get("/").status_code == 200

    stats = client.get("/api/stats").get_json()
    assert stats["total_articles"] == 2
    assert stats["total_cves"] == 2

    cve_filtered = client.get("/api/articles?cve=CVE-2026-12345").get_json()
    assert cve_filtered["total"] == 1
    assert "CVE-2026-12345" in [c["cve_id"] for c in cve_filtered["items"][0]["cves"]]

    cves_resp = client.get("/api/cves").get_json()
    assert len(cves_resp["items"]) == 2

    csv_resp = client.get("/api/export?format=csv")
    assert csv_resp.status_code == 200
    assert "CVE-2026-12345" in csv_resp.get_data(as_text=True)
