"""Core multi-source web scraping engine with RSS, HTML fallback, and CISA KEV support."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Sequence
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

import config
from database.db import ThreatDatabase
from scraper.parser import (
    classify_categories,
    clean_html,
    estimate_severity,
    extract_cves,
    parse_datetime,
)
from scraper.sources import DEFAULT_SOURCES, SourceConfig

logger = logging.getLogger(__name__)


class SecurityNewsScraper:
    """Fetches, parses, enriches, and stores cybersecurity news and vulnerabilities."""

    def __init__(
        self,
        db: ThreatDatabase,
        sources: Sequence[SourceConfig] = DEFAULT_SOURCES,
        *,
        timeout: int = config.REQUEST_TIMEOUT_SECONDS,
        max_per_source: int = config.MAX_ARTICLES_PER_SOURCE,
        fetch_body_for_cves: bool = config.FETCH_ARTICLE_BODY_FOR_CVES,
        session: requests.Session | None = None,
    ) -> None:
        self.db = db
        self.sources = [s for s in sources if s.enabled]
        self.timeout = timeout
        self.max_per_source = max_per_source
        self.fetch_body_for_cves = fetch_body_for_cves
        self._lock = threading.Lock()
        self._is_running = False

        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "User-Agent": config.USER_AGENT,
                "Accept": "application/rss+xml, application/xml, application/json, text/html;q=0.9, */*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            }
        )

    @property
    def is_running(self) -> bool:
        return self._is_running

    def scrape_all(self, *, deep: bool | None = None) -> dict[str, Any]:
        """Run a full scrape across all enabled sources and persist results."""
        if not self._lock.acquire(blocking=False):
            return {
                "status": "already_running",
                "message": "A scrape run is already in progress.",
            }

        self._is_running = True
        use_deep = self.fetch_body_for_cves if deep is None else deep
        run_id = self.db.start_scrape_run()
        all_items: list[dict[str, Any]] = []
        source_results: list[dict[str, Any]] = []

        try:
            for source in self.sources:
                started = time.perf_counter()
                try:
                    items, method = self._scrape_source(source, deep=use_deep)
                    elapsed_ms = int((time.perf_counter() - started) * 1000)
                    cve_count = sum(len(item.get("cves", [])) for item in items)
                    all_items.extend(items)
                    source_results.append(
                        {
                            "source_id": source.source_id,
                            "source": source.name,
                            "status": "ok",
                            "method": method,
                            "fetched": len(items),
                            "cves_found": cve_count,
                            "duration_ms": elapsed_ms,
                            "error": "",
                        }
                    )
                    logger.info(
                        "Scraped %s via %s: %d items (%d CVEs) in %dms",
                        source.name,
                        method,
                        len(items),
                        cve_count,
                        elapsed_ms,
                    )
                except Exception as exc:
                    elapsed_ms = int((time.perf_counter() - started) * 1000)
                    logger.warning("Failed to scrape %s: %s", source.name, exc)
                    source_results.append(
                        {
                            "source_id": source.source_id,
                            "source": source.name,
                            "status": "error",
                            "method": source.source_type,
                            "fetched": 0,
                            "cves_found": 0,
                            "duration_ms": elapsed_ms,
                            "error": str(exc)[:240],
                        }
                    )

            new_articles, cve_links = self.db.upsert_articles(all_items)
            ok_sources = sum(1 for r in source_results if r["status"] == "ok")
            if ok_sources == len(source_results):
                run_status = "success"
            elif ok_sources > 0:
                run_status = "partial"
            else:
                run_status = "failed"

            self.db.finish_scrape_run(
                run_id=run_id,
                status=run_status,
                articles_fetched=len(all_items),
                new_articles=new_articles,
                cves_extracted=cve_links,
                source_results=source_results,
            )

            return {
                "run_id": run_id,
                "status": run_status,
                "articles_fetched": len(all_items),
                "new_articles": new_articles,
                "cves_extracted": cve_links,
                "sources_succeeded": ok_sources,
                "sources_total": len(source_results),
                "source_results": source_results,
            }
        except Exception as exc:
            self.db.finish_scrape_run(
                run_id=run_id,
                status="failed",
                articles_fetched=len(all_items),
                new_articles=0,
                cves_extracted=0,
                source_results=source_results,
                error_message=str(exc),
            )
            raise
        finally:
            self._is_running = False
            self._lock.release()

    def _scrape_source(
        self, source: SourceConfig, *, deep: bool = False
    ) -> tuple[list[dict[str, Any]], str]:
        if source.source_type == "cisa_kev":
            return self._scrape_cisa_kev(source), "cisa_kev"

        if source.source_type == "rss":
            try:
                items = self._scrape_rss(source, deep=deep)
                if items:
                    return items, "rss"
            except Exception as rss_exc:
                if source.html_fallback is None:
                    raise
                logger.info(
                    "RSS failed for %s (%s); trying HTML fallback.",
                    source.name,
                    rss_exc,
                )
                return self._scrape_html(source), "html_fallback"

        if source.html_fallback is not None:
            return self._scrape_html(source), "html"

        return [], source.source_type

    def _scrape_rss(
        self, source: SourceConfig, *, deep: bool = False
    ) -> list[dict[str, Any]]:
        resp = self.session.get(source.feed_url, timeout=self.timeout)
        resp.raise_for_status()
        return self.parse_rss_xml(resp.text, source, deep=deep)

    def parse_rss_xml(
        self, xml_text: str, source: SourceConfig, *, deep: bool = False
    ) -> list[dict[str, Any]]:
        """Parse RSS 2.0 or Atom XML text into normalized article dicts."""
        soup = BeautifulSoup(xml_text, "xml")
        entries = soup.find_all("item")
        is_atom = False
        if not entries:
            entries = soup.find_all("entry")
            is_atom = True

        results: list[dict[str, Any]] = []
        for entry in entries[: self.max_per_source]:
            title_tag = entry.find("title")
            title = clean_html(title_tag.get_text(" ", strip=True), max_length=240) if title_tag else ""
            if not title:
                continue

            link = ""
            if is_atom:
                link_tag = entry.find("link", attrs={"href": True})
                if link_tag:
                    link = link_tag.get("href", "").strip()
            else:
                link_tag = entry.find("link")
                if link_tag:
                    link = link_tag.get_text(strip=True)
            if not link:
                guid = entry.find("guid")
                if guid and guid.get_text(strip=True).startswith("http"):
                    link = guid.get_text(strip=True)
            if not link:
                continue

            desc_tag = entry.find("description") or entry.find("summary")
            content_tag = entry.find("encoded")
            if content_tag is None:
                for candidate in entry.find_all("content"):
                    if getattr(candidate, "prefix", None) != "media":
                        content_tag = candidate
                        break
            raw_desc = desc_tag.get_text(" ", strip=True) if desc_tag else ""
            raw_content = content_tag.get_text(" ", strip=True) if content_tag else ""

            summary = clean_html(raw_desc, max_length=400) or clean_html(raw_content, max_length=400)
            date_tag = (
                entry.find("pubDate")
                or entry.find("published")
                or entry.find("updated")
                or entry.find("date")
            )
            published_at = parse_datetime(date_tag.get_text(strip=True) if date_tag else None)

            author_tag = entry.find("creator") or entry.find("author")
            author = clean_html(author_tag.get_text(" ", strip=True), max_length=80) if author_tag else ""

            extra_body = ""
            if deep:
                extra_body = self._fetch_article_text(link)

            cves = extract_cves(title, raw_desc, raw_content, extra_body)
            categories = classify_categories(title, f"{summary} {raw_content[:600]}", cves)
            severity = estimate_severity(title, summary, cves, source_id=source.source_id)

            results.append(
                {
                    "source": source.name,
                    "source_id": source.source_id,
                    "title": title,
                    "url": link,
                    "summary": summary,
                    "published_at": published_at,
                    "severity": severity,
                    "categories": categories,
                    "author": author,
                    "cves": cves,
                }
            )

        return results

    def _scrape_html(self, source: SourceConfig) -> list[dict[str, Any]]:
        resp = self.session.get(source.homepage_url, timeout=self.timeout)
        resp.raise_for_status()
        return self.parse_html_page(resp.text, source)

    def parse_html_page(self, html_text: str, source: SourceConfig) -> list[dict[str, Any]]:
        """Parse an HTML listing page using the source's CSS selectors."""
        selectors = source.html_fallback
        if selectors is None:
            return []

        soup = BeautifulSoup(html_text, "html.parser")
        containers = soup.select(selectors.article_container)
        results: list[dict[str, Any]] = []
        seen_urls: set[str] = set()

        for node in containers:
            if len(results) >= self.max_per_source:
                break
            title_el = node.select_one(selectors.title)
            link_el = node.select_one(selectors.link)
            if not title_el or not link_el:
                continue

            href = (link_el.get("href") or "").strip()
            if not href:
                continue
            full_url = urljoin(source.homepage_url, href)
            if full_url in seen_urls:
                continue
            seen_urls.add(full_url)

            title = clean_html(title_el.get_text(" ", strip=True), max_length=240)
            if not title:
                continue

            summary_el = node.select_one(selectors.summary) if selectors.summary else None
            summary = clean_html(summary_el.get_text(" ", strip=True), max_length=400) if summary_el else ""

            date_el = node.select_one(selectors.date) if selectors.date else None
            raw_date = ""
            if date_el:
                raw_date = date_el.get("datetime") or date_el.get_text(" ", strip=True)
            published_at = parse_datetime(raw_date or None)

            cves = extract_cves(title, summary)
            categories = classify_categories(title, summary, cves)
            severity = estimate_severity(title, summary, cves, source_id=source.source_id)

            results.append(
                {
                    "source": source.name,
                    "source_id": source.source_id,
                    "title": title,
                    "url": full_url,
                    "summary": summary,
                    "published_at": published_at,
                    "severity": severity,
                    "categories": categories,
                    "author": "",
                    "cves": cves,
                }
            )

        return results

    def _scrape_cisa_kev(self, source: SourceConfig) -> list[dict[str, Any]]:
        resp = self.session.get(source.feed_url, timeout=self.timeout)
        resp.raise_for_status()
        payload = resp.json()
        return self.parse_cisa_kev_json(payload, source)

    def parse_cisa_kev_json(
        self, payload: dict[str, Any], source: SourceConfig
    ) -> list[dict[str, Any]]:
        """Parse CISA Known Exploited Vulnerabilities JSON catalog."""
        vulns = payload.get("vulnerabilities", [])
        sorted_vulns = sorted(
            vulns,
            key=lambda v: (v.get("dateAdded", ""), v.get("cveID", "")),
            reverse=True,
        )

        results: list[dict[str, Any]] = []
        for vuln in sorted_vulns[: self.max_per_source]:
            cve_id = (vuln.get("cveID") or "").strip().upper()
            if not cve_id:
                continue

            vendor = (vuln.get("vendorProject") or "").strip()
            product = (vuln.get("product") or "").strip()
            vuln_name = (vuln.get("vulnerabilityName") or "").strip()
            desc = (vuln.get("shortDescription") or "").strip()
            action = (vuln.get("requiredAction") or "").strip()
            ransomware = (vuln.get("knownRansomwareCampaignUse") or "").strip()

            title = f"{cve_id}: {vendor} {product} — {vuln_name}".strip(" —:")
            summary_parts = [desc]
            if action:
                summary_parts.append(f"Action: {action}")
            if ransomware and ransomware.lower() == "known":
                summary_parts.append("Known ransomware campaign use.")
            summary = clean_html(" ".join(summary_parts), max_length=420)

            cves = extract_cves(cve_id, title, summary)
            categories = classify_categories(title, summary, cves)
            if "Zero-Day" not in categories:
                categories.insert(0, "Actively Exploited")
            if ransomware.lower() == "known" and "Ransomware" not in categories:
                categories.append("Ransomware")

            results.append(
                {
                    "source": source.name,
                    "source_id": source.source_id,
                    "title": title,
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    "summary": summary,
                    "published_at": parse_datetime(vuln.get("dateAdded")),
                    "severity": "critical",
                    "categories": categories,
                    "author": "CISA",
                    "cves": cves,
                }
            )

        return results

    def _fetch_article_text(self, url: str) -> str:
        """Best-effort fetch of an article's visible text for deeper CVE extraction."""
        try:
            resp = self.session.get(url, timeout=min(self.timeout, 10))
            if resp.status_code != 200 or "text/html" not in resp.headers.get("Content-Type", ""):
                return ""
            soup = BeautifulSoup(resp.text, "html.parser")
            for tag in soup(["script", "style", "nav", "footer", "header"]):
                tag.decompose()
            return soup.get_text(" ", strip=True)[:15000]
        except Exception:
            return ""
