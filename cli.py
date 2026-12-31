"""Command-line interface for running scrapes, inspecting CVEs, and exporting data."""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from pathlib import Path

import config
from database.db import ThreatDatabase
from scraper.engine import SecurityNewsScraper


def cmd_scrape(args: argparse.Namespace) -> int:
    db = ThreatDatabase(args.db)
    scraper = SecurityNewsScraper(db, max_per_source=args.limit)
    result = scraper.scrape_all(deep=args.deep)

    print(f"\nScrape Run #{result.get('run_id')} — Status: {result.get('status', 'unknown').upper()}")
    print(
        f"Fetched: {result.get('articles_fetched', 0)} articles | "
        f"New: {result.get('new_articles', 0)} | "
        f"CVE links: {result.get('cves_extracted', 0)}"
    )
    print("-" * 72)
    for src in result.get("source_results", []):
        status_label = "OK" if src["status"] == "ok" else "ERR"
        line = (
            f"[{status_label:3}] {src['source']:<38} "
            f"via {src['method']:<13} "
            f"{src['fetched']:>3} items | {src['cves_found']:>3} CVEs ({src['duration_ms']}ms)"
        )
        print(line)
        if src["error"]:
            print(f"      -> {src['error']}")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    db = ThreatDatabase(args.db)
    stats = db.get_stats()
    print(json.dumps(stats, indent=2))
    return 0


def cmd_cves(args: argparse.Namespace) -> int:
    db = ThreatDatabase(args.db)
    cves = db.get_cves(q=args.query or "", limit=args.limit)
    if not cves:
        print("No CVEs found in database. Run `python cli.py scrape` first.")
        return 0

    print(f"{'CVE ID':<18} {'SEV':<10} {'MENTIONS':<10} {'SOURCES'}")
    print("-" * 78)
    for c in cves:
        sources = ", ".join(c["sources"])
        print(f"{c['cve_id']:<18} {c['severity'].upper():<10} {c['article_count']:<10} {sources}")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    db = ThreatDatabase(args.db)
    data = db.get_articles(limit=args.limit)["items"]
    out_path = Path(args.output)

    if args.format == "json":
        out_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    else:
        with out_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(
                ["published_at", "severity", "source", "title", "cves", "categories", "url"]
            )
            for item in data:
                writer.writerow(
                    [
                        item["published_at"],
                        item["severity"],
                        item["source"],
                        item["title"],
                        " ".join(c["cve_id"] for c in item["cves"]),
                        ", ".join(item["categories"]),
                        item["url"],
                    ]
                )
    print(f"Exported {len(data)} articles to {out_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatwatch",
        description="Automated Security News Scraper & CVE Threat Monitor CLI",
    )
    parser.add_argument(
        "--db",
        default=str(config.DB_PATH),
        help=f"Path to SQLite database (default: {config.DB_PATH})",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")

    sub = parser.add_subparsers(dest="command", required=True)

    p_scrape = sub.add_parser("scrape", help="Run a scrape across all enabled sources")
    p_scrape.add_argument("--limit", type=int, default=config.MAX_ARTICLES_PER_SOURCE, help="Max articles per source")
    p_scrape.add_argument("--deep", action="store_true", help="Also fetch full article HTML to extract more CVEs")
    p_scrape.set_defaults(func=cmd_scrape)

    p_stats = sub.add_parser("stats", help="Show summary database statistics as JSON")
    p_stats.set_defaults(func=cmd_stats)

    p_cves = sub.add_parser("cves", help="List tracked CVEs")
    p_cves.add_argument("-q", "--query", default="", help="Filter by CVE prefix (e.g. CVE-2026)")
    p_cves.add_argument("--limit", type=int, default=30, help="Max CVEs to display")
    p_cves.set_defaults(func=cmd_cves)

    p_export = sub.add_parser("export", help="Export scraped articles to JSON or CSV")
    p_export.add_argument("--format", choices=["json", "csv"], default="json")
    p_export.add_argument("--output", required=True, help="Output file path")
    p_export.add_argument("--limit", type=int, default=500)
    p_export.set_defaults(func=cmd_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
