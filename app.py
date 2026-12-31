"""Flask web application and REST API for the Security News & CVE Threat Dashboard."""

from __future__ import annotations

import atexit
import csv
import io
import logging
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request

import config
from database.db import ThreatDatabase
from scraper.engine import SecurityNewsScraper
from scraper.scheduler import BackgroundScraperScheduler
from scraper.sources import DEFAULT_SOURCES

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def create_app(
    *,
    db_path: str | Path | None = None,
    start_scheduler: bool = True,
    interval_minutes: int | None = None,
) -> Flask:
    app = Flask(__name__)

    db = ThreatDatabase(db_path or config.DB_PATH)
    scraper = SecurityNewsScraper(db)
    interval = config.SCRAPE_INTERVAL_MINUTES if interval_minutes is None else interval_minutes
    scheduler = BackgroundScraperScheduler(scraper, interval_minutes=interval)

    app.config["THREAT_DB"] = db
    app.config["THREAT_SCRAPER"] = scraper
    app.config["THREAT_SCHEDULER"] = scheduler

    if start_scheduler:
        scheduler.start(run_immediately_if_empty=True)
        atexit.register(scheduler.stop)

    @app.route("/")
    def index() -> str:
        return render_template("index.html")

    @app.route("/api/stats")
    def api_stats() -> Response:
        stats = db.get_stats()
        stats["scheduler"] = scheduler.status()
        stats["configured_sources"] = [
            {
                "source_id": s.source_id,
                "name": s.name,
                "homepage_url": s.homepage_url,
                "source_type": s.source_type,
            }
            for s in DEFAULT_SOURCES
            if s.enabled
        ]
        return jsonify(stats)

    @app.route("/api/articles")
    def api_articles() -> Response:
        q = request.args.get("q", "")
        source_id = request.args.get("source", "")
        severity = request.args.get("severity", "")
        category = request.args.get("category", "")
        cve = request.args.get("cve", "")
        cve_only = request.args.get("cve_only", "false").lower() in ("1", "true", "yes")
        limit = min(max(request.args.get("limit", default=40, type=int), 1), 200)
        offset = max(request.args.get("offset", default=0, type=int), 0)

        payload = db.get_articles(
            q=q,
            source_id=source_id,
            severity=severity,
            category=category,
            cve=cve,
            cve_only=cve_only,
            limit=limit,
            offset=offset,
        )
        return jsonify(payload)

    @app.route("/api/cves")
    def api_cves() -> Response:
        q = request.args.get("q", "")
        limit = min(max(request.args.get("limit", default=60, type=int), 1), 250)
        return jsonify({"items": db.get_cves(q=q, limit=limit)})

    @app.route("/api/runs")
    def api_runs() -> Response:
        limit = min(max(request.args.get("limit", default=15, type=int), 1), 50)
        return jsonify({"items": db.get_scrape_runs(limit=limit)})

    @app.route("/api/scrape", methods=["POST"])
    def api_scrape() -> tuple[Response, int]:
        body: dict[str, Any] = request.get_json(silent=True) or {}
        deep = bool(body.get("deep", False))
        result = scraper.scrape_all(deep=deep)
        status_code = 409 if result.get("status") == "already_running" else 200
        return jsonify(result), status_code

    @app.route("/api/export")
    def api_export() -> Response:
        fmt = request.args.get("format", "json").lower()
        q = request.args.get("q", "")
        source_id = request.args.get("source", "")
        severity = request.args.get("severity", "")
        category = request.args.get("category", "")
        cve = request.args.get("cve", "")
        cve_only = request.args.get("cve_only", "false").lower() in ("1", "true", "yes")

        items = db.get_articles(
            q=q,
            source_id=source_id,
            severity=severity,
            category=category,
            cve=cve,
            cve_only=cve_only,
            limit=1000,
            offset=0,
        )["items"]

        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["published_at", "severity", "source", "title", "cves", "categories", "url"]
            )
            for item in items:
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
            return Response(
                buf.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment; filename=threatwatch-export.csv"},
            )

        return Response(
            jsonify({"count": len(items), "items": items}).get_data(as_text=True),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=threatwatch-export.json"},
        )

    return app


if __name__ == "__main__":
    application = create_app(start_scheduler=True)
    application.run(
        host=config.FLASK_HOST,
        port=config.FLASK_PORT,
        debug=config.FLASK_DEBUG,
        use_reloader=False,
    )
