"""Lightweight background scheduler for automated periodic threat scraping."""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from scraper.engine import SecurityNewsScraper

logger = logging.getLogger(__name__)


class BackgroundScraperScheduler:
    """Runs SecurityNewsScraper on a fixed interval in a daemon thread."""

    def __init__(self, scraper: SecurityNewsScraper, interval_minutes: int = 30) -> None:
        self.scraper = scraper
        self.interval_minutes = max(0, int(interval_minutes))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_run_at: datetime | None = None

    def start(self, *, run_immediately_if_empty: bool = True) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            args=(run_immediately_if_empty,),
            name="threat-scraper-scheduler",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.interval_minutes > 0,
            "interval_minutes": self.interval_minutes,
            "is_scraping": self.scraper.is_running,
            "next_run_at": (
                self._next_run_at.replace(microsecond=0).isoformat()
                if self._next_run_at
                else None
            ),
        }

    def _loop(self, run_immediately_if_empty: bool) -> None:
        if run_immediately_if_empty:
            stats = self.scraper.db.get_stats()
            if stats["total_articles"] == 0:
                logger.info("Database is empty; running initial scrape...")
                try:
                    self.scraper.scrape_all()
                except Exception as exc:
                    logger.exception("Initial background scrape failed: %s", exc)

        if self.interval_minutes <= 0:
            return

        interval_sec = self.interval_minutes * 60
        while not self._stop_event.is_set():
            self._next_run_at = datetime.now(timezone.utc) + timedelta(seconds=interval_sec)
            if self._stop_event.wait(timeout=interval_sec):
                break
            try:
                logger.info("Scheduled scrape triggered.")
                self.scraper.scrape_all()
            except Exception as exc:
                logger.exception("Scheduled scrape failed: %s", exc)
