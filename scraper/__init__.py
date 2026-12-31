"""Security news scraping engine, source registry, and background scheduler."""

from .engine import SecurityNewsScraper
from .scheduler import BackgroundScraperScheduler
from .sources import DEFAULT_SOURCES, SourceConfig

__all__ = [
    "SecurityNewsScraper",
    "BackgroundScraperScheduler",
    "DEFAULT_SOURCES",
    "SourceConfig",
]
