"""Registry of reputable cybersecurity news and vulnerability sources."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class HtmlSelectors:
    """CSS selectors for direct HTML scraping fallback."""

    article_container: str
    title: str
    link: str
    summary: str = ""
    date: str = ""


@dataclass(frozen=True)
class SourceConfig:
    """Configuration for a security intelligence source."""

    source_id: str
    name: str
    homepage_url: str
    feed_url: str
    source_type: str = "rss"  # "rss", "cisa_kev", or "html"
    enabled: bool = True
    html_fallback: HtmlSelectors | None = field(default=None)


DEFAULT_SOURCES: tuple[SourceConfig, ...] = (
    SourceConfig(
        source_id="krebs",
        name="Krebs on Security",
        homepage_url="https://krebsonsecurity.com/",
        feed_url="https://krebsonsecurity.com/feed/",
        source_type="rss",
        html_fallback=HtmlSelectors(
            article_container="article",
            title="h2.entry-title a, h1.entry-title a",
            link="h2.entry-title a, h1.entry-title a",
            summary=".entry-content p, .entry-summary p",
            date="time.entry-date, .entry-date",
        ),
    ),
    SourceConfig(
        source_id="thehackernews",
        name="The Hacker News",
        homepage_url="https://thehackernews.com/",
        feed_url="https://feeds.feedburner.com/TheHackersNews",
        source_type="rss",
        html_fallback=HtmlSelectors(
            article_container=".body-post",
            title="h2.home-title",
            link="a.story-link",
            summary=".home-desc",
            date=".h-datetime",
        ),
    ),
    SourceConfig(
        source_id="bleepingcomputer",
        name="BleepingComputer",
        homepage_url="https://www.bleepingcomputer.com/",
        feed_url="https://www.bleepingcomputer.com/feed/",
        source_type="rss",
        html_fallback=HtmlSelectors(
            article_container="#bc-home-news-main-wrap li, .bc_latest_news_text",
            title="h4 a",
            link="h4 a",
            summary="p",
            date=".bc_news_date",
        ),
    ),
    SourceConfig(
        source_id="cisa_kev",
        name="CISA Known Exploited Vulnerabilities",
        homepage_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        feed_url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        source_type="cisa_kev",
    ),
    SourceConfig(
        source_id="cisa_advisories",
        name="CISA Advisories",
        homepage_url="https://www.cisa.gov/news-events/cybersecurity-advisories",
        feed_url="https://www.cisa.gov/cybersecurity-advisories/all.xml",
        source_type="rss",
    ),
    SourceConfig(
        source_id="darkreading",
        name="Dark Reading",
        homepage_url="https://www.darkreading.com/",
        feed_url="https://www.darkreading.com/rss.xml",
        source_type="rss",
    ),
    SourceConfig(
        source_id="securityweek",
        name="SecurityWeek",
        homepage_url="https://www.securityweek.com/",
        feed_url="https://www.securityweek.com/feed/",
        source_type="rss",
    ),
)
