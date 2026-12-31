"""SQLite storage layer for security news articles, CVEs, and scrape run logs."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS articles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    summary TEXT DEFAULT '',
    published_at TEXT NOT NULL,
    scraped_at TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    categories TEXT NOT NULL DEFAULT '[]',
    author TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL UNIQUE,
    nvd_url TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS article_cves (
    article_id INTEGER NOT NULL,
    cve_id INTEGER NOT NULL,
    PRIMARY KEY (article_id, cve_id),
    FOREIGN KEY (article_id) REFERENCES articles(id) ON DELETE CASCADE,
    FOREIGN KEY (cve_id) REFERENCES cves(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scrape_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    articles_fetched INTEGER NOT NULL DEFAULT 0,
    new_articles INTEGER NOT NULL DEFAULT 0,
    cves_extracted INTEGER NOT NULL DEFAULT 0,
    source_results TEXT NOT NULL DEFAULT '[]',
    error_message TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_articles_source ON articles(source_id);
CREATE INDEX IF NOT EXISTS idx_articles_severity ON articles(severity);
CREATE INDEX IF NOT EXISTS idx_cves_last_seen ON cves(last_seen_at DESC);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class ThreatDatabase:
    """Thread-safe SQLite repository for threat intelligence data."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def start_scrape_run(self) -> int:
        now = utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO scrape_runs (started_at, status) VALUES (?, 'running')",
                (now,),
            )
            return int(cur.lastrowid)

    def finish_scrape_run(
        self,
        run_id: int,
        status: str,
        articles_fetched: int,
        new_articles: int,
        cves_extracted: int,
        source_results: list[dict[str, Any]],
        error_message: str = "",
    ) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE scrape_runs
                SET finished_at = ?,
                    status = ?,
                    articles_fetched = ?,
                    new_articles = ?,
                    cves_extracted = ?,
                    source_results = ?,
                    error_message = ?
                WHERE id = ?
                """,
                (
                    now,
                    status,
                    articles_fetched,
                    new_articles,
                    cves_extracted,
                    json.dumps(source_results),
                    error_message,
                    run_id,
                ),
            )

    def upsert_articles(self, items: list[dict[str, Any]]) -> tuple[int, int]:
        """Insert or update scraped articles and link extracted CVEs.

        Returns:
            Tuple of (new_articles_count, total_cve_links_processed).
        """
        now = utc_now_iso()
        new_articles = 0
        cve_links_processed = 0

        with self._connect() as conn:
            for item in items:
                url = item["url"].strip()
                existing = conn.execute(
                    "SELECT id FROM articles WHERE url = ?",
                    (url,),
                ).fetchone()

                categories_json = json.dumps(item.get("categories", []))
                if existing is None:
                    cur = conn.execute(
                        """
                        INSERT INTO articles (
                            source, source_id, title, url, summary,
                            published_at, scraped_at, severity, categories, author
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            item["source"],
                            item["source_id"],
                            item["title"],
                            url,
                            item.get("summary", ""),
                            item.get("published_at") or now,
                            now,
                            item.get("severity", "info"),
                            categories_json,
                            item.get("author", ""),
                        ),
                    )
                    article_id = int(cur.lastrowid)
                    new_articles += 1
                else:
                    article_id = int(existing["id"])
                    conn.execute(
                        """
                        UPDATE articles
                        SET title = ?,
                            summary = CASE WHEN length(?) > length(summary) THEN ? ELSE summary END,
                            severity = ?,
                            categories = ?
                        WHERE id = ?
                        """,
                        (
                            item["title"],
                            item.get("summary", ""),
                            item.get("summary", ""),
                            item.get("severity", "info"),
                            categories_json,
                            article_id,
                        ),
                    )

                for cve_code in item.get("cves", []):
                    normalized = cve_code.upper().strip()
                    nvd_url = f"https://nvd.nist.gov/vuln/detail/{normalized}"
                    seen_ts = item.get("published_at") or now

                    cve_row = conn.execute(
                        "SELECT id, first_seen_at, last_seen_at FROM cves WHERE cve_id = ?",
                        (normalized,),
                    ).fetchone()

                    if cve_row is None:
                        cur = conn.execute(
                            """
                            INSERT INTO cves (cve_id, nvd_url, first_seen_at, last_seen_at)
                            VALUES (?, ?, ?, ?)
                            """,
                            (normalized, nvd_url, seen_ts, seen_ts),
                        )
                        cve_pk = int(cur.lastrowid)
                    else:
                        cve_pk = int(cve_row["id"])
                        first_seen = min(cve_row["first_seen_at"], seen_ts)
                        last_seen = max(cve_row["last_seen_at"], seen_ts)
                        conn.execute(
                            "UPDATE cves SET first_seen_at = ?, last_seen_at = ? WHERE id = ?",
                            (first_seen, last_seen, cve_pk),
                        )

                    conn.execute(
                        "INSERT OR IGNORE INTO article_cves (article_id, cve_id) VALUES (?, ?)",
                        (article_id, cve_pk),
                    )
                    cve_links_processed += 1

        return new_articles, cve_links_processed

    def get_articles(
        self,
        *,
        q: str = "",
        source_id: str = "",
        severity: str = "",
        category: str = "",
        cve: str = "",
        cve_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        where_clauses: list[str] = []
        params: list[Any] = []

        if q.strip():
            pattern = f"%{q.strip()}%"
            where_clauses.append(
                """(
                    a.title LIKE ? OR a.summary LIKE ? OR a.source LIKE ?
                    OR EXISTS (
                        SELECT 1 FROM article_cves ac2
                        JOIN cves c2 ON c2.id = ac2.cve_id
                        WHERE ac2.article_id = a.id AND c2.cve_id LIKE ?
                    )
                )"""
            )
            params.extend([pattern, pattern, pattern, pattern.upper()])

        if source_id.strip():
            where_clauses.append("a.source_id = ?")
            params.append(source_id.strip())

        if severity.strip():
            where_clauses.append("a.severity = ?")
            params.append(severity.strip().lower())

        if category.strip():
            where_clauses.append("a.categories LIKE ?")
            params.append(f'%"{category.strip()}"%')

        if cve.strip():
            where_clauses.append(
                """EXISTS (
                    SELECT 1 FROM article_cves ac3
                    JOIN cves c3 ON c3.id = ac3.cve_id
                    WHERE ac3.article_id = a.id AND c3.cve_id = ?
                )"""
            )
            params.append(cve.strip().upper())

        if cve_only:
            where_clauses.append(
                "EXISTS (SELECT 1 FROM article_cves ac4 WHERE ac4.article_id = a.id)"
            )

        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

        with self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM articles a {where_sql}",
                params,
            ).fetchone()["cnt"]

            rows = conn.execute(
                f"""
                SELECT a.*
                FROM articles a
                {where_sql}
                ORDER BY a.published_at DESC, a.id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

            article_ids = [r["id"] for r in rows]
            cves_map: dict[int, list[dict[str, str]]] = {aid: [] for aid in article_ids}

            if article_ids:
                placeholders = ",".join("?" for _ in article_ids)
                cve_rows = conn.execute(
                    f"""
                    SELECT ac.article_id, c.cve_id, c.nvd_url
                    FROM article_cves ac
                    JOIN cves c ON c.id = ac.cve_id
                    WHERE ac.article_id IN ({placeholders})
                    ORDER BY c.cve_id DESC
                    """,
                    article_ids,
                ).fetchall()
                for cr in cve_rows:
                    cves_map[cr["article_id"]].append(
                        {"cve_id": cr["cve_id"], "nvd_url": cr["nvd_url"]}
                    )

            items = []
            for row in rows:
                items.append(
                    {
                        "id": row["id"],
                        "source": row["source"],
                        "source_id": row["source_id"],
                        "title": row["title"],
                        "url": row["url"],
                        "summary": row["summary"],
                        "published_at": row["published_at"],
                        "scraped_at": row["scraped_at"],
                        "severity": row["severity"],
                        "categories": json.loads(row["categories"] or "[]"),
                        "author": row["author"],
                        "cves": cves_map.get(row["id"], []),
                    }
                )

        return {"total": int(total), "limit": limit, "offset": offset, "items": items}

    def get_cves(self, *, q: str = "", limit: int = 50) -> list[dict[str, Any]]:
        where_sql = ""
        params: list[Any] = []
        if q.strip():
            where_sql = "WHERE c.cve_id LIKE ?"
            params.append(f"%{q.strip().upper()}%")

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    c.id,
                    c.cve_id,
                    c.nvd_url,
                    c.first_seen_at,
                    c.last_seen_at,
                    COUNT(ac.article_id) AS article_count,
                    GROUP_CONCAT(DISTINCT a.source) AS sources,
                    MAX(
                        CASE a.severity
                            WHEN 'critical' THEN 4
                            WHEN 'high' THEN 3
                            WHEN 'medium' THEN 2
                            ELSE 1
                        END
                    ) AS max_sev_rank
                FROM cves c
                LEFT JOIN article_cves ac ON ac.cve_id = c.id
                LEFT JOIN articles a ON a.id = ac.article_id
                {where_sql}
                GROUP BY c.id
                ORDER BY article_count DESC, c.last_seen_at DESC, c.cve_id DESC
                LIMIT ?
                """,
                [*params, limit],
            ).fetchall()

        rank_to_sev = {4: "critical", 3: "high", 2: "medium", 1: "info", None: "info"}
        return [
            {
                "cve_id": r["cve_id"],
                "nvd_url": r["nvd_url"],
                "first_seen_at": r["first_seen_at"],
                "last_seen_at": r["last_seen_at"],
                "article_count": int(r["article_count"]),
                "sources": [s for s in (r["sources"] or "").split(",") if s],
                "severity": rank_to_sev.get(r["max_sev_rank"], "info"),
            }
            for r in rows
        ]

    def get_scrape_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scrape_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()

        return [
            {
                "id": r["id"],
                "started_at": r["started_at"],
                "finished_at": r["finished_at"],
                "status": r["status"],
                "articles_fetched": r["articles_fetched"],
                "new_articles": r["new_articles"],
                "cves_extracted": r["cves_extracted"],
                "source_results": json.loads(r["source_results"] or "[]"),
                "error_message": r["error_message"],
            }
            for r in rows
        ]

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_articles = conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
            total_cves = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
            articles_with_cves = conn.execute(
                "SELECT COUNT(DISTINCT article_id) FROM article_cves"
            ).fetchone()[0]

            severity_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM articles GROUP BY severity"
            ).fetchall()
            severity_counts = {"critical": 0, "high": 0, "medium": 0, "info": 0}
            for r in severity_rows:
                severity_counts[r["severity"]] = int(r["cnt"])

            source_rows = conn.execute(
                """
                SELECT source_id, source, COUNT(*) AS cnt, MAX(published_at) AS latest_at
                FROM articles
                GROUP BY source_id, source
                ORDER BY cnt DESC
                """
            ).fetchall()
            sources = [
                {
                    "source_id": r["source_id"],
                    "source": r["source"],
                    "count": int(r["cnt"]),
                    "latest_at": r["latest_at"],
                }
                for r in source_rows
            ]

            cat_rows = conn.execute("SELECT categories FROM articles").fetchall()
            cat_counts: dict[str, int] = {}
            for r in cat_rows:
                for cat in json.loads(r["categories"] or "[]"):
                    cat_counts[cat] = cat_counts.get(cat, 0) + 1
            top_categories = [
                {"category": k, "count": v}
                for k, v in sorted(cat_counts.items(), key=lambda x: (-x[1], x[0]))
            ]

            last_run_row = conn.execute(
                "SELECT * FROM scrape_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            last_run = None
            if last_run_row:
                last_run = {
                    "id": last_run_row["id"],
                    "started_at": last_run_row["started_at"],
                    "finished_at": last_run_row["finished_at"],
                    "status": last_run_row["status"],
                    "articles_fetched": last_run_row["articles_fetched"],
                    "new_articles": last_run_row["new_articles"],
                    "cves_extracted": last_run_row["cves_extracted"],
                    "source_results": json.loads(last_run_row["source_results"] or "[]"),
                }

        return {
            "total_articles": int(total_articles),
            "total_cves": int(total_cves),
            "articles_with_cves": int(articles_with_cves),
            "critical_high_count": severity_counts["critical"] + severity_counts["high"],
            "severity_counts": severity_counts,
            "sources": sources,
            "top_categories": top_categories,
            "last_run": last_run,
        }
