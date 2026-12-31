"""Data parsing, HTML sanitization, CVE extraction, and threat classification."""

from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Iterable

from bs4 import BeautifulSoup

# Official CVE syntax: CVE-YYYY-NNNN (4 to 7+ digits)
CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Rule-based threat category classifier
CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Zero-Day": ("zero-day", "0-day", "0day", "actively exploited", "in-the-wild", "in the wild"),
    "Ransomware": ("ransomware", "extortion", "lockbit", "blackcat", "alphv", "clop", "akira", "play ransomware", "ransom"),
    "Vulnerability": ("cve-", "vulnerability", "flaw", "bug", "patch", "advisory", "rce", "remote code execution", "privilege escalation", "buffer overflow", "sql injection", "xss", "authentication bypass"),
    "Malware": ("malware", "trojan", "infostealer", "stealer", "botnet", "backdoor", "spyware", "rootkit", "rat", "wiper", "loader"),
    "Phishing": ("phishing", "spear-phishing", "credential harvesting", "social engineering", "smishing", "vishing", "malspam"),
    "Data Breach": ("data breach", "breach", "leaked", "exposed database", "stolen data", "data theft", "compromised records"),
    "Supply Chain": ("supply chain", "npm", "pypi", "package", "dependency", "open-source", "github action", "ci/cd"),
    "APT / Espionage": ("apt", "nation-state", "state-sponsored", "espionage", "lazarus", "cozy bear", "fancy bear", "volt typhoon", "salt typhoon", "sandworm", "threat actor"),
    "Cloud & Identity": ("aws", "azure", "gcp", "cloud", "oauth", "sso", "active directory", "okta", "kubernetes", "docker", "saas"),
}

CRITICAL_SIGNALS: tuple[str, ...] = (
    "zero-day",
    "0-day",
    "0day",
    "actively exploited",
    "exploited in the wild",
    "known exploited",
    "critical vulnerability",
    "critical flaw",
    "critical rce",
    "unauthenticated rce",
    "remote code execution",
    "cvss 9.",
    "cvss 10",
    "cvss score of 9",
    "cvss score of 10",
    "emergency patch",
    "emergency update",
    "cisa adds",
    "cisa orders",
    "wormable",
)

HIGH_SIGNALS: tuple[str, ...] = (
    "ransomware",
    "data breach",
    "authentication bypass",
    "privilege escalation",
    "supply chain",
    "backdoor",
    "high-severity",
    "high severity",
    "exploit",
    "botnet",
    "infostealer",
    "apt",
    "hijack",
    "compromise",
)

MEDIUM_SIGNALS: tuple[str, ...] = (
    "vulnerability",
    "phishing",
    "malware",
    "flaw",
    "patch",
    "advisory",
    "scam",
    "fraud",
    "ddos",
    "trojan",
    "spyware",
)


def extract_cves(*texts: str) -> list[str]:
    """Extract unique normalized CVE identifiers sorted newest-first."""
    found: set[str] = set()
    for text in texts:
        if not text:
            continue
        for match in CVE_REGEX.findall(text):
            found.add(match.upper())
    return sorted(found, reverse=True)


def clean_html(raw_text: str, max_length: int = 420) -> str:
    """Strip HTML tags, normalize whitespace, and truncate cleanly."""
    if not raw_text:
        return ""
    soup = BeautifulSoup(raw_text, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = html.unescape(soup.get_text(separator=" ", strip=True))
    text = re.sub(r"\s+", " ", text).strip()
    # Ignore bare image/media filenames sometimes emitted by RSS media tags
    if re.fullmatch(r"[\w.\-/]+\.(?:jpe?g|png|gif|webp|svg)", text, re.IGNORECASE):
        return ""
    if len(text) > max_length:
        truncated = text[:max_length].rsplit(" ", 1)[0]
        return f"{truncated}..."
    return text


def classify_categories(title: str, summary: str, cves: Iterable[str] = ()) -> list[str]:
    """Assign threat intelligence categories based on article text and CVEs."""
    haystack = f"{title} {summary}".lower()
    matched: list[str] = []
    for category, keywords in CATEGORY_KEYWORDS.items():
        if any(kw in haystack for kw in keywords):
            matched.append(category)

    if list(cves) and "Vulnerability" not in matched:
        matched.append("Vulnerability")

    if not matched:
        matched.append("Security News")
    return matched


def estimate_severity(
    title: str,
    summary: str,
    cves: Iterable[str] = (),
    source_id: str = "",
) -> str:
    """Estimate threat priority level: critical, high, medium, or info."""
    haystack = f"{title} {summary}".lower()
    cve_list = list(cves)

    if source_id == "cisa_kev":
        return "critical"

    if any(sig in haystack for sig in CRITICAL_SIGNALS):
        return "critical"

    if cve_list and any(sig in haystack for sig in ("exploit", "rce", "bypass", "patch now", "update now", "flaw")):
        return "high"

    if any(sig in haystack for sig in HIGH_SIGNALS):
        return "high"

    if cve_list or any(sig in haystack for sig in MEDIUM_SIGNALS):
        return "medium"

    return "info"


def parse_datetime(raw_value: str | None) -> str:
    """Parse RSS/Atom/ISO date strings into normalized UTC ISO-8601 format."""
    if not raw_value:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    cleaned = raw_value.strip()

    # Try RFC 2822 (common in RSS feeds)
    try:
        dt = parsedate_to_datetime(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except (TypeError, ValueError):
        pass

    # Try ISO 8601 (common in Atom and JSON feeds)
    iso_candidate = cleaned.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except ValueError:
        pass

    # Try common blog date formats
    for fmt in ("%Y-%m-%d", "%B %d, %Y", "%b %d, %Y", "%d %b %Y"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return dt.isoformat()
        except ValueError:
            continue

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
