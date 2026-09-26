"""Tech Stack Detector: Apify Actor entry point."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import dns.asyncresolver
import dns.exception
import httpx
from apify import Actor

from .fingerprints import Database, Page, analyze

# Must match the Console monetization event exactly.
URL_EVENT = "url-analyzed"
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml",
    "Accept-Language": "en-US,en;q=0.9",
}
# Output columns: a handful of category groups people filter on most.
GROUPS = {
    "cms": ["CMS", "Blogs", "Page builders", "Static site generator"],
    "ecommerce": ["Ecommerce", "Ecommerce frontends"],
    "analytics": ["Analytics", "RUM"],
    "advertising": ["Advertising", "Retargeting", "Affiliate programs"],
    "tagManagers": ["Tag managers"],
    "marketingAutomation": ["Marketing automation", "CRM", "Customer data platform"],
    "liveChat": ["Live chat"],
    "payments": ["Payment processors", "Buy now pay later"],
    "javascriptFrameworks": ["JavaScript frameworks", "UI frameworks", "Mobile frameworks"],
    "webFrameworks": ["Web frameworks"],
    "programmingLanguages": ["Programming languages"],
    "webServers": ["Web servers", "Reverse proxies"],
    "cdn": ["CDN"],
    "hosting": ["Hosting", "PaaS", "IaaS"],
    "security": ["Security", "Cookie compliance", "Authentication"],
    "emailProvider": [],  # from MX records, below
}
logger = logging.getLogger("apify.techstack")


def normalize_url(value: str) -> str | None:
    value = (value or "").strip()
    if not value:
        return None
    if "://" not in value:
        value = "https://" + value
    parsed = urlparse(value)
    if not parsed.hostname or "." not in parsed.hostname:
        return None
    return value


async def dns_records(resolver: dns.asyncresolver.Resolver, host: str) -> dict[str, list[str]]:
    """Records the DNS fingerprints look at: MX (email provider), TXT (SPF, verifications), NS, SOA, CNAME."""
    root = host.removeprefix("www.")
    out: dict[str, list[str]] = {}

    async def one(kind: str, name: str) -> None:
        try:
            answer = await resolver.resolve(name, kind)
            out[kind] = [r.to_text().strip('"') for r in answer]
        except (dns.exception.DNSException, OSError):
            pass

    await asyncio.gather(one("MX", root), one("TXT", root), one("NS", root), one("SOA", root), one("CNAME", host))
    return out


async def main() -> None:
    async with Actor:
        raw = await Actor.get_input() or {}
        urls, bad = [], []
        for entry in raw.get("urls") or []:
            u = normalize_url(entry)
            (urls if u else bad).append(u or entry)
        urls = list(dict.fromkeys(urls))
        if not urls:
            await Actor.fail(status_message="Add at least one website, for example shopify.com")
            return
        for entry in bad:
            Actor.log.warning(f"Skipping {entry!r}: not a website.")
        use_dns = raw.get("checkDns", True) is not False
        min_conf = max(0, min(100, int(raw.get("minConfidence") or 0)))

        db = Database(DATA_DIR)
        Actor.log.info(f"Loaded {len(db.techs)} technology fingerprints (webappanalyzer {str(db.version)[:7]}).")
        proxy_url = None
        proxy_input = raw.get("proxyConfiguration") or {}
        if proxy_input.get("useApifyProxy") or proxy_input.get("proxyUrls"):
            proxy_cfg = await Actor.create_proxy_configuration(actor_proxy_input=proxy_input)
            proxy_url = await proxy_cfg.new_url() if proxy_cfg else None

        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 6
        sem = asyncio.Semaphore(max(1, min(20, int(raw.get("maxConcurrency") or 8))))
        stats = {"ok": 0, "failed": 0}
        stop = asyncio.Event()
        lock = asyncio.Lock()

        async def worker(http: httpx.AsyncClient, url: str) -> None:
            async with sem:
                if stop.is_set():
                    return
                row = await analyze_url(http, resolver, db, url, use_dns, min_conf)
                async with lock:
                    if stop.is_set():
                        return
                    if row["status"] != "succeeded":
                        await Actor.push_data(row)  # diagnostic row, not charged
                        stats["failed"] += 1
                        Actor.log.warning(f"{url}: {row['error']}")
                        return
                    result = await Actor.push_data(row, charged_event_name=URL_EVENT)
                    if result.charged_count < 1 and result.event_charge_limit_reached:
                        stop.set()
                        return
                    stats["ok"] += 1
                    if result.event_charge_limit_reached:
                        stop.set()
                Actor.log.info(f"{url}: {row['technologyCount']} technologies.")

        async with httpx.AsyncClient(timeout=20, proxy=proxy_url, follow_redirects=True, headers=HEADERS,
                                     verify=False, http2=False) as http:
            await asyncio.gather(*(worker(http, u) for u in urls))

        summary = f"Analyzed {stats['ok']} websites ({stats['failed']} did not answer)."
        if stop.is_set():
            summary += " Stopped at your maximum cost per run."
        Actor.log.info(summary)
        await Actor.set_status_message(summary, is_terminal=True)


async def analyze_url(http, resolver, db: Database, url: str, use_dns: bool, min_conf: int) -> dict[str, Any]:
    row: dict[str, Any] = {"url": url, "status": "failed", "error": None}
    try:
        resp = await http.get(url)
    except httpx.TimeoutException:
        row["error"] = "timeout"
        return row
    except httpx.HTTPError as exc:
        row["error"] = f"connection error ({exc.__class__.__name__})"
        return row
    if resp.status_code >= 400 and len(resp.text) < 2000:
        row["error"] = f"HTTP {resp.status_code}"
        return row
    host = resp.url.host or ""
    records = await dns_records(resolver, host) if use_dns else {}
    headers = dict(resp.headers)
    cookies = {c.name: c.value or "" for c in resp.cookies.jar}
    page = await asyncio.to_thread(Page, str(resp.url), resp.text, headers, cookies, records)
    techs = await asyncio.to_thread(analyze, db, page)
    techs = [t for t in techs if t["confidence"] >= min_conf]
    by_cat: dict[str, list[str]] = {}
    for t in techs:
        for c in t["categories"]:
            by_cat.setdefault(c, []).append(t["name"])
    # Grouped columns use on-site evidence only. A TXT verification record (canva-site-verification,
    # MS=...) says the company has an account somewhere, not that the site runs on it.
    on_site = [t for t in techs if not all(e == "dns TXT" for e in t["evidence"])]
    grouped: dict[str, list[str]] = {}
    for t in on_site:
        for c in t["categories"]:
            grouped.setdefault(c, []).append(t["name"])
    mail = sorted({t["name"] for t in techs if "dns MX" in t["evidence"]})
    title = page.soup.title.get_text(strip=True) if page.soup.title else None
    row.update({
        "finalUrl": str(resp.url),
        "domain": host.removeprefix("www."),
        "status": "succeeded",
        "httpStatus": resp.status_code,
        "title": title,
        "technologyCount": len(techs),
        "technologyNames": [t["name"] for t in techs],
        **{key: sorted({n for c in cats for n in grouped.get(c, [])}) for key, cats in GROUPS.items() if key != "emailProvider"},
        "emailProvider": mail,
        "technologies": techs,
        "categories": {k: sorted(set(v)) for k, v in sorted(by_cat.items())},
    })
    return row
