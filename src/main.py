"""Tech Stack Detector: Apify Actor entry point."""

from __future__ import annotations

import asyncio
import logging
import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import dns.asyncresolver
import dns.exception
import httpx
from apify import Actor

try:
    from curl_cffi.requests import AsyncSession
except ImportError:  # the retry below is skipped without it
    AsyncSession = None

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
# Input fields read as website lists. "urls" is the documented one; the rest are names that
# API clients and AI agents often send, so their calls work without a retry.
URL_FIELDS = ("urls", "url", "startUrls", "domains", "domain", "websites", "website", "targetUrls")
# Answers that usually mean "not a browser". Such sites get one more try with a browser-like connection.
BLOCKED = {401, 403, 405, 406, 429, 503}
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
    return parsed._replace(netloc=parsed.netloc.lower()).geturl()


def site_key(url: str) -> str:
    """Same website, same key: case, www., trailing slash and scheme do not matter."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").removeprefix("www.")
    path = parsed.path.rstrip("/")
    return host + path + (f"?{parsed.query}" if parsed.query else "")


def collect_inputs(raw: dict[str, Any]) -> list[str]:
    """Website entries from every accepted field. Strings may hold several, split by commas or whitespace."""
    out: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str):
            out.extend(v for v in re.split(r"[\s,;]+", value) if v)
        elif isinstance(value, dict):
            add(value.get("url") or value.get("domain") or "")
        elif isinstance(value, list):
            for v in value:
                add(v)

    for key in URL_FIELDS:
        add(raw.get(key))
    return out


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
        by_key: dict[str, str] = {}
        bad, dupes = [], 0
        for entry in collect_inputs(raw):
            u = normalize_url(entry)
            if not u:
                bad.append(entry)
            elif site_key(u) in by_key:
                dupes += 1
            else:
                by_key[site_key(u)] = u
        urls = list(by_key.values())
        if not urls:
            await Actor.fail(status_message='Add at least one website in "urls", for example ["shopify.com"].')
            return
        for entry in bad:
            Actor.log.warning(f"Skipping {entry!r}: not a website.")
        if dupes:
            Actor.log.info(f"Skipped {dupes} duplicate website(s). Each website is analyzed and charged once.")
        db = Database(DATA_DIR)
        opts = Options(
            use_dns=raw.get("checkDns", True) is not False,
            min_conf=max(0, min(100, int(raw.get("minConfidence") or 0))),
            scan_scripts=raw.get("scanScriptFiles") is True,
            categories=category_filter(raw.get("onlyCategories"), db),
        )
        timeout = max(5, min(60, int(raw.get("timeoutSecs") or 20)))
        Actor.log.info(f"Loaded {len(db.techs)} technology fingerprints (webappanalyzer {str(db.version)[:7]}).")
        proxy_url = None
        proxy_input = raw.get("proxyConfiguration") or {}
        if proxy_input.get("useApifyProxy") or proxy_input.get("proxyUrls"):
            proxy_cfg = await Actor.create_proxy_configuration(actor_proxy_input=proxy_input)
            proxy_url = await proxy_cfg.new_url() if proxy_cfg else None
        opts.check_tls = proxy_url is None  # a direct TLS handshake would bypass the proxy

        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = 6
        concurrency = max(1, min(20, int(raw.get("maxConcurrency") or 8)))
        sem = asyncio.Semaphore(concurrency)
        stats = {"ok": 0, "failed": 0}
        stop = asyncio.Event()
        lock = asyncio.Lock()

        async def worker(fetchers: Fetchers, url: str) -> None:
            async with sem:
                if stop.is_set():
                    return
                row = await analyze_url(fetchers, resolver, db, url, opts)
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

        async with httpx.AsyncClient(timeout=timeout, proxy=proxy_url, follow_redirects=True, headers=HEADERS,
                                     verify=False, http2=False) as http:
            browser = None
            if AsyncSession is not None:
                proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None
                browser = AsyncSession(impersonate="chrome", timeout=timeout, verify=False, proxies=proxies,
                                       max_clients=concurrency)
            try:
                await asyncio.gather(*(worker(Fetchers(http, browser), u) for u in urls))
            finally:
                if browser is not None:
                    await browser.close()

        summary = f"Analyzed {stats['ok']} websites ({stats['failed']} did not answer)."
        if stop.is_set():
            summary += " Stopped at your maximum cost per run."
        Actor.log.info(summary)
        await Actor.set_status_message(summary, is_terminal=True)


@dataclass
class Options:
    use_dns: bool = True
    min_conf: int = 0
    scan_scripts: bool = False
    categories: set[str] = field(default_factory=set)  # lowercased category names; empty keeps all
    check_tls: bool = True


def category_filter(value: Any, db: Database) -> set[str]:
    """Category names to keep. Accepts database category names and the output column names (cms, cdn...)."""
    known = {c.lower() for c in db.categories.values()}
    out: set[str] = set()
    for entry in value if isinstance(value, list) else [value] if isinstance(value, str) else []:
        for name in re.split(r"\s*,\s*", str(entry).strip()):
            if not name:
                continue
            group = next((k for k in GROUPS if k.lower() == name.lower()), None)
            if group == "emailProvider":
                out |= {"email", "webmail"}
            elif group:
                out |= {c.lower() for c in GROUPS[group]}
            elif name.lower() in known:
                out.add(name.lower())
            else:
                Actor.log.warning(f"Unknown category {name!r} ignored. Examples: CMS, Ecommerce, Analytics, cdn, payments.")
    return out


def tls_certificate(host: str, timeout: float) -> tuple[str | None, str | None]:
    """Issuer organization and expiry date (YYYY-MM-DD) of the site's certificate, when it validates."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
    except (OSError, ssl.SSLError, ValueError):
        return None, None
    issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    until = None
    if cert.get("notAfter"):
        until = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc).date().isoformat()
    return issuer.get("organizationName") or issuer.get("commonName"), until


SCRIPT_FILES = 5
SCRIPT_BYTES = 500_000


async def script_files(http: httpx.AsyncClient, page_url: str, srcs: list[str]) -> list[str]:
    """First part of up to SCRIPT_FILES script files, the site's own files first."""
    host = (urlparse(page_url).hostname or "").removeprefix("www.")
    urls = []
    for src in srcs:
        u = urljoin(page_url, src)
        if urlparse(u).scheme in ("http", "https") and u not in urls:
            urls.append(u)
    urls.sort(key=lambda u: not (urlparse(u).hostname or "").endswith(host))

    async def one(u: str) -> str:
        try:
            async with http.stream("GET", u, timeout=10) as resp:
                if resp.status_code >= 400:
                    return ""
                buf = b""
                async for chunk in resp.aiter_bytes():
                    buf += chunk
                    if len(buf) >= SCRIPT_BYTES:
                        break
                return buf[:SCRIPT_BYTES].decode("utf-8", "replace")
        except httpx.HTTPError:
            return ""

    return [t for t in await asyncio.gather(*(one(u) for u in urls[:SCRIPT_FILES])) if t]


@dataclass
class Fetchers:
    http: httpx.AsyncClient
    browser: Any  # curl_cffi AsyncSession with a Chrome TLS fingerprint, or None


@dataclass
class Fetched:
    url: str
    status: int
    text: str
    headers: dict[str, str]
    cookies: dict[str, str]


async def fetch(fetchers: Fetchers, url: str) -> tuple[Fetched | None, str | None]:
    """The page, or an error. Blocked or silent sites are retried once with a browser-like connection."""
    got, error = None, None
    try:
        resp = await fetchers.http.get(url)
        got = Fetched(str(resp.url), resp.status_code, resp.text, dict(resp.headers),
                      {c.name: c.value or "" for c in resp.cookies.jar})
    except httpx.TimeoutException:
        error = "timeout"
    except httpx.HTTPError as exc:
        error = f"connection error ({exc.__class__.__name__})"
    retry = fetchers.browser is not None and (error == "timeout" or (got is not None and got.status in BLOCKED))
    if retry:
        try:
            resp = await fetchers.browser.get(url, allow_redirects=True)
            if resp.status_code < 400 or got is None:
                got, error = Fetched(str(resp.url), resp.status_code, resp.text,
                                     {k.lower(): v for k, v in resp.headers.items()},
                                     {k: v or "" for k, v in resp.cookies.items()}), None
        except Exception as exc:  # keep the first answer
            logger.debug(f"{url}: browser-like retry failed: {exc!r}")
    return got, error


async def analyze_url(fetchers: Fetchers, resolver, db: Database, url: str, opts: Options) -> dict[str, Any]:
    row: dict[str, Any] = {"url": url, "domain": (urlparse(url).hostname or "").removeprefix("www."),
                           "status": "failed", "error": None}
    got, error = await fetch(fetchers, url)
    if got is None:
        row["error"] = error
        return row
    if got.status >= 400 and len(got.text) < 2000:
        row["error"] = f"HTTP {got.status}"
        row["httpStatus"] = got.status
        return row
    host = urlparse(got.url).hostname or ""

    async def no_records() -> dict[str, list[str]]:
        return {}

    async def no_cert() -> tuple[None, None]:
        return None, None

    records, (issuer, valid_until) = await asyncio.gather(
        dns_records(resolver, host) if opts.use_dns else no_records(),
        asyncio.to_thread(tls_certificate, host, 6) if opts.check_tls and got.url.startswith("https") else no_cert(),
    )
    page = await asyncio.to_thread(Page, got.url, got.text, got.headers, got.cookies, records, issuer)
    if opts.scan_scripts and page.script_srcs:
        page.add_script_files(await script_files(fetchers.http, got.url, page.script_srcs))
    techs = await asyncio.to_thread(analyze, db, page)
    techs = [t for t in techs if t["confidence"] >= opts.min_conf]
    if opts.categories:
        techs = [t for t in techs if any(c.lower() in opts.categories for c in t["categories"])]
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
    row.update({
        "finalUrl": got.url,
        "domain": host.removeprefix("www."),
        "status": "succeeded",
        "httpStatus": got.status,
        "title": page.title,
        "sslIssuer": issuer,
        "sslValidUntil": valid_until,
        "technologyCount": len(techs),
        "technologyNames": [t["name"] for t in techs],
        **{key: sorted({n for c in cats for n in grouped.get(c, [])}) for key, cats in GROUPS.items() if key != "emailProvider"},
        "emailProvider": mail,
        "technologies": techs,
        "categories": {k: sorted(set(v)) for k, v in sorted(by_cat.items())},
    })
    return row
