"""Match a fetched page against the webappanalyzer fingerprint database.

Fingerprints use Wappalyzer's format: each technology lists regex patterns for
headers, cookies, meta tags, script URLs, inline scripts, HTML, URL, DOM
selectors and DNS records. Patterns can carry "\\;version:\\1" and
"\\;confidence:50" tags. Rules that need a live browser (js, xhr) are skipped.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import lxml.html
from bs4 import BeautifulSoup
from cssselect import GenericTranslator, SelectorError
from lxml import etree

_CSS = GenericTranslator()


def compile_dom(dom: Any) -> list[tuple[etree.XPath, Any]]:
    """CSS selectors to compiled XPath, once, at load time. Unsupported selectors are dropped."""
    items: list[tuple[str, Any]] = []
    if isinstance(dom, str):
        items = [(dom, None)]
    elif isinstance(dom, list):
        items = [(d, None) for d in dom if isinstance(d, str)]
    elif isinstance(dom, dict):
        items = list(dom.items())
    out = []
    for selector, rule in items:
        try:
            out.append((etree.XPath(_CSS.css_to_xpath(selector)), rule))
        except (SelectorError, etree.XPathError, TypeError, ValueError):
            continue
    return out


@dataclass
class Pattern:
    regex: re.Pattern | None
    version: str | None = None
    confidence: int = 100


@dataclass
class Tech:
    name: str
    cats: list[int]
    website: str | None
    description: str | None
    rules: dict[str, Any] = field(default_factory=dict)
    implies: list[Pattern] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)
    requires: list[str] = field(default_factory=list)
    requires_cats: list[int] = field(default_factory=list)


def parse_pattern(raw: str) -> Pattern:
    parts = str(raw).split("\\;")
    try:
        # JS-flavored regexes; a few use syntax Python rejects, which just never match.
        rx = re.compile(parts[0], re.I) if parts[0] else None
    except re.error:
        rx = re.compile(re.escape(parts[0]), re.I)
    p = Pattern(rx)
    for extra in parts[1:]:
        key, _, value = extra.partition(":")
        if key == "version":
            p.version = value
        elif key == "confidence" and value.isdigit():
            p.confidence = int(value)
    return p


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _pattern_map(value: Any) -> dict[str, list[Pattern]]:
    if not isinstance(value, dict):
        return {}
    return {k.lower(): [parse_pattern(v) for v in _as_list(v)] for k, v in value.items()}


class Database:
    def __init__(self, data_dir: Path) -> None:
        self.categories = {int(k): v["name"] for k, v in json.loads((data_dir / "categories.json").read_text()).items()}
        self.version = (data_dir / "VERSION").read_text().strip() if (data_dir / "VERSION").exists() else None
        raw: dict[str, Any] = {}
        for f in sorted((data_dir / "technologies").glob("*.json")):
            raw.update(json.loads(f.read_text()))
        self.techs: dict[str, Tech] = {}
        for name, spec in raw.items():
            t = Tech(name, spec.get("cats") or [], spec.get("website"), spec.get("description"))
            for key in ("scriptSrc", "scripts", "html", "url", "text", "css"):
                if spec.get(key):
                    t.rules[key] = [parse_pattern(v) for v in _as_list(spec[key])]
            for key in ("headers", "cookies", "meta"):
                if spec.get(key):
                    t.rules[key] = _pattern_map(spec[key])
            if spec.get("dns"):
                t.rules["dns"] = _pattern_map(spec["dns"])
            if spec.get("dom"):
                compiled = compile_dom(spec["dom"])
                if compiled:
                    t.rules["dom"] = compiled
            t.implies = [parse_pattern(v) for v in _as_list(spec.get("implies"))]
            t.excludes = [str(v) for v in _as_list(spec.get("excludes"))]
            t.requires = [str(v) for v in _as_list(spec.get("requires"))]
            t.requires_cats = [int(v) for v in _as_list(spec.get("requiresCategory")) if str(v).isdigit()]
            if t.rules or t.implies:
                self.techs[name] = t


@dataclass
class Page:
    url: str
    html: str
    headers: dict[str, str]
    cookies: dict[str, str]
    dns: dict[str, list[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.soup = BeautifulSoup(self.html, "lxml")
        self.script_srcs = [s.get("src") for s in self.soup.select("script[src]") if s.get("src")]
        self.inline_scripts = [s.string or "" for s in self.soup.select("script:not([src])") if s.string]
        self.meta: dict[str, list[str]] = {}
        for m in self.soup.select("meta"):
            key = (m.get("name") or m.get("property") or m.get("http-equiv") or "").lower()
            if key and m.get("content") is not None:
                self.meta.setdefault(key, []).append(m["content"])
        self.text = self.soup.get_text(" ")[:60_000]
        self.css = " ".join(s.string or "" for s in self.soup.select("style"))
        try:
            self.tree = lxml.html.fromstring(self.html) if self.html.strip() else None
        except (etree.ParserError, ValueError):
            self.tree = None


def _version(p: Pattern, match: re.Match) -> str | None:
    """Resolve Wappalyzer's \\1 and ternary ("\\1?a:b") version templates."""
    if not p.version:
        return None
    out = p.version
    for i, g in enumerate(match.groups(), start=1):
        ternary = re.search(rf"\\{i}\?([^:]*):(.*)", out)
        if ternary:
            out = out.replace(ternary.group(0), ternary.group(1) if g else ternary.group(2))
        out = out.replace(f"\\{i}", g or "")
    out = out.strip()
    return out if out and re.search(r"\d", out) else None


def _check(patterns: list[Pattern], values: list[str]) -> tuple[int, str | None] | None:
    best = None
    for p in patterns:
        for v in values:
            if p.regex is None:
                hit = True
                m = None
            else:
                m = p.regex.search(v)
                hit = m is not None
            if hit:
                ver = _version(p, m) if m else None
                if best is None or p.confidence > best[0] or (ver and not best[1]):
                    best = (p.confidence, ver)
    return best


def _dom_hit(page: Page, compiled: list[tuple[etree.XPath, Any]]) -> bool:
    if page.tree is None:
        return False
    for xpath, rule in compiled:
        try:
            nodes = xpath(page.tree)
        except etree.XPathError:
            continue
        if not nodes:
            continue
        if not isinstance(rule, dict) or "exists" in rule:
            return True
        node = nodes[0]
        for attr, pat in (rule.get("attributes") or {}).items():
            val = node.get(attr)
            rx = parse_pattern(pat).regex
            if val is not None and (rx is None or rx.search(val)):
                return True
        if "text" in rule:
            rx = parse_pattern(rule["text"]).regex
            if rx is None or rx.search(node.text_content()):
                return True
    return False


# Static signatures for popular technologies that the fingerprint database only detects through
# browser globals (its "js" rules). Matched against the raw HTML at confidence 75.
STATIC_HINTS = {
    "Google Analytics": [r"gtag\(\s*['\"]config['\"]\s*,\s*['\"](?:G|UA)-", r"google-analytics\.com/(?:ga|analytics)\.js", r"['\"]G-[A-Z0-9]{8,12}['\"]"],
    "Next.js": [r"/_next/static/", r"self\.__next_f", r"id=\"__NEXT_DATA__\""],
    "Nuxt.js": [r"/_nuxt/", r"window\.__NUXT__"],
    "React": [r"data-reactroot", r"react-dom(?:\.production)?(?:\.min)?\.js", r"__reactContainer"],
    "Vue.js": [r"<[^>]+\sdata-v-[0-9a-f]{6,8}", r"__VUE_SSR_CONTEXT__"],
    "Angular": [r"<[^>]+\sng-version=\"", r"_nghost-[a-z0-9-]+"],
    "Svelte": [r"class=\"[^\"]*svelte-[a-z0-9]{5,}"],
    "Gatsby": [r"id=\"___gatsby\"", r"/page-data/app-data\.json"],
    "Remix": [r"window\.__remixContext"],
    "Astro": [r"<astro-island", r"/_astro/"],
    "Intercom": [r"widget\.intercom\.io", r"intercomSettings", r"js\.intercomcdn\.com"],
    "HubSpot": [r"js\.hs-scripts\.com", r"js\.hsforms\.net", r"_hsq\.push"],
    "Hotjar": [r"static\.hotjar\.com", r"hjSiteSettings"],
    "Segment": [r"cdn\.segment\.com/analytics\.js", r"analytics\.load\(['\"][A-Za-z0-9]{20,}"],
    "Facebook Pixel": [r"connect\.facebook\.net/[a-z_A-Z]+/fbevents\.js", r"fbq\(\s*['\"]init['\"]"],
    "TikTok Pixel": [r"analytics\.tiktok\.com/i18n/pixel", r"ttq\.load\("],
    "Klaviyo": [r"static\.klaviyo\.com", r"klaviyo\.com/onsite/js"],
    "Drift": [r"js\.driftt\.com", r"drift\.load\("],
    "Zendesk": [r"static\.zdassets\.com", r"zE\(\s*['\"]webWidget"],
    "Crisp": [r"client\.crisp\.chat"],
    "Tawk.to": [r"embed\.tawk\.to"],
    "Stripe": [r"js\.stripe\.com/v3"],
    "reCAPTCHA": [r"google\.com/recaptcha/(?:api|enterprise)\.js", r"class=\"g-recaptcha", r"g-recaptcha-response", r"grecaptcha\."],
    "Google Tag Manager": [r"googletagmanager\.com/gtm\.js", r"googletagmanager\.com/ns\.html\?id=GTM-"],
    "Microsoft Clarity": [r"clarity\.ms/tag/"],
    "Mixpanel": [r"cdn\.mxpnl\.com", r"mixpanel\.init\("],
}
_STATIC = {name: [re.compile(p) for p in pats] for name, pats in STATIC_HINTS.items()}


def analyze(db: Database, page: Page) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}

    def hit(name: str, confidence: int, version: str | None, evidence: str) -> None:
        f = found.setdefault(name, {"confidence": 0, "version": None, "evidence": []})
        f["confidence"] = min(100, f["confidence"] + confidence)
        if version and not f["version"]:
            f["version"] = version
        if evidence not in f["evidence"]:
            f["evidence"].append(evidence)

    headers = {k.lower(): v for k, v in page.headers.items()}
    cookies = {k.lower(): v for k, v in page.cookies.items()}
    for t in db.techs.values():
        r = t.rules
        if "url" in r and (res := _check(r["url"], [page.url])):
            hit(t.name, *res, "url")
        if "headers" in r:
            for h, pats in r["headers"].items():
                if h in headers and (res := _check(pats, [headers[h]])):
                    hit(t.name, *res, f"header {h}")
        if "cookies" in r:
            for c, pats in r["cookies"].items():
                if c in cookies and (res := _check(pats, [cookies[c]])):
                    hit(t.name, *res, f"cookie {c}")
        if "meta" in r:
            for m, pats in r["meta"].items():
                if m in page.meta and (res := _check(pats, page.meta[m])):
                    hit(t.name, *res, f"meta {m}")
        if "scriptSrc" in r and (res := _check(r["scriptSrc"], page.script_srcs)):
            hit(t.name, *res, "script src")
        if "scripts" in r and (res := _check(r["scripts"], page.inline_scripts)):
            hit(t.name, *res, "inline script")
        if "html" in r and (res := _check(r["html"], [page.html[:200_000]])):
            hit(t.name, *res, "html")
        if "text" in r and (res := _check(r["text"], [page.text])):
            hit(t.name, *res, "text")
        if "css" in r and page.css and (res := _check(r["css"], [page.css])):
            hit(t.name, *res, "css")
        if "dns" in r and page.dns:
            for kind, pats in r["dns"].items():
                if (res := _check(pats, page.dns.get(kind.upper(), []))):
                    hit(t.name, *res, f"dns {kind.upper()}")
        if "dom" in r and _dom_hit(page, r["dom"]):
            hit(t.name, 100, None, "dom")

    head = page.html[:400_000]
    for name, rxs in _STATIC.items():
        if name in db.techs and name not in found and any(rx.search(head) for rx in rxs):
            hit(name, 75, None, "static signature")

    # implies: a detected technology brings the ones it always runs on.
    changed = True
    while changed:
        changed = False
        for name in list(found):
            t = db.techs.get(name)
            for p in (t.implies if t else []):
                implied = p.regex.pattern if p.regex else None
                implied = re.sub(r"\\(.)", r"\1", implied or "")
                if implied in db.techs and implied not in found:
                    found[implied] = {"confidence": p.confidence, "version": None, "evidence": [f"implied by {name}"]}
                    changed = True
    for name in list(found):
        t = db.techs.get(name)
        if t is None:
            continue
        if t.requires and not any(req in found for req in t.requires):
            found.pop(name, None)
            continue
        if t.requires_cats and not any(set(db.techs[o].cats) & set(t.requires_cats) for o in found if o in db.techs and o != name):
            found.pop(name, None)
    for name in list(found):
        for ex in (db.techs[name].excludes if name in db.techs else []):
            found.pop(ex, None)

    out = []
    for name, f in found.items():
        t = db.techs[name]
        out.append({
            "name": name,
            "categories": [db.categories.get(c, str(c)) for c in t.cats],
            "version": f["version"],
            "confidence": f["confidence"],
            "evidence": f["evidence"],
            "website": t.website,
        })
    out.sort(key=lambda x: (-x["confidence"], x["name"]))
    return out
