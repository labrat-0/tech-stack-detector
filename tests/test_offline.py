"""Offline tests. Needs the fingerprint data: ./scripts/fetch_fingerprints.sh
Run: .venv/bin/python -m pytest -q tests
"""

from pathlib import Path

import pytest

from src.fingerprints import Database, Page, analyze, parse_pattern
from src.main import normalize_url

DATA = Path(__file__).resolve().parent.parent / "data"
pytestmark = pytest.mark.skipif(not (DATA / "categories.json").exists(), reason="run scripts/fetch_fingerprints.sh first")


@pytest.fixture(scope="module")
def db():
    return Database(DATA)


def test_database_loads_thousands(db):
    assert len(db.techs) > 5000 and len(db.categories) > 100


def test_pattern_tags():
    p = parse_pattern("jquery-([\\d.]+)\\.js\;version:\\1\;confidence:50")
    assert p.version == "\\1" and p.confidence == 50 and p.regex.search("jquery-3.7.1.js")


def test_wordpress_page(db):
    html = (Path(__file__).parent / "fixtures" / "wordpress.html").read_text()
    names = {t["name"]: t for t in analyze(db, Page("https://wordpress.org/", html, {"server": "nginx"}, {}))}
    assert "WordPress" in names and names["WordPress"]["version"]
    assert "Nginx" in names and names["Nginx"]["evidence"] == ["header server"]


def test_headers_cookies_dns_and_implies(db):
    page = Page("https://shop.example.com/", "<html><head></head><body></body></html>",
                {"x-shopid": "123", "x-powered-by": "PHP/8.2.1"}, {"_shopify_y": "1"},
                {"MX": ["1 aspmx.l.google.com."]})
    names = {t["name"]: t for t in analyze(db, page)}
    assert "Shopify" in names
    assert names["PHP"]["version"] == "8.2.1"
    assert "Google Workspace" in names and "dns MX" in names["Google Workspace"]["evidence"]


def test_normalize_url():
    assert normalize_url("shopify.com") == "https://shopify.com" and normalize_url("nope") is None
