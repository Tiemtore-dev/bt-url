"""Comportements transférés de Phishing et frontières propres à l'analyseur URL."""

import hashlib
import json

import pytest

from bt_url import domain_matching as dm
from bt_url import lexical
from bt_url.analyzer import URLAnalyzer
from bt_url.api.app import create_app
from bt_url.api.settings import ApiSettings
from bt_url.config import Settings
from bt_url.models import SourceResult
from bt_url.scoring import assess_risk, structural_score


@pytest.mark.parametrize("host,reference,technique", [
    ("login.paypa1.com", "paypal.com", "homoglyph"),
    ("amazon-login.com", "amazon.com", "combosquat"),
    ("secure-paypal.com", "paypal.com", "combosquat"),
    ("login.amazon-login.co.uk", "amazon.com", "combosquat"),
    ("amaazon.com", "amazon.com", "repetition"),
    ("amazno.com", "amazon.com", "transposition"),
    ("ama-zon.com", "amazon.com", "hyphenation"),
    ("wwwamazon.com", "amazon.com", "doppelganger"),
    ("micrgsoft.com", "microsoft.com", "bitsquat"),
    ("microsaft.com", "microsoft.com", "vowel_swap"),
    ("microsft-security.com", "microsoft.com", "edit_distance"),
    ("bitwarden-login.com", "bitwarden.com", "combosquat"),
    ("google.com.evil.test", "google.com", "deceptive_subdomain"),
    ("google.attacker.co.uk", "google.com", "deceptive_subdomain"),
    ("google.com.attacker.co.uk", "google.com", "deceptive_subdomain"),
    ("google.example", "google.com", "tld_squat"),
    ("pаypal.com", "paypal.com", "homoglyph"),
    ("xn--pypal-4ve.com", "paypal.com", "homoglyph"),
    ("login.xn--pypal-4ve.com", "paypal.com", "homoglyph"),
    ("аррӏе.com", "apple.com", "homoglyph"),
    ("rnicrosoft.com", "microsoft.com", "homoglyph"),
    ("pаypal.com.attacker.test", "paypal.com", "homoglyph"),
])
def test_transferred_techniques(host, reference, technique):
    result = dm.compare_domain(host)
    assert result["detected"] and result["known_domain"] is None
    match = next(m for m in result["matches"] if m["official_domain"] == reference)
    assert technique in match["techniques"]
    assert match["reference_source"] and match["legitimate_domain"] == reference


@pytest.mark.parametrize("host,reference", [
    ("login.google.com", "google.com"), ("LOGIN.GOOGLE.COM.", "google.com"),
    ("accounts.google.com", "google.com"), ("google.com", "google.com"),
    ("amazon.fr", "amazon.fr"), ("login.amazon.fr", "amazon.fr"),
    ("login.amazon.co.uk", "amazon.co.uk"), ("amazon.com.be", "amazon.com.be"),
    ("login.bitwarden.com", "bitwarden.com"), ("my.proton.me", "proton.me"),
    ("gmail.com", "gmail.com"), ("www.stackoverflow.com", "stackoverflow.com"),
])
def test_collective_exemption_for_real_domains(host, reference):
    result = dm.compare_domain(host)
    assert result["known_domain"] == reference
    assert not result["detected"] and result["matches"] == []
    assert lexical.extract_url_features("https://" + host)["brand_in_subdomain"] == []


@pytest.mark.parametrize("host", ["", "127.0.0.1", "::1", "2001:4860:4860::8888",
                                  "a" * 10000 + ".com", "bad..com", "https://paypal.com", "-bad.com"])
def test_non_domains_and_overlong_input_are_not_compared(host):
    assert not dm.compare_domain(host)["detected"]


def test_punycode_unicode_and_character_proof_are_equivalent():
    unicode = dm.compare_domain("pаypal.com")
    punycode = dm.compare_domain("xn--pypal-4ve.com")
    assert unicode["matches"] == punycode["matches"]
    match = unicode["matches"][0]
    assert any(c["codepoint"] == "U+0430" and c["looks_like"] == "a" for c in match["characters"])
    assert dm.visual_key("microsoft") == dm.visual_key("rnicrosoft")
    assert dm.visual_key("é") == dm.visual_key("e\u0301")


def test_catalogue_and_unicode_snapshot_integrity():
    manifest = json.loads((dm.DATA / "domain-sources.json").read_text())
    assert len(dm.load_reference_domains()) == manifest["reference_count"] == 5114
    assert manifest["source_reference_count"] == 5111
    assert {"gmail.com", "hotmail.com", "stackoverflow.com"} <= set(dm.load_reference_domains())
    for filename, expected in manifest["bundled_sha256"].items():
        assert hashlib.sha256((dm.DATA / filename).read_bytes()).hexdigest() == expected


def test_matches_are_bounded_stable_and_not_double_counted():
    first = dm.compare_domain("amazon-login.com")
    assert first == dm.compare_domain("amazon-login.com")
    assert len(first["matches"]) == dm.MAX_MATCHES < first["match_count"]
    assert first["truncated"]
    assert len({m["official_domain"] for m in first["matches"]}) == len(first["matches"])


@pytest.fixture
def small_catalog(monkeypatch):
    dm._reference_index.cache_clear()
    monkeypatch.setattr(dm, "load_reference_domains", lambda: (
        "paypal.com", "google.com", "microsoft.com", "apple.com", "github.io", "amazonaws.com"))
    yield
    dm._reference_index.cache_clear()


@pytest.mark.parametrize("host", ["bücher.de", "пример.рф", "unrelated-website.xyz", "amazonian.test"])
def test_international_and_unrelated_domains_are_not_brand_imitations(small_catalog, host):
    assert not dm.compare_domain(host)["detected"]


@pytest.mark.parametrize("host", ["paypal-login.github.io", "paypal-login.s3.amazonaws.com"])
def test_hosted_tenant_is_not_exempted_by_its_platform(small_catalog, host):
    result = dm.compare_domain(host)
    assert result["known_domain"] is None
    assert result["registered_domain"] == host
    assert any(m["official_domain"] == "paypal.com" for m in result["matches"])


def test_platform_itself_is_still_a_known_reference(small_catalog):
    assert dm.compare_domain("github.io")["known_domain"] == "github.io"
    assert dm.compare_domain("amazonaws.com")["known_domain"] == "amazonaws.com"


def test_exact_label_boundaries_for_deceptive_subdomains(small_catalog):
    assert dm.deceptive_references("google.com.attacker.co.uk") == ["google.com"]
    assert dm.deceptive_references("notgoogle.com.attacker.co.uk") == []
    assert dm.deceptive_references("google.com") == []
    assert dm.deceptive_references("login.google.com") == []
    assert dm.deceptive_references("google.attacker.test") == ["google.com"]
    result = dm.compare_domain("google.com.attacker.test")
    assert result["registered_domain"] == "attacker.test"
    assert result["matches"][0]["techniques"] == ["deceptive_subdomain"]


def test_local_comparison_does_not_open_sockets(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("la comparaison doit rester locale")
    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("socket.getaddrinfo", forbidden)
    assert dm.compare_domain("bitwarden-login.com")["detected"]


def test_similarity_does_not_override_threat_intelligence_or_confirm_a_threat():
    matches = dm.compare_domain("secure-paypal.com")["matches"]
    features = lexical.extract_url_features("https://secure-paypal.com/login")
    score, reasons = structural_score(features, matches)
    assert score <= 0.5
    assert "paypal.com" in reasons[0]
    assert assess_risk([], heuristic=score, heuristic_reasons=reasons)["verdict"] != "CONFIRMED_MALICIOUS"
    sources = [SourceResult("trusted", verdict="MALICIOUS", authoritative=True)]
    assert assess_risk(sources, heuristic=0)["verdict"] == "CONFIRMED_MALICIOUS"


async def test_real_analyzer_exposes_comparison_even_without_dns_or_collection(monkeypatch):
    async def nonpublic(host):
        return False
    monkeypatch.setattr("bt_url.netguard.host_is_public", nonpublic)
    result = await URLAnalyzer(Settings(collect_details=False, ml_enabled=False), sources=[]).analyze(
        "https://xn--pypal-4ve.com/login")
    assert result["domain_comparison"]["matches"][0]["official_domain"] == "paypal.com"
    assert result["domain_comparison"]["matches"] == result["typosquatting"]["matches"]
    assert result["collected"]["available"] is False
    assert any(item["name"] == "domain_comparison_count" for item in result["observations"])


def test_http_endpoint_with_real_comparison_and_safe_known_domain(monkeypatch):
    from fastapi.testclient import TestClient

    async def nonpublic(host):
        return False
    monkeypatch.setattr("bt_url.netguard.host_is_public", nonpublic)
    analyzer = URLAnalyzer(Settings(collect_details=False, ml_enabled=False), sources=[])
    cfg = ApiSettings(rate_per_ip_minute=100, rate_per_ip_hour=100, rate_global_minute=100)
    with TestClient(create_app(analyzer, cfg, preload_ml=False)) as client:
        imitation = client.post("/api/analyze", json={"url": "https://secure-paypal.com/"})
        assert imitation.status_code == 200
        assert imitation.json()["domain_comparison"]["matches"][0]["official_domain"] == "paypal.com"
        known = client.post("/api/analyze", json={"url": "https://login.amazon.fr/"})
        assert known.status_code == 200
        assert known.json()["domain_comparison"]["known_domain"] == "amazon.fr"
        assert known.json()["domain_comparison"]["matches"] == []


async def test_shortener_compares_the_resolved_host(monkeypatch):
    async def public(host):
        return True
    async def redirects(url):
        return {"chain": [url, "https://bitwarden-login.com/"],
                "final_url": "https://bitwarden-login.com/", "blocked": None}
    monkeypatch.setattr("bt_url.netguard.host_is_public", public)
    monkeypatch.setattr("bt_url.netguard.follow_redirects", redirects)
    monkeypatch.setattr("bt_url.analyzer.check_ssl", lambda host: {})
    analyzer = URLAnalyzer(Settings(collect_details=False, ml_enabled=False), sources=[])
    result = await analyzer.analyze("https://bit.ly/demo")
    comparison = result["domain_comparison"]
    assert comparison["hostname"] == "bitwarden-login.com"
    assert comparison["matches"][0]["official_domain"] == "bitwarden.com"


async def test_known_name_in_path_or_userinfo_does_not_impersonate_the_host(monkeypatch):
    async def nonpublic(host):
        return False
    monkeypatch.setattr("bt_url.netguard.host_is_public", nonpublic)
    result = await URLAnalyzer(Settings(collect_details=False), sources=[]).analyze(
        "https://paypal.com@127.0.0.1/paypal.com?domain=paypal.com")
    assert not result["domain_comparison"]["detected"]
    assert result["domain_comparison"]["known_domain"] is None


async def test_human_cli_names_the_reference_and_technique(monkeypatch, capsys):
    from bt_url.cli import _print_human

    async def nonpublic(host):
        return False
    monkeypatch.setattr("bt_url.netguard.host_is_public", nonpublic)
    result = await URLAnalyzer(Settings(collect_details=False), sources=[]).analyze(
        "https://secure-paypal.com/")
    _print_human(result)
    output = capsys.readouterr().out
    assert "5114 domaines" in output and "paypal.com" in output and "mot trompeur" in output
