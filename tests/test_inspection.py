"""Vérification des mesures, de leur disponibilité et des frontières réseau."""

import asyncio
import json
import socket
from contextlib import asynccontextmanager

import pytest

from bt_url import lexical, netguard
from bt_url.inspection import PageParser, collect_target, inspect_http, parse_rdap
from bt_url.ml.catalog import describe_features
from bt_url.observations import lexical_observations


def test_psl_handles_multilabel_and_private_suffixes():
    assert lexical.domain_parts("login.example.co.uk") == {"registered_domain": "example.co.uk", "suffix": "co.uk", "subdomain": "login", "is_private_suffix": False}
    assert lexical.domain_parts("attacker.github.io")["registered_domain"] == "attacker.github.io"
    assert lexical.domain_parts("attacker.github.io", private=False)["registered_domain"] == "github.io"
    matches = lexical.check_typosquatting("google.com.attacker.co.uk")
    assert any(m["legitimate_domain"] == "google.com" and "deceptive_subdomain" in m["techniques"] for m in matches)


def test_extended_lexical_features_keep_blank_repeated_and_encoded_parameters():
    f = lexical.extract_url_features("https://u:p@host.example.com:8443/a/setup.exe?x=&x=2&next=https%3A%2F%2Fevil.test&v=%252F")
    assert f["param_count"] == 4 and f["empty_parameter_count"] == 1
    assert f["duplicate_parameter_names"] == ["x"] and f["double_encoded"]
    assert f["embedded_urls"] == ["https://evil.test"]
    assert f["non_standard_port"] and f["has_download_extension"]
    assert f["registered_domain"] == "example.com"
    assert len(lexical_observations(f)) >= 40


def test_unicode_and_ipv6_are_extracted_without_ipv4_approximation():
    assert lexical.is_valid_url("https://café.fr")
    assert lexical.extract_url_features("https://café.fr")["hostname_ascii"] == "xn--caf-dma.fr"
    f = lexical.extract_url_features("https://[2606:4700:4700::1111]:443/")
    assert f["has_ip_in_url"] and f["ip_version"] == 6 and f["subdomain_count"] == 0


@pytest.mark.parametrize("url", ["https://a.com/\nfoo", "https://a.com/\tfoo", "https://good.com\\@evil.com"])
def test_ambiguous_url_syntax_rejected(url):
    assert not lexical.is_valid_url(url)


def test_html_counts_external_forms_base_url_and_never_executes_content():
    p = PageParser("https://www.example.co.uk/start")
    p.feed('''<html lang="fr"><title> Page &amp; test </title><base href="https://static.other.test/">
    <form action="http://elsewhere.test/send" method="post"><input type="password"><input type="hidden"></form>
    <a href="https://shop.example.co.uk/a">Same site</a><a href="/external">external</a>
    <script src="http://elsewhere.test/a.js"></script><script>throw Error('must not run')</script>
    <iframe src="https://[invalid"></iframe><img src="http://elsewhere.test/p.png">
    <meta http-equiv="refresh" content="0;url=/next"></html>''')
    f = p.result()
    assert f["title"] == "Page & test" and f["language"] == "fr"
    assert f["external_form_count"] == 1 and f["insecure_form_count"] == 1
    assert f["password_input_count"] == 1 and f["hidden_input_count"] == 1
    assert f["external_link_count"] == 1 and f["script_count"] == 2
    assert f["mixed_content_count"] == 2 and f["meta_refresh"] == "0;url=/next"


def test_rdap_dates_registrar_and_zero_day_are_real_measurements():
    legacy, obs = parse_rdap({"events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
                              "status": [], "secureDNS": {"delegationSigned": False},
                              "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}]}, "example.com")
    assert legacy["domain_age_days"] > 2000 and legacy["domain_remaining_days"] is None
    assert {f["name"]: f["value"] for f in obs}["rdap_registrar"] == "Example Registrar"
    feats = describe_features({"domain_age_days": 0, "_availability": {"domain_age_days": True}})
    assert not next(f for f in feats if f["name"] == "domain_age_days")["missing_suspected"]


def test_malformed_rdap_optional_fields_do_not_crash():
    legacy, obs = parse_rdap({"events": [None, {"eventAction": []}, {"eventAction": "registration", "eventDate": 123}], "entities": [None, {}], "nameservers": None, "secureDNS": None, "status": 123}, "example.com")
    assert legacy["nb_rdap_status"] is None and obs


async def test_private_collection_never_starts_collectors(monkeypatch):
    def fail(*a, **k): raise AssertionError("connexion interdite")
    monkeypatch.setattr(netguard, "open_public_socket", fail)
    assert await collect_target("https://127.0.0.1/") == {}


async def test_private_analyzer_exposes_only_local_observations():
    from bt_url.analyzer import URLAnalyzer
    from bt_url.config import Settings

    result = await URLAnalyzer(Settings(collect_details=True, ml_enabled=False), sources=[]).analyze("https://127.0.0.1/login")
    assert result["risk"]["verdict"] == "UNKNOWN"
    assert result["meta"]["observation_count"] == len(result["observations"]) >= 40
    assert all(item["group"] in {"Structure de l’URL", "Comparaison des domaines"} for item in result["observations"])
    assert len({item["name"] for item in result["observations"]}) == len(result["observations"])


def test_historical_model_columns_keep_training_conventions():
    from bt_url.ml.features import collect_url_features

    values = collect_url_features("login.example.co.uk/p", "login.example.co.uk")
    assert values["num_subdomains"] == 2 and values["tld"] == "uk"
    assert lexical.extract_url_features("https://login.example.co.uk/p")["subdomain_count"] == 1


def test_pinned_socket_connects_validated_numeric_address(monkeypatch):
    calls = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 8443))])
    class Sock:
        def settimeout(self, timeout): pass
        def connect(self, address): calls.append(address)
        def close(self): pass
    monkeypatch.setattr(socket, "socket", lambda *a: Sock())
    netguard.open_public_socket("untrusted.test", 8443).close()
    assert calls == [("8.8.8.8", 8443)]


def test_mixed_private_public_resolution_never_connects(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (ip, 443)) for ip in ("8.8.8.8", "127.0.0.1")])
    monkeypatch.setattr(socket, "socket", lambda *a: pytest.fail("ne doit pas connecter"))
    with pytest.raises(OSError): netguard.open_public_socket("mixed.test", 443)


@pytest.mark.parametrize("ip", ["224.0.0.1", "239.255.255.250", "ff02::1"])
def test_multicast_is_never_a_public_target(ip):
    assert not netguard.is_public_ip(ip)


@asynccontextmanager
async def http_fixture(monkeypatch, responder):
    """Vraies réponses HTTP locales. Seul cet hôte de test contourne le filtre public."""
    original = netguard.host_is_public
    async def gate(host): return True if host == "127.0.0.1" else await original(host)
    monkeypatch.setattr(netguard, "host_is_public", gate)
    requests = []
    async def handle(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        requests.append(request)
        writer.write(responder(request))
        await writer.drain()
        writer.close()
        await writer.wait_closed()
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}", requests


async def test_real_http_body_cap_cookies_and_no_authorization(monkeypatch):
    body = b"<html>" + b"a" * (netguard.MAX_BODY_BYTES + 20)
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=SECRET_SESSION; HttpOnly; Secure; SameSite=Lax\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
    async with http_fixture(monkeypatch, lambda request: response) as (base, requests):
        result = await netguard.fetch_document(base.replace("://", "://name:password@"))
    assert result["body_truncated"] and len(result["body"]) == netguard.MAX_BODY_BYTES
    assert result["cookies"] == [{"name": "sid", "secure": True, "httponly": True, "samesite": "Lax"}]
    assert "set-cookie" not in result["headers"] and b"Authorization:" not in requests[0]
    assert "SECRET_SESSION" not in json.dumps(inspect_http(result))


async def test_real_redirect_to_metadata_is_blocked_before_connection(monkeypatch):
    response = b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    async with http_fixture(monkeypatch, lambda request: response) as (base, requests):
        result = await netguard.fetch_document(base)
    assert result["blocked"].startswith("http://169.254.169.254/")
    assert result["final_url"] == base and len(requests) == 1


async def test_real_redirect_loop_and_limit(monkeypatch):
    response = b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    async with http_fixture(monkeypatch, lambda request: response) as (base, requests):
        result = await netguard.fetch_document(base, max_redirects=0)
        assert result["error"] == "redirect_limit" and result["final_url"] == base
        result = await netguard.fetch_document(base)
        assert result["error"] == "redirect_loop" and len(result["hops"]) == 2


async def test_compressed_bodies_are_not_decompressed(monkeypatch):
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnot-gzip!!"
    async with http_fixture(monkeypatch, lambda request: response) as (base, requests):
        result = await netguard.fetch_document(base)
    assert result["body"] == b"" and result["body_skipped"] == "compressed_body"
    assert next(f for f in inspect_http(result) if f["name"] == "html_form_count")["status"] == "unavailable"
