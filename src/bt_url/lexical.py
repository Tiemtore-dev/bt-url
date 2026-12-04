"""Utilitaires purement lexicaux sur les URLs (aucun accès réseau)."""

import math
import re
import ipaddress
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlparse, urlsplit, urlunsplit

import tldextract

_PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
_ICANN = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def domain_parts(hostname: str, private: bool = True) -> dict:
    """PSL embarquée ; pas de requête réseau ni d'écriture du cache."""
    host = hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return {"registered_domain": host, "suffix": "", "subdomain": "", "is_private_suffix": False}
    except ValueError:
        pass
    extracted = (_PSL if private else _ICANN)(host)
    return {"registered_domain": extracted.top_domain_under_public_suffix or host,
            "suffix": extracted.suffix, "subdomain": extracted.subdomain,
            "is_private_suffix": extracted.is_private}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
    "bl.ink", "lnkd.in", "amzn.to", "rb.gy",
}

LEGITIMATE_DOMAINS = [
    "google.com", "facebook.com", "amazon.com", "apple.com", "microsoft.com",
    "paypal.com", "netflix.com", "instagram.com", "twitter.com", "linkedin.com",
    "yahoo.com", "dropbox.com", "github.com", "stackoverflow.com", "reddit.com",
    "whatsapp.com", "telegram.org", "zoom.us", "slack.com", "discord.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
    "outlook.com", "hotmail.com", "gmail.com", "icloud.com",
]

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "confirm",
    "password", "signin", "banking", "wallet", "suspend", "alert",
    "urgent", "restore", "unlock", "authenticate", "validate",
    "paypal", "ebay", "amazon", "apple", "microsoft",
]

_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def normalize_url(url: str) -> str:
    """Ajoute le schéma https si absent et retire le fragment."""
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = f"https://{url}"
    return url.split("#", 1)[0]


_HOST = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.?$")


def is_valid_url(url: str) -> bool:
    """Seules les URLs http(s) avec un hôte syntaxiquement valide et un port numérique sont acceptées."""
    if re.search(r"[\x00-\x20\x7f\\]", url):
        return False
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        parsed.port  # lève ValueError si le port n'est pas numérique (ex. « javascript:alert(1) »)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not host:
        return False
    if ":" in host:  # IPv6 littérale
        import ipaddress
        try:
            ipaddress.IPv6Address(host)
            return True
        except ValueError:
            return False
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return bool(_HOST.fullmatch(ascii_host.lower())) and len(ascii_host) <= 253


def strip_www(url: str) -> str:
    """
    Retire un « www. » initial de l'hôte. Le modèle a un biais d'entraînement : « www. » compte comme
    sous-domaine/point supplémentaire et fait grimper le score de sites légitimes
    (mesuré : wikipedia.org 0,00 -> 0,89 avec www.). Sémantiquement, www.X et X sont le même site.
    """
    parts = urlsplit(url)
    host = parts.netloc
    userinfo, sep, hostport = host.rpartition("@")
    if hostport.lower().startswith("www.") and "." in hostport[4:]:
        host = f"{userinfo}{sep}{hostport[4:]}"
        return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))
    return url


def get_hostname(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def is_shortened_url(url: str) -> bool:
    return get_hostname(url) in URL_SHORTENERS


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in Counter(data).values())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _registered_domain(hostname: str) -> str:
    return domain_parts(hostname)["registered_domain"]


def check_typosquatting(hostname: str, threshold: int = 2) -> list[dict]:
    """
    Domaines légitimes proches (distance de Levenshtein <= threshold) du domaine
    enregistrable. Un domaine légitime lui-même (distance 0) n'est jamais signalé.
    """
    domain = _registered_domain(hostname.lower().strip())
    if not domain or domain in LEGITIMATE_DOMAINS:
        return []
    matches = []
    for legit in LEGITIMATE_DOMAINS:
        dist = levenshtein(domain, legit)
        if 0 < dist <= threshold:
            matches.append({"legitimate_domain": legit, "distance": dist})
    return sorted(matches, key=lambda m: m["distance"])


def extract_url_features(url: str) -> dict:
    """Caractéristiques structurelles d'une URL."""
    parsed = urlsplit(url)
    hostname = parsed.hostname or ""
    decoded = unquote(url)
    lowered = decoded.lower()
    params = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=2048)
    names = [key for key, _ in params]
    parts = domain_parts(hostname)
    try:
        ip = ipaddress.ip_address(hostname)
        ip_version = ip.version
    except ValueError:
        ip_version = None
    ascii_host = hostname.encode("idna").decode("ascii")
    try:
        unicode_host = ascii_host.encode("ascii").decode("idna")
    except UnicodeError:
        unicode_host = hostname
    return_keys = {"url", "redirect", "redirect_uri", "redirect_url", "next", "continue", "return", "returnto", "target", "dest"}
    nested = [value[:2048] for _, value in params if value.lower().startswith(("http://", "https://"))]
    extension = parsed.path.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower() if "." in parsed.path.rsplit("/", 1)[-1] else ""
    return {
        "has_ip_in_url": ip_version is not None,
        "url_length": len(url),
        "path_depth": len([p for p in parsed.path.split("/") if p]),
        "param_count": len(params),
        "entropy": round(shannon_entropy(url), 4),
        "uses_https": parsed.scheme == "https",
        "has_userinfo": "@" in parsed.netloc,
        "is_punycode": "xn--" in ascii_host,
        "suspicious_keywords": [kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered],
        "scheme": parsed.scheme, "hostname_ascii": ascii_host, "hostname_unicode": unicode_host,
        **parts,
        "ip_version": ip_version, "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "non_standard_port": parsed.port is not None and parsed.port != (443 if parsed.scheme == "https" else 80),
        "domain_length": len(hostname), "path_length": len(parsed.path), "query_length": len(parsed.query),
        "subdomain_count": len(parts["subdomain"].split(".")) if parts["subdomain"] else 0,
        "hostname_entropy": round(shannon_entropy(hostname), 4),
        "path_entropy": round(shannon_entropy(parsed.path), 4), "query_entropy": round(shannon_entropy(parsed.query), 4),
        "digit_count": sum(c.isdigit() for c in url), "hyphen_count": hostname.count("-"),
        "dot_count": hostname.count("."), "percent_encoded_count": len(re.findall(r"%[0-9a-fA-F]{2}", url)),
        "double_encoded": bool(re.search(r"%25[0-9a-fA-F]{2}", url)),
        "has_non_ascii": any(ord(c) > 127 for c in url), "has_backslash": "\\" in url,
        "decoded_url": decoded, "path": parsed.path, "query_parameter_names": names,
        "duplicate_parameter_names": sorted(k for k, n in Counter(names).items() if n > 1),
        "empty_parameter_count": sum(value == "" for _, value in params),
        "redirect_parameter_names": sorted(set(names) & return_keys), "embedded_urls": nested,
        "file_extension": extension, "has_download_extension": extension in {"exe", "msi", "apk", "bat", "cmd", "scr", "ps1", "vbs", "js", "jar", "iso"},
        "is_shortened": is_shortened_url(url),
        "brand_in_subdomain": [d for d in LEGITIMATE_DOMAINS if d in parts["subdomain"] and d != parts["registered_domain"]],
    }


def extract_base64_payloads(text: str) -> list[dict]:
    """Détecte les chaînes base64 décodables en texte imprimable (ex: URL cachée)."""
    import base64
    import binascii

    found = []
    for candidate in sorted(set(re.findall(r"[A-Za-z0-9+/_-]{20,}={0,2}", text))):
        padded = candidate + "=" * (-len(candidate) % 4)
        try:
            decoded = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
            decoded_text = decoded.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded_text.isprintable() and len(decoded_text) >= 8:
            found.append({"encoded": candidate[:80], "decoded": decoded_text[:200]})
    return found
