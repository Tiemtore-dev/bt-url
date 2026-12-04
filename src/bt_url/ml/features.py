"""Adaptateur des 25 entrées historiques du modèle et de la collecte enrichie."""

import asyncio
import re
from urllib.parse import urlparse

from bt_url import lexical


def _normalize_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        return ""
    return re.sub(r"^https?://", "", url.strip(), flags=re.IGNORECASE)


def collect_url_features(url: str, hostname: str) -> dict:
    """Conserve la convention d’entraînement : URL sans schéma, 8 variables lexicales."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    hn = parsed.hostname or hostname or ""
    details = lexical.extract_url_features(parsed.geturl())
    return {"url_length": len(url), "domain_length": len(hn), "count_unique_chars": len(set(url.lower())),
            "url_entropy": round(lexical.shannon_entropy(url), 6), "count_dots": url.count("."),
            "count_slashes": url.count("/"), "num_subdomains": 0 if details["has_ip_in_url"] else max(0, len(hn.split(".")) - 2),
            "tld": hn.rsplit(".", 1)[-1].lower() if "." in hn else "inconnu"}


def collect_all_features(url: str, follow_redirects: bool = True) -> dict:
    """Exécuté dans le thread de l’analyseur ; connexions ciblées protégées."""
    from bt_url.inspection import collect_target

    values = asyncio.run(collect_target(url, follow_redirects=follow_redirects))
    if not values:
        return {}
    local = collect_url_features(_normalize_url(url), lexical.get_hostname(url))
    values.update(local)
    values["_availability"].update({key: True for key in local})
    return values
