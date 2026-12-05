"""Adaptateur du moteur Rust domain_matcher importé de Phishing.

Python prépare les domaines et présente les preuves ; les distances, techniques
de typosquatting, frontières PSL et comparaisons visuelles sont calculées en Rust.
L'extension native fait partie du paquet et n'est pas optionnelle.
"""

import ipaddress
import json
import re
import unicodedata
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from bt_url import domain_matcher as _engine

DATA = Path(__file__).with_name("data")
REFERENCE_SOURCE = "bt_url/data/brand_domains.json (extrait de Phishing)"
COMPARISON_ENGINE = "Rust domain_matcher"
MAX_MATCHES = 5
TECHNIQUE_LABELS = {
    "homoglyph": "caractères visuellement ressemblants",
    "combosquat": "marque associée à un mot trompeur",
    "repetition": "caractère répété", "transposition": "caractères inversés",
    "hyphenation": "tiret ajouté ou retiré", "bitsquat": "caractère modifié d'un bit",
    "vowel_swap": "voyelle remplacée", "doppelganger": "point omis après un préfixe",
    "tld_squat": "même nom sous un suffixe absent du catalogue",
    "deceptive_subdomain": "référence placée dans un sous-domaine tiers",
    "edit_distance": "orthographe proche",
}
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\Z")


def canonical_host(hostname: str) -> str:
    """Codec IDNA du parseur URL existant ; entrée bornée avant encodage."""
    if not hostname or len(hostname) > 253:
        return ""
    try:
        host = hostname.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return ""
    if len(host) > 253 or not all(_LABEL.fullmatch(label) for label in host.split(".")):
        return ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return ""


def decode_host(host: str) -> str:
    labels = []
    for label in host.split("."):
        try:
            labels.append(label.encode("ascii").decode("idna"))
        except UnicodeError:
            labels.append(label)
    return ".".join(labels)


@lru_cache(maxsize=1)
def load_reference_domains() -> tuple[str, ...]:
    """Catalogue local validé, indépendant des URL analysées."""
    domains = json.loads((DATA / "brand_domains.json").read_text(encoding="utf-8"))
    if not isinstance(domains, list) or not 1 <= len(domains) <= 15000:
        raise ValueError("Catalogue de domaines invalide")
    if any(not isinstance(d, str) or canonical_host(d) != d or "." not in d for d in domains):
        raise ValueError("Référence de domaine invalide")
    if len(set(domains)) != len(domains):
        raise ValueError("Référence de domaine dupliquée")
    return tuple(domains)


def visual_key(text: str) -> str:
    """Clé visuelle native ; les données Unicode sont embarquées dans Rust."""
    return _engine.visual_key(text)


def known_reference(host: str) -> str | None:
    canonical = canonical_host(host)
    return _engine.reference_domain(canonical, list(load_reference_domains())) if canonical else None


def deceptive_references(hostname: str) -> list[str]:
    host = canonical_host(hostname)
    if not host:
        return []
    matches = _engine.check_all_typosquat(host, list(load_reference_domains()), 0)
    return list(dict.fromkeys(reference for technique, reference, *_ in matches
                              if technique == "deceptive_subdomain"))[:MAX_MATCHES]


def compare_domain(hostname: str, threshold: int = 2) -> dict:
    """Appelle le moteur natif, puis regroupe ses preuves pour l'API et le Web."""
    host = canonical_host(hostname)
    references = list(load_reference_domains())
    known = _engine.reference_domain(host, references) if host else None
    visible = decode_host(host) if host else hostname
    result = {"hostname": hostname, "decoded_hostname": visible,
              "registered_domain": _engine.registrable_domain(host) if host else None,
              "reference_count": len(references), "reference_source": REFERENCE_SOURCE,
              "comparison_engine": COMPARISON_ENGINE,
              "known_domain": known, "detected": False, "matches": [],
              "match_count": 0, "truncated": False}
    if not host or known:
        return result

    hits = defaultdict(list)
    for technique, reference, observed, strength, distance in _engine.check_all_typosquat(
        host, references, max(0, min(threshold, 2))
    ):
        hits[reference].append((technique, strength, distance))

    visual = _engine.match_visual_domain(visible, references)
    visual_proofs = {}
    if visual:
        reference, key, mappings = visual
        hits[reference].append(("homoglyph", 0.95, None))
        visual_proofs[reference] = {
            "comparison_key": key,
            "characters": [
                {"character": character, "codepoint": f"U+{ord(character):04X}",
                 "unicode_name": unicodedata.name(character, "UNKNOWN"), "looks_like": target}
                for character, target in mappings
            ],
            "unicode_source": "Unicode confusables 18.0.0",
        }

    matches = []
    for reference in references:
        if reference not in hits:
            continue
        ordered = sorted(set(hits[reference]),
                         key=lambda hit: (-hit[1], hit[2] if hit[2] is not None else 999, hit[0]))
        technique, strength, distance = ordered[0]
        matches.append({"legitimate_domain": reference, "official_domain": reference,
                        "domain": host, "decoded": visible,
                        "technique": technique, "technique_label": TECHNIQUE_LABELS[technique],
                        "techniques": list(dict.fromkeys(hit[0] for hit in ordered)),
                        "distance": distance, "comparison_strength": strength,
                        "reference_source": REFERENCE_SOURCE, "comparison_engine": COMPARISON_ENGINE,
                        **visual_proofs.get(reference, {})})
    matches.sort(key=lambda match: (-match["comparison_strength"],
                                   match["distance"] if match["distance"] is not None else 999,
                                   match["technique"]))
    result.update(detected=bool(matches), matches=matches[:MAX_MATCHES],
                  match_count=len(matches), truncated=len(matches) > MAX_MATCHES)
    return result
