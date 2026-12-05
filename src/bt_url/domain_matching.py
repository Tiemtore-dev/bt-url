"""Comparaison locale de domaines, adaptée des moteurs typosquat/visual de Phishing.

Les références et les confusables Unicode sont distribués avec le paquet.
Une correspondance exprime une ressemblance, jamais une réputation de menace.
"""

import ipaddress
import json
import re
import unicodedata
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).with_name("data")
REFERENCE_SOURCE = "bt_url/data/brand_domains.json (extrait de Phishing)"
MAX_MATCHES = 5
COMBO_KEYWORDS = frozenset("""
login secure account verify update auth signin support help service portal online
web mail alert confirm billing payment recovery reset notification security admin
center connect validation access client user team info app cloud my password helpdesk
""".split())
PREFIXES = ("www", "mail", "m", "app", "login", "my", "web", "portal")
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
    """Même codec IDNA que le parseur URL existant ; entrée bornée avant encodage."""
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
    """Liste simple locale ; aucune donnée d'une URL ne peut modifier les références."""
    domains = json.loads((DATA / "brand_domains.json").read_text(encoding="utf-8"))
    if not isinstance(domains, list) or not 1 <= len(domains) <= 15000:
        raise ValueError("Catalogue de domaines invalide")
    if any(not isinstance(d, str) or canonical_host(d) != d or "." not in d for d in domains):
        raise ValueError("Référence de domaine invalide")
    if len(set(domains)) != len(domains):
        raise ValueError("Référence de domaine dupliquée")
    return tuple(domains)


@lru_cache(maxsize=1)
def _confusables() -> dict[str, str]:
    mappings = {}
    for line in (DATA / "confusables.txt").read_text(encoding="utf-8").splitlines():
        data = line.split("#", 1)[0].strip()
        if data:
            source, target, *_ = data.split(";")
            mappings[chr(int(source.strip(), 16))] = "".join(chr(int(c, 16)) for c in target.split())
    return mappings


def visual_key(text: str) -> str:
    """Clé ciblée du moteur source ; pas une implémentation complète UTS #39/bidi."""
    mapping = _confusables()
    key = "".join(mapping.get(c, c) for c in unicodedata.normalize("NFD", text))
    return unicodedata.normalize("NFD", key).lower()


@lru_cache(maxsize=1)
def _reference_index() -> tuple[dict, dict, frozenset]:
    by_base, by_visual = defaultdict(list), defaultdict(list)
    for reference in load_reference_domains():
        base = reference.split(".", 1)[0]
        by_base[base].append(reference)
        by_visual[visual_key(decode_host(base))].append(reference)
    return dict(by_base), dict(by_visual), frozenset(load_reference_domains())


def known_reference(host: str) -> str | None:
    """Frontière DNS exacte ; la référence la plus spécifique est prioritaire."""
    from bt_url.lexical import domain_parts

    exempt = _reference_index()[2]
    parts = domain_parts(host)
    labels = host.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate not in exempt:
            continue
        suffix = parts["suffix"]
        # Le domaine d'une plateforme, même parent du suffixe privé (amazonaws.com
        # pour s3.amazonaws.com), ne peut exempter les sites de ses locataires.
        if candidate != host and parts["is_private_suffix"] and (
            suffix == candidate or suffix.endswith("." + candidate)
        ):
            continue
        return candidate
    return None


def _domain_boundary(host: str) -> tuple[str, str]:
    from bt_url.lexical import domain_parts

    parts = domain_parts(host)
    # Comme le moteur source, garder les deux derniers labels si le suffixe est
    # inconnu de la PSL (.test, par exemple), sans comparer le premier sous-domaine.
    domain = parts["registered_domain"] if parts["suffix"] else ".".join(host.split(".")[-2:])
    return domain, host[:-(len(domain) + 1)] if host != domain else ""


def deceptive_references(hostname: str) -> list[str]:
    host = canonical_host(hostname)
    if not host or known_reference(host):
        return []
    _, prefix = _domain_boundary(host)
    labels = prefix.split(".") if prefix else []
    by_base = _reference_index()[0]
    return list(dict.fromkeys(ref for label in labels for ref in by_base.get(label, ())))[:MAX_MATCHES]


def _bounded_distance(a: str, b: str, limit: int) -> int:
    """Distance d'édition ; abandon dès qu'aucun chemin ne respecte le seuil."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > limit:
            return limit + 1
        prev = cur
    return prev[-1]


def _label_techniques(label: str, base: str, threshold: int) -> list[tuple]:
    found = []
    if label == base:
        return found
    if len(label) == len(base):
        differences = [(a, b) for a, b in zip(label, base) if a != b]
        if len(differences) == 1 and (ord(differences[0][0]) ^ ord(differences[0][1])).bit_count() == 1:
            found.append(("bitsquat", 0.95, 1))
        positions = [i for i, (a, b) in enumerate(zip(label, base)) if a != b]
        if len(positions) == 2:
            i, j = positions
            if j == i + 1 and label[i] == base[j] and label[j] == base[i]:
                found.append(("transposition", 0.90, 1))
        if differences and all(a in "aeiou" and b in "aeiou" for a, b in differences):
            found.append(("vowel_swap", 0.75, len(differences)))
    if len(label) == len(base) + 1 and any(label == base[:i] + base[i] + base[i:] for i in range(len(base))):
        found.append(("repetition", 0.85, 1))
    if label.replace("-", "") == base.replace("-", ""):
        found.append(("hyphenation", 0.70, None))
    remainder = label[len(base):] if label.startswith(base) else label[:-len(base)] if label.endswith(base) else ""
    if remainder.replace("-", "").replace("_", "") in COMBO_KEYWORDS:
        found.append(("combosquat", 0.85, None))
    if any(label == prefix + base for prefix in PREFIXES):
        found.append(("doppelganger", 0.85, None))
    for segment in dict.fromkeys([label, *label.split("-")]):
        shortest = min(len(segment), len(base))
        if shortest < 4 or segment == base:
            continue
        limit = min(threshold, 1 if shortest == 4 else 2)
        distance = _bounded_distance(segment, base, limit)
        if 0 < distance <= limit:
            found.append(("edit_distance", 0.80, distance))
            break
    return found


def compare_domain(hostname: str, threshold: int = 2) -> dict:
    """Compare l'hôte réel (jamais le chemin ou les identifiants) au catalogue."""
    host = canonical_host(hostname)
    references = load_reference_domains()
    known = known_reference(host) if host else None
    domain, prefix = _domain_boundary(host) if host else (None, "")
    result = {"hostname": hostname, "decoded_hostname": decode_host(host) if host else hostname,
              "registered_domain": domain,
              "reference_count": len(references), "reference_source": REFERENCE_SOURCE,
              "known_domain": known, "detected": False, "matches": [],
              "match_count": 0, "truncated": False}
    if not host or known:
        return result

    by_base, by_visual, _ = _reference_index()
    label = domain.split(".", 1)[0]
    hits = defaultdict(list)
    visual_proofs = {}
    for visible in result["decoded_hostname"].split("."):
        key = visual_key(visible)
        for reference in by_visual.get(key, ()):
            if visible == decode_host(reference.split(".", 1)[0]):
                continue
            characters = [{"character": c, "codepoint": f"U+{ord(c):04X}",
                           "unicode_name": unicodedata.name(c, "UNKNOWN"), "looks_like": _confusables()[c]}
                          for c in visible if c in _confusables()][:12]
            hits[reference].append(("homoglyph", 0.95, None))
            visual_proofs[reference] = {"comparison_key": key, "characters": characters,
                                        "unicode_source": "Unicode confusables 18.0.0"}

    for base, domains in by_base.items():
        techniques = _label_techniques(label, base, max(0, min(threshold, 2)))
        for reference in domains:
            hits_for_ref = list(techniques)
            if label == base and domain != reference:
                hits_for_ref.append(("tld_squat", 0.80, None))
            if host.startswith(reference + ".") or "." + reference + "." in host:
                hits_for_ref.append(("deceptive_subdomain", 0.90, None))
            elif base in prefix.split("."):
                hits_for_ref.append(("deceptive_subdomain", 0.90, None))
            if hits_for_ref:
                hits[reference].extend(hits_for_ref)

    matches = []
    for reference in references:
        if reference not in hits:
            continue
        ordered = sorted(set(hits[reference]), key=lambda hit: (-hit[1], hit[2] if hit[2] is not None else 999, hit[0]))
        technique, strength, distance = ordered[0]
        matches.append({"legitimate_domain": reference, "official_domain": reference,
                        "domain": host, "decoded": result["decoded_hostname"],
                        "technique": technique, "technique_label": TECHNIQUE_LABELS[technique],
                        "techniques": [hit[0] for hit in ordered], "distance": distance,
                        "comparison_strength": strength, "reference_source": REFERENCE_SOURCE,
                        **visual_proofs.get(reference, {})})
    matches.sort(key=lambda match: (-match["comparison_strength"],
                                   match["distance"] if match["distance"] is not None else 999,
                                   match["technique"]))
    result.update(detected=bool(matches), matches=matches[:MAX_MATCHES],
                  match_count=len(matches), truncated=len(matches) > MAX_MATCHES)
    return result
