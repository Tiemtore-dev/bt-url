"""Collecte explicable et bornée. Aucune exécution de contenu de la cible."""

import asyncio
import hashlib
import ipaddress
import json
import ssl
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import dns.asyncresolver
import dns.resolver

from bt_url import lexical, netguard
from bt_url.observations import observation


def records(group, values, source=None, status=None):
    """values : nom, libellé, valeur, description, [unité]."""
    return [observation(name, label, group, value, description, *unit, source=source, status=status)
            for name, label, value, description, *unit in values]


def inspect_tls(hostname, port=443, timeout=5):
    info = {"valid": False, "issuer": "", "subject": "", "not_after": "", "days_remaining": None}
    try:
        with netguard.open_public_socket(hostname, port, timeout) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=hostname) as sock:
                cert = sock.getpeercert()
                der = sock.getpeercert(binary_form=True)
                cipher = sock.cipher()
                info.update(protocol=sock.version(), cipher=cipher[0], cipher_bits=cipher[2],
                            certificate_sha256=hashlib.sha256(der).hexdigest(), peer_ip=sock.getpeername()[0])
        info.update(valid=True, serial_number=cert.get("serialNumber"), not_before=cert.get("notBefore"),
                    not_after=cert.get("notAfter"), san=[v for kind, v in cert.get("subjectAltName", ()) if kind in ("DNS", "IP Address")][:100])
        for field in ("issuer", "subject"):
            info[field] = ", ".join(f"{k}={v}" for rdn in cert.get(field, ()) for k, v in rdn)
        if info["not_after"]:
            info["days_remaining"] = int((ssl.cert_time_to_seconds(info["not_after"]) - time.time()) // 86400)
        if info["not_before"] and info["not_after"]:
            info["validity_days"] = int((ssl.cert_time_to_seconds(info["not_after"]) - ssl.cert_time_to_seconds(info["not_before"])) / 86400)
    except (OSError, ValueError):
        info["error"] = "TLS non vérifié : connexion ou validation du certificat en échec."
    return info


async def inspect_dns(hostname):
    resolver = dns.asyncresolver.Resolver()
    apex = lexical.domain_parts(hostname, private=False)["registered_domain"]
    queries = [(kind, hostname if kind in ("A", "AAAA", "CNAME") else apex)
               for kind in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "DNSKEY", "DS")]
    queries.append(("DMARC", "_dmarc." + apex))

    async def query(kind, name):
        try:
            answer = await resolver.resolve(name.rstrip(".") + ".", "TXT" if kind == "DMARC" else kind,
                                            lifetime=3, search=False)
            rows = [r.to_text()[:2048] for r in list(answer)[:50]]
            return kind, {"values": rows, "ttl": answer.rrset.ttl if answer.rrset is not None else None,
                          "status": "observed", "query_name": name}
        except dns.resolver.NoAnswer:
            return kind, {"values": [], "ttl": None, "status": "observed", "query_name": name}
        except dns.resolver.NXDOMAIN:
            return kind, {"values": [], "ttl": None, "status": "nxdomain", "query_name": name}
        except (dns.exception.DNSException, OSError):
            return kind, {"values": None, "ttl": None, "status": "unavailable", "query_name": name}

    data = dict(await asyncio.gather(*(query(kind, name) for kind, name in queries)))
    obs = []
    for kind, result in data.items():
        ok = result["status"] == "observed"
        obs += records("DNS", [
            ("dns_" + kind.lower(), "Enregistrements " + kind, result["values"] if ok else None,
             "Réponse pour " + result["query_name"] + " ; une liste vide signifie aucun enregistrement publié."),
            ("dns_" + kind.lower() + "_ttl", "TTL " + kind, result["ttl"], "Durée de cache annoncée par la réponse DNS.", "s"),
            ("dns_" + kind.lower() + "_status", "État de la requête " + kind, result["status"], "observed : réponse ; nxdomain : nom inexistant ; unavailable : erreur ou délai.")])
    txt = data["TXT"]["values"]
    obs += records("DNS", [
        ("dns_spf", "Politique SPF publiée", [v for v in txt if "v=spf1" in v.lower()] if txt is not None else None,
         "Texte SPF observé, sans évaluation des mécanismes include ni garantie de délivrabilité."),
        ("dns_dnskey_published", "Clé DNSSEC publiée", bool(data["DNSKEY"]["values"]) if data["DNSKEY"]["status"] == "observed" else None,
         "Publication DNSKEY uniquement ; la chaîne DNSSEC n’est pas validée.", "bool")])
    return data, obs


async def public_json(url):
    response = await netguard.fetch_document(url, timeout=4, max_redirects=3,
                                            body_types=("application/json", "application/rdap+json"))
    if response["status"] != 200 or response["error"] or response["blocked"] or response["body_truncated"]:
        return None
    try:
        data = json.loads(response["body"])
        return data if isinstance(data, dict) else None
    except (ValueError, UnicodeError):
        return None


def parse_rdap(data, domain):
    data = data or {}
    def objects(value):
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
    events = {e.get("eventAction"): e.get("eventDate") for e in objects(data.get("events")) if isinstance(e.get("eventAction"), str)}
    def day_delta(value, future=False):
        if not isinstance(value, str) or not value:
            return None
        try:
            date = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if date.tzinfo is None:
                return None
            days = (date - datetime.now(timezone.utc)).days
            return max(0, days if future else -days)
        except (ValueError, TypeError):
            return None
    registrar = None
    for entity in objects(data.get("entities")):
        if isinstance(entity.get("roles"), list) and "registrar" in entity["roles"]:
            card = entity.get("vcardArray", [])
            properties = card[1] if isinstance(card, list) and len(card) > 1 and isinstance(card[1], list) else []
            registrar = next((p[3] for p in properties if isinstance(p, list) and len(p) > 3 and p[0] == "fn"), entity.get("handle"))
            break
    statuses = data.get("status") if isinstance(data.get("status"), list) else None
    nameservers = [ns.get("ldhName") or ns.get("unicodeName") for ns in objects(data.get("nameservers"))] if data else None
    secure_dns = data.get("secureDNS") if isinstance(data.get("secureDNS"), dict) else {}
    values = [
        ("rdap_domain", "Domaine interrogé", domain, "Domaine enregistrable selon la PSL ICANN, sans suffixes d’hébergement privés."),
        ("rdap_handle", "Identifiant du registre", data.get("handle"), "Identifiant public du domaine au registre."),
        ("rdap_registrar", "Bureau d’enregistrement", registrar, "Organisation registrar, sans coordonnées du titulaire."),
        ("rdap_registration", "Date de création", events.get("registration"), "Événement d’enregistrement RDAP."),
        ("rdap_expiration", "Date d’expiration", events.get("expiration"), "Date communiquée par le registre."),
        ("rdap_changed", "Dernière modification", events.get("last changed"), "Dernier événement last changed annoncé."),
        ("rdap_statuses", "Statuts du domaine", statuses, "Statuts publics RDAP, sans interprétation automatique de risque."),
        ("rdap_nameservers", "Serveurs de noms du registre", nameservers, "Noms annoncés par le registre ; ils peuvent différer de la réponse DNS."),
        ("rdap_dnssec", "Délégation DNSSEC signée", secure_dns.get("delegationSigned"), "Valeur déclarée par le registre ; ne valide pas la chaîne DNSSEC.", "bool"),
    ]
    legacy = {"domain_age_days": day_delta(events.get("registration")),
              "domain_remaining_days": day_delta(events.get("expiration"), True),
              "nb_rdap_status": len(statuses) if statuses is not None else None}
    return legacy, records("Domaine (RDAP/WHOIS)", values, source="RDAP")


class PageParser(HTMLParser):
    """Inventaire de la page reçue ; aucun contenu n’est rendu ou exécuté."""
    def __init__(self, url):
        super().__init__(convert_charrefs=True)
        self.url = url
        self.base = url
        self.title = []
        self.in_title = False
        self.forms = []
        self.passwords = 0
        self.hidden_inputs = 0
        self.inputs = 0
        self.links = []
        self.scripts = []
        self.inline_scripts = 0
        self.iframes = []
        self.images = 0
        self.resources = []
        self.meta = {}
        self.language = None
        self.canonical = None
        self.base_seen = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title": self.in_title = True
        if tag == "html": self.language = a.get("lang")
        if tag == "base" and a.get("href") and not self.base_seen:
            self.base = self.join(self.url, a["href"])
            self.base_seen = True
        if tag == "meta":
            key = (a.get("name") or a.get("http-equiv") or "").lower()
            if key in ("description", "generator", "refresh", "robots"):
                self.meta[key] = (a.get("content") or "")[:2048]
        if tag == "link" and "canonical" in (a.get("rel") or "").lower().split():
            self.canonical = self.join(self.base, a.get("href") or "")
        if tag == "form":
            self.forms.append({"action": self.join(self.base, a.get("action") or self.url),
                               "method": (a.get("method") or "get").lower()[:20]})
        if tag == "input":
            self.inputs += 1
            self.passwords += (a.get("type") or "").lower() == "password"
            self.hidden_inputs += (a.get("type") or "").lower() == "hidden"
        if tag == "a" and a.get("href"): self.links.append(self.join(self.base, a["href"]))
        if tag == "script":
            if a.get("src"): self.scripts.append(self.join(self.base, a["src"]))
            else: self.inline_scripts += 1
        if tag == "iframe": self.iframes.append(self.join(self.base, a.get("src") or ""))
        if tag == "img": self.images += 1
        if tag in ("img", "script", "iframe", "link"):
            ref = a.get("src") or (a.get("href") if tag == "link" else None)
            if ref: self.resources.append(self.join(self.base, ref))

    @staticmethod
    def join(base, ref):
        try:
            return urljoin(base, ref)[:2048]
        except ValueError:
            return ref[:2048]

    def handle_endtag(self, tag):
        if tag == "title": self.in_title = False

    def handle_data(self, data):
        if self.in_title and sum(map(len, self.title)) < 1000: self.title.append(data[:1000])

    def result(self):
        site = lexical.domain_parts(lexical.get_hostname(self.url))["registered_domain"]
        def external(url):
            host = lexical.get_hostname(url)
            return bool(host and lexical.domain_parts(host)["registered_domain"] != site)
        return {
            "title": " ".join("".join(self.title).split())[:1000], "language": self.language,
            "description": self.meta.get("description"), "generator": self.meta.get("generator"),
            "robots": self.meta.get("robots"), "meta_refresh": self.meta.get("refresh"), "canonical": self.canonical,
            "base_url": self.base, "form_count": len(self.forms), "forms": self.forms[:30],
            "external_form_count": sum(external(f["action"]) for f in self.forms),
            "insecure_form_count": sum(f["action"].startswith("http://") for f in self.forms),
            "password_input_count": self.passwords, "hidden_input_count": self.hidden_inputs, "input_count": self.inputs,
            "link_count": len(self.links), "external_link_count": sum(external(u) for u in self.links),
            "external_domains": sorted({lexical.get_hostname(u) for u in self.links if external(u)})[:50],
            "script_count": len(self.scripts) + self.inline_scripts, "inline_script_count": self.inline_scripts,
            "external_script_count": sum(external(u) for u in self.scripts), "script_urls": self.scripts[:30],
            "iframe_count": len(self.iframes), "iframe_urls": self.iframes[:30], "image_count": self.images,
            "mixed_content_count": sum(u.startswith("http://") for u in self.resources) if self.url.startswith("https://") else 0,
        }


HTML_LABELS = {
    "title": "Titre de la page", "language": "Langue déclarée", "description": "Description", "generator": "Générateur déclaré",
    "robots": "Directive robots", "meta_refresh": "Redirection meta refresh", "canonical": "URL canonique déclarée", "base_url": "Base des liens",
    "form_count": "Formulaires", "forms": "Actions et méthodes des formulaires", "external_form_count": "Formulaires vers un autre site",
    "insecure_form_count": "Formulaires vers HTTP", "password_input_count": "Champs de mot de passe", "hidden_input_count": "Champs masqués",
    "input_count": "Champs de saisie", "link_count": "Liens", "external_link_count": "Liens vers un autre site", "external_domains": "Domaines des liens externes",
    "script_count": "Scripts", "inline_script_count": "Scripts intégrés", "external_script_count": "Scripts d’un autre site", "script_urls": "URL des scripts",
    "iframe_count": "Cadres intégrés (iframe)", "iframe_urls": "URL des cadres", "image_count": "Images", "mixed_content_count": "Sous-ressources HTTP dans HTTPS",
}


def inspect_http(response):
    headers = response["headers"]
    available = response["status"] is not None and not response["blocked"] and not response["error"]
    def header(name): return headers.get(name) if available else None
    obs = records("HTTP et redirections", [
        ("http_status", "Statut HTTP", response["status"], "Statut de la dernière réponse reçue."),
        ("http_final_url", "Dernière URL contactée", response["final_url"] if response["hops"] else None, "Dernière destination ayant répondu, même si un saut suivant est bloqué."),
        ("http_redirect_count", "Redirections suivies", max(0, len(response["hops"]) - 1) if response["hops"] else None, "Nombre de sauts effectivement contactés."),
        ("http_hops", "Parcours HTTP", response["hops"], "URL et statuts des réponses, dans l’ordre."),
        ("http_blocked", "Destination refusée", response["blocked"], "Destination non publique, jamais contactée."),
        ("http_error", "Erreur de parcours", response["error"], "Erreur réseau, boucle, schéma refusé ou plafond de redirections."),
        ("http_server", "Serveur déclaré", header("server"), "En-tête déclaratif, non vérifié."),
        ("http_powered_by", "Technologie déclarée", header("x-powered-by"), "Information déclarative, potentiellement masquée ou falsifiée."),
        ("http_content_type", "Type de contenu", header("content-type"), "Type MIME annoncé par le serveur."),
        ("http_content_length", "Taille annoncée", header("content-length"), "Content-Length déclaré ; différent de la taille de l’extrait lu.", "octets"),
        ("http_content_disposition", "Pièce jointe / téléchargement", header("content-disposition"), "Content-Disposition annoncé par le serveur."),
        ("http_body_bytes", "Extrait HTML lu", len(response["body"]) if available else None, "Lecture plafonnée à 256 Kio ; aucune sous-ressource téléchargée.", "octets"),
        ("http_body_truncated", "Extrait tronqué", response["body_truncated"] if available else None, "Les comptes HTML sont partiels si l’extrait est tronqué.", "bool"),
        ("http_body_skipped", "Motif sans lecture HTML", response["body_skipped"], "not_html : autre contenu ; compressed_body : compression refusée pour borner la mémoire."),
        ("http_https_downgrade", "Passage de HTTPS à HTTP", any(a["url"].startswith("https://") and b["url"].startswith("http://") for a, b in zip(response["hops"], response["hops"][1:])), "Comparaison des sauts effectivement reçus.", "bool"),
    ])
    security = ("strict-transport-security", "content-security-policy", "content-security-policy-report-only", "x-frame-options",
                "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy",
                "cross-origin-resource-policy", "cross-origin-embedder-policy", "access-control-allow-origin")
    obs += [observation("header_" + key, key, "En-têtes de sécurité", header(key) or ("Absent" if available else None),
                        "Valeur déclarée dans la réponse HTTP finale. Présence et validité de la politique sont distinctes.", source="HTTP") for key in security]
    cookies = response["cookies"]
    obs += records("Cookies", [
        ("cookie_count", "Cookies reçus", len(cookies) if available else None, "Cookies de la dernière réponse, plafonnés à 50."),
        ("cookie_attributes", "Attributs des cookies", cookies if available else None, "Noms et attributs uniquement ; les valeurs de session sont supprimées."),
        ("cookie_without_secure", "Cookies sans Secure", sum(not c["secure"] for c in cookies) if available else None, "Secure interdit l’envoi du cookie sur HTTP."),
        ("cookie_without_httponly", "Cookies sans HttpOnly", sum(not c["httponly"] for c in cookies) if available else None, "HttpOnly interdit la lecture du cookie par JavaScript."),
        ("cookie_without_samesite", "Cookies sans SameSite explicite", sum(not c["samesite"] for c in cookies) if available else None, "Les navigateurs peuvent appliquer un défaut lorsqu’absent."),
    ], source="HTTP")
    page = None
    if available and response["body_skipped"] is None:
        try:
            text = response["body"].decode(response.get("charset", "utf-8"), errors="replace")
        except LookupError:
            text = response["body"].decode("utf-8", errors="replace")
        try:
            parser = PageParser(response["final_url"])
            parser.feed(text)
            page = parser.result()
        except (ValueError, AssertionError):
            page = None
    obs += [observation("html_" + key, label, "Contenu HTML", page.get(key) if page else None,
                        "Observation dans l’extrait HTML statique (256 Kio maximum). JavaScript non exécuté ; liens non visités.", source="HTML statique")
            for key, label in HTML_LABELS.items()]
    return obs


async def inspect_network(hostname, port):
    def connection():
        start = time.monotonic()
        with netguard.open_public_socket(hostname, port, 3) as sock:
            return sock.getpeername()[0], round((time.monotonic() - start) * 1000, 2)
    try:
        ip, latency = await asyncio.to_thread(connection)
    except OSError:
        ip, latency = None, None
    if ip:
        rdap, geo = await asyncio.gather(public_json("https://rdap.org/ip/" + ip),
                                         public_json("https://free.freeipapi.com/api/v1/json/" + ip))
    else:
        rdap, geo = None, None
    rdap, geo = rdap or {}, geo or {}
    prefix = None
    try:
        networks = list(ipaddress.summarize_address_range(ipaddress.ip_address(rdap["startAddress"]), ipaddress.ip_address(rdap["endAddress"])))
        if len(networks) == 1: prefix = networks[0].prefixlen
    except (ValueError, KeyError, TypeError):
        pass
    obs = records("Réseau", [
        ("network_ip", "IP effectivement contactée", ip, "Adresse numérique validée avant connexion."),
        ("network_port", "Port sondé", port, "Même port que l’URL analysée."),
        ("network_name", "Nom du réseau", rdap.get("name"), "Nom public fourni par RDAP IP."),
        ("network_handle", "Identifiant du réseau", rdap.get("handle"), "Handle du registre régional."),
        ("network_start", "Début de plage IP", rdap.get("startAddress"), "Première adresse du bloc enregistré."),
        ("network_end", "Fin de plage IP", rdap.get("endAddress"), "Dernière adresse du bloc enregistré."),
        ("network_type", "Type d’allocation", rdap.get("type"), "Type déclaré par le registre régional."),
        ("network_country", "Pays d’enregistrement réseau", rdap.get("country"), "Pays déclaré au registre ; ce n’est pas la géolocalisation physique du serveur."),
    ], source="TCP / RDAP IP")
    obs += [observation("geo_" + key, label, "Géolocalisation et ASN", geo.get(key),
                        "Estimation du fournisseur pour l’IP contactée ; la localisation peut être celle d’un relais ou CDN.",
                        "bool" if key == "isProxy" else "", source="FreeIPAPI")
            for key, label in {"countryCode": "Code pays GeoIP", "countryName": "Pays estimé", "regionName": "Région estimée",
                               "cityName": "Ville estimée", "continent": "Continent", "latitude": "Latitude estimée",
                               "longitude": "Longitude estimée", "timeZones": "Fuseaux horaires du pays",
                               "asn": "Numéro de système autonome (ASN)", "asnOrganization": "Organisation ASN",
                               "isProxy": "Proxy signalé par le fournisseur"}.items()]
    return {"average_rtt": latency, "primary_prefix_len": prefix, "primary_country_code": geo.get("countryCode")}, obs


async def collect_target(url, follow_redirects=True):
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if not await netguard.host_is_public(host):
        return {}
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    domain = lexical.domain_parts(host, private=False)["registered_domain"]
    ip_literal = lexical.extract_url_features(url)["has_ip_in_url"]
    async def domain_data():
        return None if ip_literal else await public_json("https://rdap.org/domain/" + domain)
    async def tls_data():
        return await asyncio.to_thread(inspect_tls, host, port) if parsed.scheme == "https" else None
    jobs = await asyncio.gather(inspect_dns(host), domain_data(), tls_data(), inspect_network(host, port),
                                netguard.fetch_document(url, max_redirects=8 if follow_redirects else 0), return_exceptions=True)
    dns_data, dns_obs = jobs[0] if not isinstance(jobs[0], Exception) else ({}, [])
    domain_values, domain_obs = parse_rdap(jobs[1] if isinstance(jobs[1], dict) else None, domain)
    if ip_literal:
        for item in domain_obs:
            item.update(value=None, status="not_applicable", missing_suspected=True)
    tls = jobs[2] if isinstance(jobs[2], dict) else None
    network_values, network_obs = jobs[3] if not isinstance(jobs[3], Exception) else ({}, [])
    http = jobs[4] if isinstance(jobs[4], dict) else None
    def dns_value(kind):
        result = dns_data.get(kind, {})
        return result.get("values") if result.get("status") == "observed" else None
    a, aaaa, mx, ns = (dns_value(kind) for kind in ("A", "AAAA", "MX", "NS"))
    values = {"ttl_A": dns_data.get("A", {}).get("ttl"), "ttl_MX": dns_data.get("MX", {}).get("ttl"),
              "nb_A_records": len(a) if a is not None else None,
              "nb_ips": len(set(a + aaaa)) if a is not None and aaaa is not None else None,
              "has_AAAA": int(bool(aaaa)) if aaaa is not None else None, "has_MX": int(bool(mx)) if mx is not None else None,
              "dns_had_no_ips": int(not a and not aaaa) if a is not None and aaaa is not None else None,
              "nb_nameservers": len(ns) if ns is not None else None,
              "tls_cert_count": 1 if tls and tls["valid"] else None,
              "cert_valid_len_days": tls.get("validity_days") if tls else None,
              "is_alive": 1 if http and http["status"] is not None else None,
              **domain_values, **network_values}
    tls_obs = [observation("tls_" + key, label, "TLS / disponibilité", tls.get(key) if tls else None,
                           "Certificat validé avec SNI, nom d’hôte et chaîne de confiance système ; port de l’URL.",
                           "bool" if key == "valid" else "", status="not_applicable" if parsed.scheme != "https" else None, source="TLS")
               for key, label in {"valid": "Validation TLS réussie", "issuer": "Émetteur", "subject": "Sujet", "not_before": "Début de validité",
                                  "not_after": "Fin de validité", "days_remaining": "Jours avant expiration", "protocol": "Version TLS",
                                  "cipher": "Suite cryptographique", "cipher_bits": "Bits du chiffrement", "serial_number": "Numéro de série",
                                  "san": "Noms alternatifs du certificat", "certificate_sha256": "Empreinte SHA256", "peer_ip": "IP de la session TLS"}.items()]
    values["_availability"] = {key: value is not None for key, value in values.items()}
    values["_observations"] = dns_obs + domain_obs + tls_obs + network_obs + (inspect_http(http) if http else [])
    if tls: values["_tls"] = tls
    if http:
        values["_redirects"] = {key: http[key] for key in ("chain", "final_url", "blocked", "error")}
    return values
