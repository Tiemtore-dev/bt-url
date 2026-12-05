"""Orchestrateur d'analyse d'URL."""

import asyncio
import time
from datetime import datetime, timezone
from typing import Optional

from bt_url import __version__, lexical, netguard
from bt_url.config import Settings, get_settings
from bt_url.domain_matching import compare_domain
from bt_url.ml.catalog import describe_features
from bt_url.models import VERDICT_SEVERITY, MLResult, SourceResult
from bt_url.observations import lexical_observations, observation
from bt_url.scoring import assess_risk, structural_score
from bt_url.sources import get_enabled_sources
from bt_url.sources.base import BaseSource


def check_ssl(hostname: str, timeout: float = 5, port: int = 443) -> dict:
    """Certificat TLS du serveur (vérification standard de la chaîne)."""
    from bt_url.inspection import inspect_tls

    return inspect_tls(hostname, port, timeout)


def merge_source_results(batches: list[list[SourceResult]]) -> list[SourceResult]:
    """Une entrée par source : on garde le verdict le plus grave (original vs URL déroulée)."""
    best: dict[str, SourceResult] = {}
    for batch in batches:
        for r in batch:
            cur = best.get(r.source_name)
            if cur is None or VERDICT_SEVERITY.get(r.verdict, 0) > VERDICT_SEVERITY.get(cur.verdict, 0):
                best[r.source_name] = r
    return list(best.values())


class URLAnalyzer:
    def __init__(self, settings: Optional[Settings] = None,
                 sources: Optional[list[BaseSource]] = None, ml_loader=None):
        self.settings = settings or get_settings()
        self.sources = sources if sources is not None else get_enabled_sources(self.settings)
        self._ml = ml_loader
        self._ml_ready = ml_loader is not None

    def _get_ml(self):
        if not self._ml_ready:
            from bt_url.ml.model import build_engine

            self._ml = build_engine(self.settings)
            self._ml_ready = True
        return self._ml

    async def _query_sources(self, url: str) -> list[SourceResult]:
        outs = await asyncio.gather(*(s.check_url(url) for s in self.sources), return_exceptions=True)
        results = []
        for source, out in zip(self.sources, outs):
            if isinstance(out, Exception):
                results.append(SourceResult(source.name, verdict="ERROR", error="Erreur interne de la source."))
            elif out.verdict != "NOT_SUPPORTED":
                results.append(out)
        return results

    @staticmethod
    def _collect(url: str, follow_redirects: bool = True) -> dict:
        """Données de la cible : DNS, TLS, RDAP/WHOIS, réseau/GeoIP, forme de l'URL (I/O bloquantes)."""
        from bt_url.ml.features import collect_all_features

        return collect_all_features(url) if follow_redirects else collect_all_features(url, follow_redirects=False)

    def _predict_ml(self, analyzed: str, collected: dict) -> Optional[MLResult]:
        loader = self._get_ml()
        if loader is None:
            return None
        model_url = lexical.strip_www(analyzed)
        # Le modèle voit l'URL sans « www. » ; si elle diffère, on recollecte pour cette forme.
        features = collected if model_url == analyzed and collected else self._collect(model_url)
        return loader.predict(features) if features else None

    async def analyze(self, url: str, use_ml: bool = True, follow_redirects: bool = True) -> dict:
        started = time.time()
        original = lexical.normalize_url(url)
        if len(original) > 2048 or not lexical.is_valid_url(original):
            raise ValueError(f"URL invalide (http/https attendu) : {url!r}")

        hostname = lexical.get_hostname(original)
        public = await netguard.host_is_public(hostname)
        result: dict = {
            "meta": {"tool": "bt-url", "version": __version__,
                     "scan_date": datetime.now(timezone.utc).isoformat()},
            "target": {"url": original, "hostname": hostname, "public": public},
        }
        notes: list[str] = []
        analyzed = original
        if not public:
            notes.append("Hôte non public ou non résolvable : aucune connexion sortante "
                         "(ML, TLS, redirections désactivés)")

        # Raccourcisseur : on interroge la TI sur l'URL d'origine ET l'URL finale
        urls_to_check = [original]
        if public and follow_redirects and lexical.is_shortened_url(original):
            resolved = await netguard.follow_redirects(original)
            final = resolved["final_url"]
            result["url_shortener"] = {"chain": resolved["chain"], "final_url": final,
                                       "blocked": resolved["blocked"]}
            if final != original and not resolved["blocked"] and lexical.is_valid_url(final) and await netguard.host_is_public(lexical.get_hostname(final)):
                urls_to_check.append(final)
                analyzed = final

        analyzed_host = lexical.get_hostname(analyzed)
        features = lexical.extract_url_features(analyzed)
        comparison = compare_domain(analyzed_host)
        typo = comparison["matches"]
        b64 = lexical.extract_base64_payloads(analyzed)
        embedded_urls = sum(1 for p in b64 if p["decoded"].lower().startswith(("http://", "https://")))
        result["url_features"] = features
        result["typosquatting"] = {"detected": bool(typo), "matches": typo[:5]}
        result["domain_comparison"] = comparison
        result["embedded_base64"] = b64

        # TI en parallèle ; collecte des données de la cible dans un thread (I/O bloquantes)
        loop = asyncio.get_running_loop()
        target_public = public and await netguard.host_is_public(analyzed_host)
        collect_task = (loop.run_in_executor(None, self._collect, analyzed, follow_redirects)
                        if self.settings.collect_details and target_public else None)

        batches = await asyncio.gather(*(self._query_sources(u) for u in urls_to_check))
        sources = merge_source_results(list(batches))
        result["sources"] = [
            {"name": s.source_name, "verdict": s.verdict, "authoritative": s.authoritative,
             "detections": s.detections, "response_time_ms": s.response_time_ms, "error": s.error,
             "score": s.score, "details": s.raw}
            for s in sources
        ]

        collected: dict = {}
        if collect_task is not None:
            try:
                collected = await collect_task
            except Exception:
                notes.append("Collecte des données en échec ; les autres résultats restent disponibles.")
        result["collected"] = (
            {"available": True, "url": analyzed, "host": analyzed_host,
             "features": describe_features(collected)} if collected else
            {"available": False, "reason": ("disabled" if not self.settings.collect_details
                                            else "non_public" if not target_public else "failed")})
        result["observations"] = lexical_observations(features) + (result["collected"].get("features") or []) + [
            observation("typosquatting_matches", "Domaines proches d’une marque", "Comparaison des domaines", typo[:5], "Comparaison locale au catalogue : orthographe, variantes et caractères ressemblants ; ce n’est pas une preuve de menace.", source="Catalogue de domaines connus"),
            observation("domain_comparison_known", "Domaine de référence reconnu", "Comparaison des domaines", comparison["known_domain"] or "Aucun", "Domaine exact ou sous-domaine réel d’une référence ; aucune garantie d’innocuité.", source="Catalogue de domaines connus"),
            observation("domain_comparison_count", "Domaines de référence comparés", "Comparaison des domaines", comparison["reference_count"], "Références embarquées, issues du catalogue de l’analyseur de mails et des références historiques de bt-url.", source="Catalogue de domaines connus"),
            observation("base64_payloads", "Contenus base64 décodés", "Structure de l’URL", b64, "Décodage local uniquement ; les destinations ne sont pas visitées.")]
        result["meta"]["observation_count"] = len(result["observations"])
        result["meta"]["observed_count"] = sum(f["status"] == "observed" for f in result["observations"])

        ml: Optional[MLResult] = None
        ml_attempted = bool(use_ml and self.settings.ml_enabled and target_public)
        if ml_attempted:
            try:
                ml = await loop.run_in_executor(None, self._predict_ml, analyzed, collected)
            except Exception:
                notes.append("Modèle ML indisponible pour cette analyse.")
        if ml:
            result["ml"] = {"enabled": True, "score": ml.score, "label": ml.label,
                            "confidence": ml.confidence, "threshold": ml.threshold,
                            "input_url": lexical.strip_www(analyzed)}
        elif not self.settings.ml_enabled:
            result["ml"] = {"enabled": False, "status": "training"}
        else:
            result["ml"] = {"enabled": ml_attempted, "available": False}
        if target_public and analyzed.startswith("https://"):
            if collected.get("_tls") is not None:
                result["ssl"] = collected["_tls"]
            else:
                from urllib.parse import urlsplit
                port = urlsplit(analyzed).port or 443
                result["ssl"] = await loop.run_in_executor(None, check_ssl, analyzed_host) if port == 443 else await loop.run_in_executor(None, check_ssl, analyzed_host, 5, port)
        if follow_redirects and target_public:
            result["redirects"] = collected.get("_redirects") or await netguard.follow_redirects(analyzed)

        heuristic, heuristic_reasons = structural_score(features, typo, embedded_urls)
        result["risk"] = assess_risk(sources, ml, heuristic, heuristic_reasons)
        if notes:
            result["notes"] = notes
        result["meta"]["scan_duration_ms"] = int((time.time() - started) * 1000)
        return result
