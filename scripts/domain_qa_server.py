"""Serveur de test UI : moteur réel, cibles synthétiques, aucun accès réseau cible.

Usage : python scripts/domain_qa_server.py
Ne pas utiliser ce serveur pour analyser des URL réelles.
"""

import uvicorn

from bt_url import netguard
from bt_url.analyzer import URLAnalyzer
from bt_url.api.app import create_app
from bt_url.api.settings import ApiSettings
from bt_url.config import Settings


async def nonpublic(host):
    return False


if __name__ == "__main__":
    netguard.host_is_public = nonpublic
    analyzer = URLAnalyzer(Settings(collect_details=False, ml_enabled=False), sources=[])
    app = create_app(analyzer, ApiSettings(rate_per_ip_minute=1000, rate_per_ip_hour=1000,
        rate_global_minute=1000, daily_budget=2000), preload_ml=False)
    uvicorn.run(app, host="127.0.0.1", port=8788, log_level="warning")
