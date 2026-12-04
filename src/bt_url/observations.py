"""Contrat des observations exposées, indépendant des entrées numériques du modèle."""

LEXICAL_LABELS = {
    "has_ip_in_url": "Hôte en adresse IP", "url_length": "Longueur de l’URL", "path_depth": "Profondeur du chemin",
    "param_count": "Nombre de paramètres", "entropy": "Entropie de l’URL", "uses_https": "Connexion HTTPS",
    "has_userinfo": "Identifiants dans l’autorité (@)", "is_punycode": "Domaine en punycode",
    "suspicious_keywords": "Mots-clés à examiner", "scheme": "Protocole", "hostname_ascii": "Hôte ASCII",
    "hostname_unicode": "Hôte Unicode", "registered_domain": "Domaine enregistrable (PSL)", "suffix": "Suffixe public",
    "subdomain": "Sous-domaine", "is_private_suffix": "Suffixe d’hébergement privé", "ip_version": "Version IP littérale",
    "port": "Port de destination", "non_standard_port": "Port inhabituel pour le protocole", "domain_length": "Longueur de l’hôte",
    "path_length": "Longueur du chemin", "query_length": "Longueur de la requête", "subdomain_count": "Niveaux de sous-domaines",
    "hostname_entropy": "Entropie de l’hôte", "path_entropy": "Entropie du chemin", "query_entropy": "Entropie des paramètres",
    "digit_count": "Nombre de chiffres", "hyphen_count": "Tirets dans l’hôte", "dot_count": "Points dans l’hôte",
    "percent_encoded_count": "Séquences encodées en pourcentage", "double_encoded": "Double encodage apparent",
    "has_non_ascii": "Caractères non ASCII", "has_backslash": "Barre oblique inversée", "decoded_url": "URL décodée (une passe)",
    "path": "Chemin", "query_parameter_names": "Noms des paramètres", "duplicate_parameter_names": "Paramètres répétés",
    "empty_parameter_count": "Paramètres vides", "redirect_parameter_names": "Paramètres de redirection possibles",
    "embedded_urls": "URL imbriquées", "file_extension": "Extension du fichier", "has_download_extension": "Extension exécutable",
    "is_shortened": "Raccourcisseur connu", "brand_in_subdomain": "Marques citées dans le sous-domaine",
}


def observation(name, label, group, value, description, unit="", *, status=None, source=None):
    status = status or ("unavailable" if value is None else "observed")
    return {"name": name, "label": label, "group": group, "value": value, "unit": unit,
            "description": description, "status": status, "missing_suspected": status != "observed",
            "source": source or group}


def lexical_observations(features):
    return [observation("url_full_entropy" if key == "entropy" else "url_" + key, label, "Structure de l’URL", features.get(key),
                        "Calcul local sur l’URL analysée ; un indice isolé ne démontre pas une menace.",
                        "bool" if isinstance(features.get(key), bool) else "", source="Analyse locale",
                        status="not_applicable" if key == "ip_version" and features.get(key) is None else None)
            for key, label in LEXICAL_LABELS.items()]
