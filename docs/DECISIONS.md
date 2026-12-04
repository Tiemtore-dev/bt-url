# Enrichissement et interface — 4 décembre 2026

Référence initiale : `9a25a270de0f7922f21286c6763bcc32625e96c3`.

## Résultats attendus

1. Exposer les caractéristiques lexicales, DNS, domaine, TLS, réseau, HTTP et HTML, avec provenance, unités et disponibilité ; conserver les 25 entrées du futur modèle et la priorité des sources TI. Les données absentes ne doivent pas être inventées.
2. Offrir une interface sobre, responsive, sombre et claire, avec préférence persistante, recherche des caractéristiques et export JSON. Vérifier les deux thèmes au clavier et dans Chromium.
3. Vérifier la collecte partielle, les cibles privées, les redirections, les ressources bornées et l'affichage de contenus non fiables ; consigner les constats et corrections.

## Sources officielles consultées avant implémentation

Environnement de vérification : CPython 3.12.9 ; compatibilité syntaxique visée Python 3.10+ (matrice existante). Résolution locale : aiohttp 3.14.5, dnspython 2.9.2, FastAPI 0.165.1, tldextract 5.4.0. Le dépôt ne verrouillait pas ses dépendances.

| Question | Source et section | Décision |
| --- | --- | --- |
| Analyse des composants, décodage et paramètres | [Python urllib.parse](https://docs.python.org/3.12/library/urllib.parse.html), URL Parsing / Parsing security / parse_qsl | Valider séparément les URL ; compter les paramètres vides et répétés ; borner le décodage ; ne jamais visiter les URL trouvées dans le HTML. |
| Sous-domaines et suffixes multiples | [tldextract 5.4.0](https://github.com/john-kurkowski/tldextract/blob/5.4.0/tldextract/tldextract.py), TLDExtract ; [guide officiel](https://github.com/john-kurkowski/tldextract#how-to-disable-http-suffix-list-fetching-for-production) | Utiliser le snapshot PSL embarqué, cache désactivé, aucune récupération réseau ; traiter les suffixes privés pour les comparaisons de sites, la PSL ICANN pour RDAP. Licence BSD-3-Clause, dépendance Python déjà compatible avec requests. |
| TLS et adresse de connexion | [Python ssl](https://docs.python.org/3.12/library/ssl.html), getpeercert / cipher / create_default_context | Connecter une IP publique vérifiée et conserver le hostname pour SNI et validation ; respecter le port de l'URL ; SHA256 du certificat DER. |
| Collecte HTTP bornée | [aiohttp 3.14.5](https://docs.aiohttp.org/en/stable/client_reference.html), ClientSession / auto_decompress / ClientTimeout / content | Revalider les sauts, utiliser PublicOnlyResolver ; refuser les corps compressés, limiter les octets lus et le temps total ; ne pas conserver les valeurs des cookies. |
| DNS et erreurs | [dnspython 2.9.2](https://dnspython.readthedocs.io/en/stable/resolver-class.html), Resolver.resolve / Answer | Distinguer NoAnswer, NXDOMAIN et timeout ; conserver les valeurs et TTL, plafonner les réponses ; ne pas présenter la publication de DNSKEY comme une validation DNSSEC. |
| Enregistrement du domaine et réseau | [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083.html), sections 4 et 5 | Extraire événements, statuts, nameservers, registrar et plages IP ; dates UTC ; aucune donnée personnelle de titulaire demandée ou publiée. |
| Analyse HTML | [Python HTMLParser](https://docs.python.org/3.12/library/html.parser.html), handlers | Parser un extrait borné sans exécuter JavaScript et sans charger les sous-ressources ; indiquer les comptes partiels lorsque tronqué. |
| Thèmes et stockage | [MDN color-scheme](https://developer.mozilla.org/en-US/docs/Web/CSS/color-scheme), [localStorage](https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage), Exceptions | CSS par variables existantes, thème système initial, choix clair/sombre manuel ; try/catch pour stockage refusé ; script externe précoce pour conserver la CSP. |
| Résolution DNS asynchrone et lecture incrémentale | [dnspython asyncresolver 2.9.2](https://dnspython.readthedocs.io/en/stable/async-resolver-class.html), [aiohttp Streaming API](https://docs.aiohttp.org/en/stable/streams.html), iter_chunked | Attendre les I/O DNS indépendantes ; limiter les morceaux HTTP et le cumul des octets avant parsing. |
| Géolocalisation et ASN | [FreeIPAPI, Get IP Info](https://freeipapi.com/docs/api-reference/get-ip-info), Free API / Response | Utiliser l’endpoint gratuit `/api/v1/json/{ip}` documenté, aucun jeton ; conserver la provenance et distinguer estimation GeoIP et pays RDAP. |

Les caractéristiques supplémentaires sont des observations explicables. Elles ne deviennent pas automatiquement des preuves de phishing : les sites légitimes utilisent aussi des CDN, des formulaires et des certificats courts.
