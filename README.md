# bt-url

[![CI](https://github.com/Tiemtore-dev/bt-url/actions/workflows/ci.yml/badge.svg)](https://github.com/Tiemtore-dev/bt-url/actions/workflows/ci.yml)

**Un outil d’analyse et d’investigation d’URL, avec un verdict accompagné de ses éléments de preuve.**

bt-url croise les sources de Threat Intelligence avec la structure du lien, l’infrastructure de sa destination et le contenu HTML reçu. Il s’utilise en ligne de commande ou depuis une interface web en français, avec modes sombre et clair.

Le principe de décision est explicite : **une détection malveillante d’une source faisant autorité prime sur les autres résultats**. Une absence de détection ne garantit jamais qu’un site est sûr.

> **Statut du modèle ML : en cours d’entraînement.** Aucun modèle n’est livré ou activé par défaut. Le verdict actuel repose sur la Threat Intelligence et des heuristiques lexicales. Les observations DNS, TLS, HTTP et HTML sont exposées pour l’investigation ; elles ne constituent pas automatiquement des preuves de phishing.

![Interface de bt-url en mode sombre](docs/previews/dark.png)

[Voir le mode clair](docs/previews/light.png) · [Rapport d’analyse du projet](docs/REPORT.md) · [Sources et décisions techniques](docs/DECISIONS.md)

## Fonctionnalités

- Jusqu’à **206 entrées descriptives** : URL, comparaison des domaines connus, DNS, domaine, TLS, réseau, géolocalisation, HTTP, en-têtes, cookies et HTML statique.
- Six intégrations TI : VirusTotal, Google Safe Browsing, URLhaus, ThreatFox, PhishTank et AlienVault OTX, activées selon les clés configurées.
- Verdict explicable, détail par source, chaîne de redirections et signalement des collectes partielles.
- Explorateur des caractéristiques : recherche par nom ou valeur, sélection d’une catégorie et filtre des valeurs effectivement obtenues.
- Thèmes **sombre, clair et système**, préférence mémorisée, interface responsive et navigation au clavier.
- API JSON, traitement d’un lot en CLI, copie et téléchargement du rapport.
- Protection contre les accès aux réseaux privés, quotas, cache et regroupement des analyses simultanées identiques.

Le total de 206 inclut les 25 mesures historiques prévues pour le futur modèle. Certaines recouvrent des mesures de l’explorateur avec leur convention d’entraînement ; ce total n’est pas un nombre de signaux de risque indépendants. Le nombre de valeurs réellement obtenues varie selon la cible.

## Démarrage rapide

### Prérequis

- Python **3.10 ou supérieur** ; vérification locale réalisée avec Python 3.12.
- **Rust/Cargo 1.85+ et les outils de compilation de la plateforme** pour installer depuis les sources (toolchain locale vérifiée : 1.91.1). Voir [l'installation officielle de Rust](https://www.rust-lang.org/tools/install). Un wheel natif déjà construit ne nécessite pas de compilateur à l'exécution.
- Un accès réseau pour la collecte et les fournisseurs tiers.
- Des clés TI uniquement pour les sources que vous souhaitez activer. Sans clé, l’extraction reste disponible.

```bash
git clone https://github.com/Tiemtore-dev/bt-url.git
cd bt-url
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[api]"
cp .env.example .env
```

Sous Windows, activer l’environnement avec `.venv\Scripts\activate`.

### Ouvrir l’interface web

```bash
uvicorn bt_url.api.app:app_factory --factory --host 127.0.0.1 --port 8000
```

Ouvrir **[http://127.0.0.1:8000](http://127.0.0.1:8000)**, saisir une URL puis lancer l’analyse. Un nom sans protocole reçoit le préfixe `https://`.

### Utiliser la ligne de commande

```bash
bt-url https://example.com/                  # résumé lisible
bt-url https://example.com/ --json           # rapport JSON complet
bt-url --file urls.txt --json               # une URL par ligne
bt-url --help
```

| Code de sortie | Verdict |
| --- | --- |
| `0` | `CLEAN` |
| `1` | `SUSPICIOUS` |
| `2` | `HIGH_RISK` ou `CONFIRMED_MALICIOUS` |
| `3` | `UNKNOWN` |

Pour un lot, le code le plus élevé est retourné. `UNKNOWN` est normal si aucune source TI ne répond, sans modèle et sans indices lexicaux suffisamment forts.

## Caractéristiques extraites

| Catégorie | Contenu |
| --- | --- |
| **Structure de l’URL** | Hôte ASCII et Unicode, domaine enregistrable et suffixe public via PSL, suffixe d’hébergement privé, IPv4/IPv6, port, longueurs, entropies, sous-domaines, chiffres, tirets et points ; paramètres vides/répétés, destinations imbriquées, encodage, extension de fichier, base64 et ressemblance à des marques. |
| **DNS** | Valeurs A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, DNSKEY, DS et DMARC, avec TTL, nom interrogé et état de chaque requête ; texte SPF publié. |
| **Domaine / RDAP** | Identifiant du registre, registrar, dates de création/expiration/modification, âge, durée restante, statuts, noms des serveurs DNS et déclaration de délégation DNSSEC. |
| **TLS** | Validation du certificat, émetteur, sujet, dates et durée, version TLS, suite cryptographique, taille du chiffrement, série, SAN, empreinte SHA256 et IP de la session. |
| **Réseau** | Adresse effectivement contactée, port, latence TCP, identifiant et plage RDAP du réseau, préfixe CIDR lorsqu’il est mesurable. |
| **Géolocalisation et ASN** | Pays, région, ville et coordonnées estimés, continent, ASN, organisation et indication de proxy, selon les données de FreeIPAPI. |
| **HTTP et redirections** | Statuts des réponses, parcours, dernière destination ayant répondu, refus/erreurs/boucles/plafond, passage HTTPS vers HTTP, serveur et technologie déclarés, type de contenu, taille annoncée, téléchargement et troncature de l’extrait. |
| **En-têtes de sécurité** | HSTS, CSP et report-only, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, COEP, CORP et Access-Control-Allow-Origin. |
| **Cookies** | Noms et attributs Secure, HttpOnly et SameSite ; compte des attributs absents. **Les valeurs des cookies ne sont pas conservées.** |
| **HTML statique** | Titre, langue, description, générateur, robots, canonique, base et meta refresh ; formulaires, destinations externes ou HTTP, champs de mot de passe/masqués ; liens, scripts, iframes, images et contenu mixte. |

Chaque entrée expose son nom, son libellé, sa valeur, sa catégorie, son unité, sa provenance, son explication et son état :

| État | Signification |
| --- | --- |
| `observed` | Mesure obtenue ; zéro, `false` et liste vide sont des résultats possibles. |
| `unavailable` | Valeur non obtenue ou non communiquée par le fournisseur. |
| `not_applicable` | Mesure sans objet dans ce contexte, par exemple TLS pour une URL HTTP. |

Les dates RDAP, les politiques publiées, les en-têtes et les technologies déclarées sont des observations. Leur présence ne démontre ni la sûreté ni la compromission d’un site.

## Verdict et règles de décision

| Priorité | Règle |
| --- | --- |
| **1. TI faisant autorité** | Un résultat `MALICIOUS` autoritaire impose `CONFIRMED_MALICIOUS` : score `0,95`, ou `1,0` si au moins deux sources le confirment. Ni les réponses `CLEAN` ni un éventuel modèle bénin ne l’abaissent. |
| **2. Autres détections TI** | Une détection malveillante non autoritaire impose au minimum `HIGH_RISK`. Un signal `SUSPICIOUS` impose au minimum `SUSPICIOUS`. |
| **3. Indices complémentaires** | Heuristiques lexicales et, s’il est explicitement configuré, modèle ML sont combinés. Sans confirmation TI, le score reste plafonné à `0,89`. Les heuristiques seules sont plafonnées à `0,5`. |
| **4. Absence de détection** | Un résultat `CLEAN` d’une source ne diminue pas les autres signaux. Sans donnée de réputation ou de modèle exploitable et sans heuristiques suffisantes, le verdict reste `UNKNOWN`. |

Seuils : `0,35` pour `SUSPICIOUS`, `0,60` pour `HIGH_RISK`, `0,90` pour le niveau malveillant. Le score est un indicateur de décision ; ce n’est pas une probabilité de menace validée sur un corpus.

## Configuration

Les paramètres sont lus dans l’environnement, dans le `.env` du répertoire courant ou dans `~/.bt-url.env`. Les variables d’environnement déjà définies restent prioritaires. Ne jamais versionner les clés API.

### Comparaison avec les domaines connus

Le moteur est le **crate Rust `domain_matcher` importé de l'analyseur de mails**,
visible dans [`rust/domain_matcher`](rust/domain_matcher). Ses modules de
typosquatting, comparaison visuelle Unicode, distances Levenshtein/Jaro-Winkler,
PSL et bindings PyO3 sont conservés. `pip install` compile automatiquement
l'extension native `bt_url.domain_matcher`. Python prépare les entrées et
présente les preuves calculées par Rust ; il n'y a pas de repli algorithmique Python.

Chaque analyse compare localement le nom d'hôte à **5 114 domaines de référence** :
les 5 111 références actives de l'analyseur de mails `Phishing` et trois anciennes
références de bt-url conservées. Le catalogue et la table Unicode sont embarqués ;
ce contrôle fonctionne sans clé API, sans modèle et sans connexion au domaine.

Les règles détectent les fautes de frappe, inversions, répétitions, tirets,
substitutions de voyelles ou d'un bit, associations comme `secure-paypal.com`,
`google-login.com` et `login-google.com`,
points omis, suffixes différents, marques placées dans un sous-domaine tiers et
homographes Unicode/punycode (par exemple `xn--pypal-4ve.com`). Les vrais domaines
du catalogue, y compris leurs variantes régionales et leurs sous-domaines, sont
reconnus collectivement. Une plateforme d'hébergement ne couvre pas ses locataires.

Le champ JSON `domain_comparison` expose `comparison_engine: "Rust domain_matcher"`, le domaine comparé, le nombre de références,
`known_domain`, `detected` et au plus cinq `matches`. Chaque correspondance nomme
le domaine officiel, les techniques détectées, la distance lorsqu'elle s'applique
et les caractères ressemblants le cas échéant. `match_count` et `truncated`
signalent les autres résultats. Le champ historique `typosquatting` est conservé.
Pour un raccourcisseur résolu, la comparaison porte sur l'hôte final indiqué dans
`domain_comparison.hostname`. L'interface, la CLI et l'export JSON présentent ces preuves.

Une référence reconnue n'est pas une garantie d'innocuité. Une ressemblance reste
une heuristique, plafonnée avec les autres indices ; `comparison_strength` sert
au classement et n'est pas une probabilité de phishing. Le catalogue large peut
signaler des ressemblances fortuites, notamment avec les noms courts ; il n'est
pas une liste blanche et ses entrées n'ont pas toutes été revérifiées. Aucun
réentraînement du modèle n'est nécessaire pour ce contrôle indépendant.

Le catalogue se trouve dans `src/bt_url/data/brand_domains.json` (tableau JSON de
domaines ASCII canoniques, sans doublons). Pour le mettre à jour, modifier ce
snapshot, actualiser sa provenance et son empreinte dans `domain-sources.json`,
puis relancer les tests, reconstruire et redémarrer l'application. Les exemples
entreprise et les catalogues en réserve de `Phishing` ne sont pas importés.
Les sources, décisions et vérifications figurent dans
[la note d'intégration du moteur Rust](docs/RUST-DOMAIN-ENGINE.md).

### Sources de Threat Intelligence

| Source | Variable | Quand la source fait autorité |
| --- | --- | --- |
| VirusTotal | `VIRUSTOTAL_API_KEY` | Au moins `VT_MIN_ENGINES` moteurs malveillants, soit 3 par défaut. |
| Google Safe Browsing | `GOOGLE_SAFEBROWSING_API_KEY` | Correspondance avec une menace. |
| URLhaus | `ABUSECH_API_KEY` | URL listée avec des informations de menace. |
| ThreatFox | `ABUSECH_API_KEY` | IOC exact et confiance d’au moins 50. |
| PhishTank | `PHISHTANK_API_KEY` | Phishing vérifié et toujours valide. |
| AlienVault OTX | `OTX_API_KEY` | Source indicative, jamais autoritaire. Les domaines en liste blanche OTX sont traités séparément. |

**Sans clé, aucune source TI n’est interrogée.** La collecte DNS, RDAP, TLS, HTTP et GeoIP reste utilisable, mais elle ne remplace pas une réputation de menace.

### Collecte et protection des quotas

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `BT_URL_COLLECT` | `true` | Active la collecte enrichie. Les indices lexicaux restent disponibles si elle est désactivée. |
| `BT_URL_RATE_PER_MIN` | `3` | Analyses par minute et par adresse cliente. |
| `BT_URL_RATE_PER_HOUR` | `20` | Analyses par heure et par adresse cliente. |
| `BT_URL_GLOBAL_PER_MIN` | `4` | Plafond global d’analyses pour limiter la consommation des fournisseurs. |
| `BT_URL_DAILY_BUDGET` | `300` | Budget quotidien d’analyses, réinitialisé à minuit UTC. |
| `BT_URL_CACHE_TTL` | `3600` | Durée du cache en secondes. |
| `BT_URL_CACHE_TTL_DEGRADED` | `60` | Cache court des résultats indéterminés ou avec erreur TI. |
| `BT_URL_MAX_CONCURRENT` | `4` | Nombre maximal d’analyses simultanées. |
| `BT_URL_ANALYSIS_TIMEOUT` | `75` | Délai de réponse maximal de l’API, en secondes. |
| `BT_URL_TRUST_PROXY` | `false` | Utilise l’IP transmise par un reverse proxy de confiance. |

Une réponse en cache ne consomme pas de quota. Les requêtes simultanées pour la même URL partagent la même analyse. **Un seul worker uvicorn est nécessaire**, car le cache et les compteurs sont en mémoire. Les limites portent sur les analyses ; une source peut effectuer plusieurs requêtes et applique aussi sa propre limite locale.

`BT_URL_COLLECT=false` coupe la collecte enrichie. Le suivi des redirections et la sonde TLS de synthèse conservent leur fonctionnement indépendant prévu par l’analyseur.

## API HTTP

```bash
curl -X POST http://127.0.0.1:8000/api/analyze \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com/"}'
```

| Méthode et route | Réponse |
| --- | --- |
| `GET /` | Interface web. |
| `POST /api/analyze` | Rapport pour une URL HTTP(S), 2 048 caractères maximum. |
| `GET /api/status` | Sources configurées, état du modèle, limites et quota quotidien ; aucun secret. |
| `GET /api/openapi.json` | Schéma OpenAPI de l’API. |
| `GET /health` | Sonde de disponibilité du service. |

Le rapport contient `meta`, `target`, `risk`, `sources`, `url_features`, `domain_comparison`, `typosquatting`, `collected`, `observations`, `ml`, ainsi que `ssl` et `redirects` lorsque ces mesures sont effectuées. L’API ajoute les informations `cache`. `observations` fournit la liste unifiée pour les interfaces et exports ; `collected.features` conserve les mesures collectées et les noms historiques.

Les erreurs utilisent l’enveloppe `{"error":{"code":"…","message":"…"}}` : `422` pour une requête invalide, `429` pour une limite atteinte, `503` pour un service occupé et `504` pour un délai dépassé. Les réponses `429` et `503` incluent `Retry-After`.

## Déploiement Docker sur un VPS

Prérequis : Docker avec Compose, un domaine pointant vers le VPS et les ports 80/443 accessibles.

```bash
cp .env.example .env
# Renseigner DOMAIN et, si souhaité, les clés TI dans .env.
./deploy.sh
```

Le script construit l’image depuis les sources et démarre l’application avec Caddy. Caddy gère le HTTPS automatiquement. Le conteneur applicatif n’expose aucun port public : seul le reverse proxy est accessible.

```bash
docker compose ps
docker compose logs -f app
```

Pour un essai local via Compose, définir `DOMAIN=http://localhost` et `HTTP_PORT=8080` dans `.env`.

L’image utilise un utilisateur non root. Compose applique un système de fichiers en lecture seule, un répertoire temporaire en mémoire, des capacités réduites et des limites de ressources. Les clés API sont injectées à l’exécution, jamais intégrées à l’image. Activer `BT_URL_TRUST_PROXY` uniquement derrière un proxy de confiance ; la configuration Compose fournie le fait pour Caddy.

## Sécurité et périmètre de collecte

- **Accès réseau** : les adresses privées, loopback, link-local, réservées et multicast sont refusées. Les redirections sont revalidées. Le résolveur HTTP contrôle les adresses à la connexion ; les sondes TCP/TLS connectent une adresse numérique déjà vérifiée, tout en conservant le nom pour SNI.
- **Contenu tiers** : aucun JavaScript cible n’est exécuté et aucun lien, formulaire ou sous-ressource n’est visité. L’interface insère les données comme texte et conserve une CSP stricte, sans script ni style en ligne.
- **Ressources** : l’extrait HTML est limité à 256 Kio. Les corps compressés malgré `Accept-Encoding: identity` ne sont pas décompressés. Les délais, quotas et tailles de listes sont bornés.
- **Données sensibles** : les valeurs de cookies sont supprimées ; la préférence de thème est la seule donnée persistée dans le navigateur. Le serveur conserve les rapports dans son cache en mémoire.

L’URL saisie peut être transmise aux fournisseurs TI configurés et le site cible est contacté. **Éviter les liens contenant des mots de passe, jetons d’accès ou données personnelles.** RDAP et FreeIPAPI sont aussi sollicités pour les informations publiques du domaine et de l’IP.

## Développement et vérifications

### Tests Python

```bash
pip install -e ".[dev]"
python -m pytest
```

État vérifié avec le moteur Rust : **241 tests Python et 36 tests Rust réussis**,
dont les variantes Google, homographes, appels natifs, API et CLI. Les tests HTTP
ouvrent seulement des sockets locales. Deux tests du modèle réel sont exclus
par défaut, car aucun modèle n’est livré.

```bash
cargo test --locked --manifest-path rust/domain_matcher/Cargo.toml
cargo fmt --manifest-path rust/domain_matcher/Cargo.toml --check
cargo clippy --locked --manifest-path rust/domain_matcher/Cargo.toml -- -D warnings
```

### Vérification navigateur

Le contrôle d’interface utilise Playwright et axe-core dans un dossier séparé des dépendances de production. Démarrer d’abord le serveur local.

```bash
npm install --prefix /tmp/bt-url-qa playwright axe-core
/tmp/bt-url-qa/node_modules/.bin/playwright install chromium
NODE_PATH=/tmp/bt-url-qa/node_modules node scripts/verify-ui.cjs \
  http://127.0.0.1:8000 /tmp/bt-url-ui-results
```

La variable `BT_URL_QA_CHROME` permet d’utiliser un exécutable Chromium existant. Le script vérifie les thèmes à 320/375/768/1280 px, l’accessibilité automatique, les filtres, la persistance du thème, l’export et les états d’erreur. Il analyse réellement `example.com`, puis réutilise le cache ; ses scénarios de contenu hostile et de quota utilisent des réponses synthétiques identifiées dans le script.

Les résultats, la couverture de lecture et les limites de vérification figurent dans [le rapport technique](docs/REPORT.md), [le registre initial](docs/COVERAGE.md) et [les preuves de vérification](docs/verification.json).

## Modèle ML expérimental

Le code d’intégration d’un classifieur LightGBM est conservé, mais **aucun modèle n’est téléchargé ou activé par défaut**. Les essais antérieurs ont révélé des biais, notamment sur `www.` ; l’ajout de caractéristiques ne constitue pas un réentraînement ou une validation de ce modèle.

Pour tester volontairement un modèle de confiance :

```bash
pip install -e ".[ml]"
```

Configurer `BT_URL_ML_ENABLED=true`, `BT_URL_MODEL_PATH`, `BT_URL_MODEL_META` et `BT_URL_MODEL_SHA256`. Un téléchargement peut être configuré avec `BT_URL_MODEL_URL` en HTTPS. Le SHA256 attendu est vérifié **avant** tout chargement `joblib`, car ce format peut exécuter du code. Ne charger que des modèles dont la provenance et l’empreinte ont été vérifiées.

Les 25 noms d’entrée historiques et leurs conventions lexicales sont conservés. Les nouvelles observations de l’explorateur ne deviennent pas automatiquement les variables d’un modèle validé.

## Limites connues

- Un verdict `CLEAN` ou un faible score ne garantit pas l’innocuité d’une URL, notamment pour une attaque récente. Les heuristiques n’ont pas fait l’objet d’une mesure de précision sur un corpus labellisé dans cette évolution.
- L’analyse porte sur le HTML statique reçu, sans rendu JavaScript. Les comptes sont partiels si l’extrait est tronqué. Les listes sont limitées à 50 réponses par requête DNS, 50 cookies, 100 SAN, 30 formulaires/scripts/iframes détaillés et 50 domaines externes.
- Les politiques SPF/DMARC et la publication DNSSEC sont observées, sans évaluation complète ni validation cryptographique de la chaîne DNSSEC. La présence d’un en-tête n’atteste pas de sa bonne configuration.
- La géolocalisation et l’ASN dépendent du fournisseur et de ses quotas. Une IP peut être celle d’un CDN ou d’un relais ; le pays d’enregistrement RDAP est distinct de la localisation GeoIP.
- Un registre RDAP indisponible laisse des champs manquants ; il n’y a pas de fallback vers une commande `whois`. La PSL est le snapshot embarqué de tldextract, mis à jour avec la dépendance. La comparaison des domaines dépend du catalogue embarqué et de la version Unicode de l'interpréteur ; elle ne constitue pas une implémentation complète d'UTS #39/bidiSkeleton.
- Les dépendances historiques sont définies par plages de versions, sans verrou global. La CI prévoit Python 3.10/3.11/3.12 ; la dernière vérification locale a été effectuée sur 3.12. Docker, Safari, Firefox, les fournisseurs TI réels et le modèle réel n’ont pas tous été exécutés dans cet environnement ; le rapport détaille ces limites.

## Origine et licence

bt-url est extrait de la partie URL de [bt-knife](https://github.com/Tiemtore-dev/bt-knife).
Il intègre désormais le moteur Rust `domain_matcher` du projet `Phishing`, avec
son catalogue de domaines et les données Unicode sous leur licence conservée.
La provenance et les ajustements sont décrits dans
[RUST-DOMAIN-ENGINE.md](docs/RUST-DOMAIN-ENGINE.md).

Distribué sous [licence MIT](LICENSE).
