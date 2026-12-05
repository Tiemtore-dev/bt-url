# Comparaison avec les domaines connus — 5 décembre 2026

> Note historique de l'adaptation Python publiée dans `f88e9cf`. Cette adaptation
> est remplacée par l'import du moteur Rust natif. Voir
> [l'intégration actuelle](RUST-DOMAIN-ENGINE.md) et les preuves actualisées dans
> [domain-verification.json](domain-verification.json).

## Résultat attendu et choix avant implémentation

Transférer la comparaison des URL de `Phishing` vers `bt-url` : catalogue actif,
fautes de frappe, variantes de marque et homographes ; preuves visibles dans
l'API, l'interface et l'export. Les vrais domaines et leurs sous-domaines doivent
être distingués des références placées dans un nom tiers. Une ressemblance reste
un indice, sans pouvoir confirmer seule une menace ni neutraliser la TI.

Le moteur Rust source (`typosquat.rs`, `visual.rs`) est adapté en Python 3.10+
pour conserver l'installation Python/Docker actuelle. Aucune dépendance native
ou nouvelle dépendance d'exécution. Le snapshot global actif est transféré ;
les exemples de configuration entreprise et les catalogues en réserve du projet
mail ne sont pas activés dans l'analyseur d'URL.

Environnement initial : CPython 3.12.9, tldextract 5.4.0, idna 3.21 (transitif),
pytest 9.2.0, FastAPI 0.165.1 ; construction finale avec setuptools 84.2.1.
Le codec IDNA standard déjà employé dans bt-url
reste la règle de canonicalisation ; il ne constitue pas une validation IDNA2008.

## Références officielles consultées avant le code

Consultation : 2026-12-05.

| Point | Source et décision |
| --- | --- |
| Noms Unicode et décomposition | [Python 3.10, unicodedata](https://docs.python.org/3.10/library/unicodedata.html#unicodedata.normalize) : NFD avant/après le remplacement, noms Unicode avec valeur de repli. Syntaxe compatible avec la version minimale ; base Unicode dépendante de l'interpréteur. |
| Formes Unicode/punycode et erreurs | [Python 3.10, codecs IDNA](https://docs.python.org/3.10/library/codecs.html#module-encodings.idna) : encoder l'hôte avant comparaison des références ; décoder les labels punycode sans visiter de destination ; traiter UnicodeError. |
| Frontière de contrôle du domaine | [Source officielle tldextract 5.4.0, TLDExtract](https://github.com/john-kurkowski/tldextract/blob/5.4.0/tldextract/tldextract.py) : réutiliser la PSL embarquée, suffixes privés inclus, cache et récupération réseau désactivés. Un suffixe d'hébergement privé ne doit pas exempter tous ses locataires. |
| Caractères ressemblants | [Unicode UTS #39 révision 34, section 4](https://www.unicode.org/reports/tr39/tr39-34.html#Confusable_Detection) : comparaison symétrique des clés avec la table confusables 18.0.0 déjà embarquée dans le projet mail. Comme le moteur source, contrôle ciblé : aucune revendication d'implémentation complète de bidiSkeleton/UTS #39. Conserver la licence Unicode. |
| Données distribuées | [setuptools, package-data](https://setuptools.pypa.io/en/stable/userguide/datafiles.html#package-data) : inclure explicitement catalogue, table et licence dans wheel et sdist ; vérifier un paquet construit hors du dépôt. |
| Affichage des correspondances | [MDN, Array.map](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Array/map) : transformer les preuves en libellés et conserver l'insertion DOM par textContent. Une distance absente ne doit pas être affichée comme un nombre. |
| Syntaxe et ressources bornées | [Python 3.10, int.bit_count](https://docs.python.org/3.10/library/stdtypes.html#int.bit_count), [functools.lru_cache](https://docs.python.org/3.10/library/functools.html#functools.lru_cache) : bit_count disponible dès 3.10 ; caches limités à un catalogue/index, sans cache de toutes les entrées utilisateur. |
| Tests navigateur | [Playwright, waitForResponse](https://playwright.dev/docs/api/class-page#page-wait-for-response), [Browser.newContext](https://playwright.dev/docs/api/class-browser#browser-new-context) : API disponibles avant Playwright 1.65.2 installé ; attendre chaque réponse puis le rendu, isoler chaque thème/taille. |

Les seuils et techniques viennent du moteur source : mots-clés complets pour
les combinaisons, distance réduite pour les noms courts, priorité stable des
références. Les données importées sont traçables dans `data/domain-sources.json`.

## Vérifications et seconde passe

Résultat final : **229 tests réussis**, deux tests réseau/modèle exclus et
huit configurations navigateur réussies. Détails dans
[`domain-verification.json`](domain-verification.json). Avertissements préexistants
de pytest-asyncio, FastAPI/OpenTelemetry et Starlette/httpx, sans échec de test.

Le snapshot contient 5 111 domaines du projet mail, plus `gmail.com`, `hotmail.com`
et `stackoverflow.com` conservés depuis bt-url, soit 5 114 références. Les
empreintes source et destination et le commit mail
`1250a4d5b9f50b7562cfdd58aba8d9528d22f926` figurent dans le manifeste.

- Tests comportementaux : techniques du moteur source, références régionales,
  formes Unicode/punycode et preuves de caractères, PSL privée, suffixes inconnus,
  entrées invalides/longues, absence de sockets, plafonds de résultat et de score,
  API réelle, raccourcisseur et CLI. Deux anciennes assertions ont été adaptées
  aux nouveaux résultats attendus (sous-domaine trompeur et catégorie locale).
- Comparaison directe avec l'extension Rust installée du projet mail : 19 cas
  synthétiques, mêmes références et techniques. La frontière des suffixes inconnus
  a été alignée : deux derniers labels, sans prendre le premier sous-domaine
  pour un domaine enregistrable. Les contrôles fondés uniquement sur les noms
  de marque dans un sous-domaine complètent ceux du moteur central source.
- Syntaxe Python analysée avec la grammaire 3.10 ; exécution locale sur 3.12.9.
  Les interpréteurs 3.10/3.11 n'ont pas été exécutés localement.
- Wheel construit depuis le sdist via `uv build`, puis installé dans un dossier
  temporaire et utilisé hors du dépôt : catalogue, Unicode, reconnaissance de
  `login.amazon.fr` et correspondance de `xn--pypal-4ve.com` vérifiés.
- Navigateur Chromium via Brave, Playwright 1.65.2 : deux thèmes, largeurs
  320/375/768/1280 px, export JSON, filtres, références reconnues, homographes et
  contenu hostile. Aucun débordement horizontal ni violation axe WCAG A/AA dans
  ces scénarios. La résolution des cibles est volontairement désactivée dans le
  serveur de test ; le moteur de comparaison et l'API restent réels.

Commandes reproductibles (avec les dépendances de développement installées) :

```bash
python -m pytest -q
node --check src/bt_url/api/static/app.js
uv build --out-dir /tmp/bt-url-domain-dist
python scripts/domain_qa_server.py
# Dans un second terminal, avec Playwright et axe-core comme pour verify-ui.cjs :
NODE_PATH=/tmp/bt-url-qa/node_modules node scripts/verify-domain-ui.cjs \
  http://127.0.0.1:8788 /tmp/bt-url-domain-ui
```

`BT_URL_QA_CHROME` peut désigner un exécutable Chromium existant. Les captures
et `checks.json` sont écrits dans le dossier de sortie, hors du dépôt.

### Registre de sécurité ciblé

Relecture : moteur, appelants lexical/analyzer/CLI, scoring, service/cache/quota,
garde SSRF, API, rendu DOM, ressources et distribution. Entrées non fiables :
URL et données du rapport. Les références sont des fichiers locaux de confiance,
jamais des données téléchargées depuis la cible. Identité/session, chiffrement
nouveau et actions distantes : non applicables à cette comparaison locale.

Sources de la seconde passe : [OWASP ASVS 5.0](https://asvs.owasp.org/),
[OWASP XSS, Safe Sinks](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html#safe-sinks),
[avis tldextract](https://github.com/john-kurkowski/tldextract/security/advisories),
[avis idna GHSA-65pc-fj4g-8rjx](https://github.com/kjd/idna/security/advisories/GHSA-65pc-fj4g-8rjx).
L'avis idna vise les versions antérieures à 3.15 ; la version locale transitive
est 3.21. Le nouvel encodeur est celui de Python et rejette les hôtes de plus
de 253 caractères avant encodage. Aucun nouvel avis applicable confirmé dans
les chemins ajoutés ; il ne s'agit pas d'un audit de toutes les dépendances.

| ID | Constat, impact et correction | État/preuve |
| --- | --- | --- |
| DOM-SEC-01 | Faiblesse héritée du moteur source : l'exemption par suffixe DNS peut masquer une imitation chez un hébergeur si la plateforme figure dans les références. Gravité modérée pour la qualité de détection, sans accès supplémentaire. Appliquer la frontière PSL privée à l'hôte observé, y compris si la référence est un parent du suffixe (`amazonaws.com` / `s3.amazonaws.com`). | Corrigé ; régressions pour `paypal-login.github.io` et `paypal-login.s3.amazonaws.com`, plateformes elles-mêmes toujours reconnues. |
| DOM-SEC-02 | L'ancienne recherche de marque par sous-chaîne pouvait attribuer un sous-domaine à la mauvaise référence. Faux signal, gravité faible. Remplacement par des labels DNS exacts et exemption collective des vrais domaines. | Corrigé ; `notgoogle.com.attacker.co.uk` n'est pas présenté comme un sous-domaine Google ; `login.google.com` est reconnu. |
| DOM-SEC-03 | Hypothèse XSS dans les nouvelles preuves et noms de domaine affichés. Conserver les éléments statiques et `textContent`, sans HTML interprété ni lien de navigation ajouté. | Non confirmée ; tests navigateur avec balise img/onerror dans la référence et la preuve, aucun élément créé et aucune exécution. |
| DOM-SEC-04 | Abus CPU/mémoire : entrée hôte bornée avant IDNA, seuil d'édition limité à 2, groupes de références indexés, cinq preuves affichées, 12 caractères détaillés, caches de taille 1. La comparaison n'ouvre aucune socket et ne change pas les quotas ni le garde SSRF. | Vérifié par lecture et régressions sur les tailles, sockets, plafonds et sources TI. |

Aucun constat de sécurité confirmé restant dans le périmètre examiné.
La précision sur un corpus labellisé et la véracité actuelle de chaque référence
ne sont pas établies ; par exemple, le catalogue large peut rapprocher
`example.com` de `examine.com`. La reconnaissance d'une référence ne modifie
jamais un verdict TI et ne démontre pas l'innocuité d'un contenu hébergé.
Docker, fournisseurs TI réels et modèle ML réel n'ont pas été exécutés pour
cette évolution ; deux tests réseau/modèle restent exclus par la configuration.
