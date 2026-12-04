# Analyse et enrichissement de bt-url

Évolution du 4 décembre 2026, préparée sur `feat/rich-url-inspection`, à partir de `9a25a270de0f7922f21286c6763bcc32625e96c3`. Les vérifications ci-dessous portent sur les sources de cette révision.

## Ce qui manquait et ce qui a été ajouté

Le dépôt séparait l’analyse lexicale, les 25 variables du futur modèle et une petite synthèse TLS/redirections. Il disposait de protections API utiles (cache, quotas, CSP, priorité TI), mais ne présentait pas les observations détaillées ci-dessous.

| Domaine | Avant | Résultat livré |
| --- | --- | --- |
| URL | 9 champs de forme, base64 et distance à une liste de marques | 44 champs de forme, mesures par composant, Unicode/IDNA, IPv6, ports, suffixes PSL, paramètres vides/répétés et URL imbriquées ; 2 entrées complémentaires pour base64 et marques |
| DNS | Quelques comptes, booléens et TTL | Valeurs de 11 requêtes, TTL, état explicite, SPF et publication DNSKEY ; nom exact interrogé indiqué |
| Domaine | Âge, durée restante, nombre de statuts/NS | Registrar, dates, identifiant, statuts et noms complets des serveurs, déclaration DNSSEC du registre |
| TLS | Validité, sujet, émetteur, expiration, protocole | Chiffrement, bits, SAN, série, empreinte SHA256, début/fin, IP de la session et port réel de l’URL |
| Réseau | Latence sur 80, pays et préfixe /24 de repli | Latence sur le port demandé, IP contactée, bloc RDAP mesuré, ASN/organisation, géolocalisation indicative et fournisseur |
| HTTP | Chaîne d’URL seulement | Statuts de chaque saut, arrêt explicite, informations de réponse et de téléchargement, troncature, changement HTTPS/HTTP |
| Sécurité HTTP / cookies | Non extraits | 11 en-têtes de sécurité, noms et attributs de cookies, sans valeurs de session |
| HTML | Non analysé | 26 observations sur les métadonnées, formulaires, liens, scripts, iframes, images et contenu mixte, sans exécution |
| Interface | Thème système, sections en liste | Thèmes sombre/clair/système persistants, hiérarchie visuelle, compteurs, explorateur filtrable, export accessible et rendu mobile |

Le pipeline normal expose **204 entrées descriptives**, dont les 25 mesures historiques. Les chevauchements de mesures historiques sont conservés et décrits, notamment les conventions d’entraînement sur les sous-domaines. Les totaux ne représentent pas 204 preuves indépendantes de malveillance. La disponibilité réelle est mesurée séparément et dépend de la cible.

L’extraction seule ne confirme pas une menace. Les poids supplémentaires restent faibles et le plafond heuristique reste à 0,5 ; une TI autoritaire conserve sa priorité absolue. Les observations HTML/en-têtes ne sont pas arbitrairement transformées en verdict malveillant.

## Architecture et couverture

CLI et API appellent `URLAnalyzer`, qui vérifie la cible, recueille les sources TI et lance la collecte hors de la boucle API. `ml/features.py` conserve l’adaptation des entrées historiques ; `inspection.py` regroupe les collecteurs indépendants ; `netguard.py` applique les contrôles réseau. `observations.py` définit le contrat descriptif. Le navigateur ne reçoit pas de HTML cible à exécuter : les valeurs sont insérées comme texte.

Les **49 fichiers initiaux** ont été inventoriés et lus intégralement, avec leur rôle et leur identité dans [COVERAGE.md](COVERAGE.md). Les nouveaux fichiers fonctionnels sont `inspection.py`, `observations.py`, `theme.js`, `favicon.svg`, `test_inspection.py` et `scripts/verify-ui.cjs`. Ils ont été examinés intégralement ; les fichiers modifiés ont fait l’objet d’une seconde lecture et de la revue des interactions. Le SVG a aussi été rendu dans le navigateur. Les deux captures d’aperçu sont des sorties visuelles examinées. Les notes de cette intervention sont dans ce dossier.

L’état final des sources figure dans [FINAL-INVENTORY.tsv](FINAL-INVENTORY.tsv) avec identité, taille et état de revue. [GENERATED-INVENTORY.tsv](GENERATED-INVENTORY.tsv) identifie les fichiers internes Git et artefacts de test/packaging présents localement, hors revue sémantique. Cette analyse des sources n’est pas présentée comme un audit binaire exhaustif de ces artefacts ou des dépendances tierces.

## Seconde passe de sécurité et corrections

Référentiel utilisé pour les axes applicables : [OWASP ASVS 5.0.0](https://asvs.owasp.org/). Sources techniques et décisions détaillées dans [DECISIONS.md](DECISIONS.md).

| ID / gravité | Constat et préconditions | Correction / preuve |
| --- | --- | --- |
| S01 / élevée | Les sondes TLS/réseau de l’ancien collecteur résolvaient à nouveau un nom après son contrôle. Son fallback HTTP suivait les redirections sans garde. Un nom ou une redirection contrôlé pouvait contourner la validation initiale. | Remplacement de ces chemins : toutes les IP résolues doivent être publiques ; socket TCP connectée à une adresse numérique déjà validée ; SNI conservé. Régression sur mélange privé/public, IP épinglée et redirection réelle vers metadata. Exploitation contre un réseau privé réel non tentée. |
| S02 / moyenne | Une valeur /24 de repli et des zéros par défaut pouvaient sembler mesurés. Un zéro légitime pouvait aussi être affiché comme manquant. | Préfixe seulement calculé depuis RDAP ; `None` en absence de mesure ; disponibilité explicite, test du zéro réellement observé. |
| S03 / moyenne | La nouvelle collecte de HTML doit résister aux corps volumineux et compressés et ne pas exposer les cookies de session. | 256 Kio maximum, pas de décompression, aucun script/sous-ressource exécuté, cookies sans valeurs ni en-tête Set-Cookie dans les résultats ; tests HTTP réels. Mesures préventives vérifiées, sans fuite réelle observée. |
| S04 / faible | Les suffixes multiples/privés et les IP IPv6 étaient mal représentés dans l’analyse lexicale initiale. | PSL embarquée sans téléchargement, IDNA et ipaddress ; tests co.uk, github.io et IPv6. Les entrées lexicales historiques ML gardent leur convention spécifique. |
| S05 / faible | Des champs RDAP optionnels mal typés et des liens HTML invalides pouvaient faire échouer la nouvelle collecte. | Validation des types, résolution de liens tolérante et isolation du parsing HTML ; régressions sur dates et champs malformés. |
| S06 / faible | Les exceptions inattendues de sources et du ML pouvaient exposer leurs détails au client. | Messages génériques pour ces chemins et pour la collecte ; le contrat API d’erreur expurgée reste testé. |
| S07 / faible | Le nom accessible du sélecteur de thème mobile était masqué lors de la première vérification. | Nom explicite, axe sans violation sur les écrans vérifiés dans les deux thèmes. |
| S08 / faible | Le regroupement initial des observations utilisait le même identifiant pour l’entropie de l’URL complète et l’entrée historique du modèle, dont la convention exclut le schéma. | Identifiants distincts, libellés et conventions conservés ; assertion d’unicité sur le résultat intégré. |

Autres axes examinés : API publique sans compte ni session applicative (pas d’autorisation de ressource utilisateur à ajouter) ; aucun SQL, shell de collecte ni désérialisation nouvelle ; joblib reste désactivé et soumis à SHA256 ; cache et quotas existants conservés ; stockage navigateur limité au thème ; clés API non ajoutées ; données tierces traitées comme contenu, jamais comme instructions. La CSP stricte reste active pendant les tests navigateur. Les valeurs d’URL saisies et résultats restent dans le cache serveur prévu ; les liens avec secrets doivent être évités comme indiqué dans la page.

Aucun autre constat confirmé dans les chemins modifiés examinés. Cette conclusion n’est pas une garantie d’absence de vulnérabilités.

## Vérifications exécutées

- **169 tests Python réussis**, dont 21 nouveaux cas ; 2 tests du modèle réel exclus par le marqueur `network` (modèle absent). Les tests HTTP utilisent un serveur local, sans Internet. Deux avertissements de dépendances demeurent (FastAPI/OpenTelemetry et Starlette/httpx), ainsi qu’un avertissement de configuration pytest-asyncio ; ils ne sont pas des échecs.
- Analyse réelle d’`https://example.com/` via l’API et le navigateur : 204 observations, valeurs réellement obtenues enregistrées dans [verification.json](verification.json), verdict `UNKNOWN` attendu sans clé TI. DNS, RDAP, TLS, HTTP et HTML collectés ; erreurs partielles conservées sans faux succès.
- Contrôles Chromium (Brave), Playwright 1.65.2 : accueil et rapport à **320, 375, 768 et 1280 px**, clair/sombre, mouvement réduit ; axe sans violation sur les 16 combinaisons écran/thème/taille, pas de débordement horizontal, cibles vérifiées. Texte agrandi à 200 % sans débordement.
- Recherche positive/vide, catégorie, filtre des observations, export JSON réellement téléchargé et relu, persistance du thème après rechargement, validation et soumission au clavier, focus visible, chargement, refus 429 et reprise après Retry-After. Injection HTML synthétique affichée comme texte, sans élément image créé. Les erreurs HTTP intentionnelles du scénario 429 sont distinguées des erreurs applicatives ; console autrement propre.
- Audit PyPI des versions résolues : **aucune vulnérabilité connue** parmi 61 dépendances vérifiées ; le paquet local bt-url est traité par la revue du code, pas par une base d’avis.
- Syntaxe de 38 fichiers Python vérifiée avec la grammaire 3.10 ; JavaScript validé par Node ; `git diff --check` sans erreur.
- Distributions source et wheel construites ; présence des nouveaux collecteurs, du thème précoce et du favicon vérifiée dans le wheel.

## Aperçus et limites restantes

[Mode sombre](previews/dark.png) · [Mode clair](previews/light.png).

Docker est installé, mais son daemon n’est pas disponible localement : image, Compose et Caddy n’ont pas été exécutés ici. La CI existante reste en place et son assertion de collecte est adaptée. Les runtimes Python 3.10/3.11 n’ont pas été exécutés localement, seule leur syntaxe minimale a été contrôlée.

Les fournisseurs TI réels ne sont pas configurés dans cette copie : leur parsing et la priorité des verdicts sont vérifiés avec les tests existants, leur disponibilité et leurs quotas réels ne sont pas attestés. Le modèle entraîné, Safari, Firefox et un lecteur d’écran n’ont pas été vérifiés. Les captures et mesures sont un état à la date de l’essai ; les données réseau changent.

La collecte n’exécute pas JavaScript, ne valide pas la chaîne DNSSEC et n’effectue pas d’évaluation complète de SPF/DMARC/CSP. Les réponses volontairement tronquées et les listes plafonnées sont détaillées dans [README.md](../README.md). Pas d’estimation de précision sur un corpus de phishing, pas de modèle nouvellement entraîné, pas de déploiement distant.
