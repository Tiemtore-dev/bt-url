# Import du moteur Rust de Phishing — 5 décembre 2026

## Critères et décisions avant implémentation

Importer réellement `Phishing/rust/domain_matcher` depuis le commit
`1250a4d5b9f50b7562cfdd58aba8d9528d22f926` : tous les modules Rust, bindings PyO3,
tests, Cargo.lock, données Unicode et licence. Brancher l'API, la CLI et le Web
sur l'extension native obligatoire. Vérifier notamment `google-login.com`,
`login-google.com`, fautes de frappe, Unicode/punycode et vrais sous-domaines.

Python conserve uniquement la validation/IDNA, le catalogue et la présentation
des résultats. Supprimer les algorithmes de comparaison Python précédents.
Préserver les limites des preuves, la priorité TI et la protection des locataires
d'hébergement. Les éventuels ajustements du moteur importé seront identifiés.

Versions source verrouillées : Rust édition 2021, PyO3 0.23.5, strsim 0.11.1,
unicode-normalization 0.1.26, psl 2.1.271. Outils locaux : rustc/cargo 1.91.1,
CPython 3.12.9. Le backend Python reste setuptools ; ajout de setuptools-rust
1.12.0 comme dépendance de construction pour intégrer le crate existant dans
`bt_url.domain_matcher` sans renommer son module PyO3 `domain_matcher`.

## Sources officielles consultées

Consultation : 2026-12-05.

| Question | Source et décision |
| --- | --- |
| Construction mixte Python/Rust | [setuptools-rust 1.12.0, source officielle](https://github.com/PyO3/setuptools-rust/blob/v1.12.0/setuptools_rust/extension.py), [guide et schéma TOML](https://setuptools-rust.readthedocs.io/en/latest/) : déclarer l'extension non optionnelle, cible `bt_url.domain_matcher`, chemin du Cargo.toml, feature extension-module et verrou Cargo imposé. Licence MIT de l'outil ; aucune nouvelle bibliothèque d'exécution Python. |
| Contrats de construction PyO3 | [PyO3 0.23.5, Building and distribution](https://pyo3.rs/v0.23.5/building-and-distribution.html) : feature extension-module et interpréteur de construction adéquat ; wheel spécifique à Python/OS/architecture, pas de repli Python silencieux. |
| Sources dans le sdist | [Guide setuptools-rust](https://setuptools-rust.readthedocs.io/en/latest/), MANIFEST.in ; [Cargo manifest](https://doc.rust-lang.org/cargo/reference/manifest.html) : distribuer sources, Cargo.lock et données include_str, exclure target et binaires de développement. |
| API Rust et feature conditionnelle | Documentation PyO3 versionnée ci-dessus et sources Rust importées : conserver les signatures et `#[cfg(feature = "extension-module")]` ; tests Rust purs possibles sans Python. Vérifier par cargo test/fmt/clippy et import réel de l'extension. |
| Docker | [Docker, multi-stage builds](https://docs.docker.com/build/building/multi-stage/) : compiler dans une étape avec Rust, installer les wheels dans une image d'exécution sans compilateur. Builder et runtime utilisent la même variante Debian de Python. |
| Entrées Unicode | [Python 3.10, codecs IDNA](https://docs.python.org/3.10/library/codecs.html#module-encodings.idna), [Unicode UTS #39](https://www.unicode.org/reports/tr39/tr39-34.html#Confusable_Detection) : conserver le parsing existant, décoder avant comparaison visuelle native ; la clé ciblée du moteur source ne prétend pas implémenter tout bidiSkeleton. |
| Wheel macOS et symboles | [Cargo, strip](https://doc.rust-lang.org/cargo/reference/profiles.html#strip), [défaut confirmé rust-lang/rust #157750](https://github.com/rust-lang/rust/issues/157750) : le premier wheel compilé localement échouait au chargement (`mis-aligned LINKEDIT string pool`). Désactiver explicitement strip dans le profil release et le backend ; revérifier le wheel installé hors du dépôt. |

## Import réalisé

Les six modules Rust (`domains`, `matcher`, `typosquat`, `visual`, `python`,
`lib`) et leurs tests sont présents dans `rust/domain_matcher/src`. Cargo.lock,
Cargo.toml, le manifeste Unicode, confusables.txt et la licence sont importés.
Les algorithmes de distance et de comparaison visuelle Python ont été retirés.

Les seuls ajustements au crate source sont identifiés dans
`src/bt_url/data/domain-sources.json`, avec empreintes avant/après :

1. `visual.rs` : calcul Rust de la référence exacte la plus spécifique, avec
   frontière PSL pour éviter l'exemption des locataires d'hébergement.
2. `typosquat.rs` : intégrer aussi la règle de sous-domaine contenant un label
   de marque (`google.attacker.test`), déjà présente dans l'analyseur mail URL.
3. `python.rs` : exposer la référence exacte dans les bindings PyO3 existants.
4. `Cargo.toml` : désactiver le stripping release pour le chargement macOS.

Le module installé est `bt_url.domain_matcher` (extension `.so`/`.pyd` native).
Chaque rapport indique `comparison_engine: "Rust domain_matcher"` ; chaque
preuve indique la technique et le domaine de référence. Les autres champs API
et l'affichage des preuves sont conservés. L'extension est obligatoire : un
échec natif ne déclenche aucun calcul de remplacement en Python.

## Vérifications

- **36 tests Rust** : tests du moteur importé et régressions Google/PSL ajoutées.
- **241 tests Python** avec extension native : Unicode/punycode, confusions ASCII,
  toutes les techniques, absence d'exemption abusive, API, CLI, raccourcisseur,
  garde réseau, limites et priorité TI. Deux tests réseau/modèle exclus comme avant.
- `cargo fmt --check`, Clippy Rust pur et Clippy avec les bindings PyO3 : réussis.
- Wheel release construit depuis un sdist autonome, installé et importé hors du
  dépôt. Le sdist contient les six modules Rust, le verrou et les données, sans
  fichier target ni binaire de développement. Le wheel contient l'extension
  native, le catalogue et la licence Unicode ; les données confusables sont
  embarquées dans l'extension et ne sont plus lues par Python.
- Google avec préfixe/suffixe, fautes de frappe, homographes et domaines réels
  vérifiés sur le wheel installé. Les tests Python sont aussi exécutés contre
  cette installation release hors du dépôt.
- **Huit configurations navigateur** : clair/sombre, 320/375/768/1280 px,
  `google-login.com`, `login-google.com`, homographe, référence régionale,
  filtres/export et contenu hostile. Aucun débordement horizontal ni violation
  axe WCAG A/AA dans ces scénarios. Le moteur/API sont réels ; seules les
  connexions aux cibles synthétiques sont désactivées.

Commandes :

```bash
pip install -e ".[dev]"
cargo test --locked --manifest-path rust/domain_matcher/Cargo.toml
cargo fmt --manifest-path rust/domain_matcher/Cargo.toml --check
cargo clippy --locked --manifest-path rust/domain_matcher/Cargo.toml -- -D warnings
python -m pytest -q
uv build --out-dir /tmp/bt-url-rust-dist
python scripts/domain_qa_server.py
# Autre terminal, avec Playwright et axe-core :
NODE_PATH=/tmp/bt-url-qa/node_modules node scripts/verify-domain-ui.cjs \
  http://127.0.0.1:8788 /tmp/bt-url-rust-ui
```

La CI ajoute les tests Rust, les builds de wheels depuis sdist sur Linux/macOS
avec import hors dépôt, et conserve Python 3.10/3.11/3.12, Docker et Compose.
Docker compile avec Rust dans le builder Debian trixie (rustc 1.85.1 dans les
[paquets officiels](https://packages.debian.org/trixie/rustc)) puis installe les
wheels dans une image d'exécution de même base, sans Rust/Cargo/GCC.

## Seconde passe de sécurité et compatibilité

Périmètre relu : tous les modules Rust importés, bindings et parsing IDNA,
catalogue, appelants URL/score/API, affichage, construction et distribution.
Entrée non fiable : URL. Les références sont locales, validées et bornées.
Pas d'exécution de contenu cible ni d'accès réseau ajouté par le moteur.
Sessions, autorisation distante et nouveau chiffrement : sans objet pour cet import.

| ID | Constat et traitement | Vérification |
| --- | --- | --- |
| RUST-01 | L'exemption DNS large du moteur source pouvait masquer une imitation chez un locataire d'une plateforme connue. Correction dans Rust avec la frontière PSL enregistrable, y compris `s3.amazonaws.com`. | Tests natifs et Python pour les locataires ; domaines réels toujours reconnus. |
| RUST-02 | Le premier wheel release local compilait mais échouait à l'import macOS (LINKEDIT mal aligné). Défaut Rust/LLVM confirmé ; strip désactivé explicitement. | Nouveau wheel installé hors dépôt, import natif et détecteurs exécutés avec succès. Régression de distribution ajoutée à la CI Linux/macOS. |
| RUST-03 | Hypothèses d'injection et de consommation de ressources : données insérées comme texte, hôtes limités avant IDNA, catalogue de 15 000 entrées maximum, distance limitée à 2, cinq preuves affichées et 12 caractères détaillés dans le moteur. | Tests réseau, tailles, HTML hostile, plafonds et priorité TI ; aucun constat confirmé restant dans ces chemins. |

Avis officiels consultés :
[RUSTSEC-2025-0020](https://rustsec.org/advisories/RUSTSEC-2025-0020.html),
[RUSTSEC-2026-0177](https://rustsec.org/advisories/RUSTSEC-2026-0177.html),
[RUSTSEC-2026-0176](https://rustsec.org/advisories/RUSTSEC-2026-0176.html),
[RUSTSEC-2026-0013](https://rustsec.org/advisories/RUSTSEC-2026-0013.html).
PyO3 0.23.5 du moteur est conservé. Les deux derniers avis excluent cette
version ; les deux premiers concernent PyString::from_object et
PyCFunction::new_closure, absents des bindings et chemins utilisés ici. La
dépendance conserve ces avis généraux ; aucune exploitation atteignable n'est
confirmée dans cet import. Les bindings n'emploient pas de bloc unsafe propre.
La revue ne remplace pas un audit exhaustif des dépendances.

Référentiels Web inchangés : [OWASP ASVS](https://asvs.owasp.org/) et
[OWASP Safe Sinks](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html#safe-sinks).
Les empreintes servent à la traçabilité du code importé, pas à une signature
cryptographique d'un fournisseur.

La précision sur corpus labellisé et chaque référence du catalogue ne sont
pas revérifiées ; une ressemblance reste un indice. Vérification locale sur
macOS/CPython 3.12.9/Rust 1.91.1 ; le daemon Docker local est absent. Docker et
les autres plateformes sont contrôlés par la CI après publication. Aucun
fournisseur TI réel ni modèle ML réel n'est nécessaire aux tests de cet import.
