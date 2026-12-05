//! Détection de typosquatting avancé — stratégies multiples.
//!
//! Chaque fonction teste une technique spécifique de typosquatting
//! et retourne un `TyposquatMatch` si une correspondance est trouvée.

use crate::domains::registrable_domain;
use crate::matcher::{levenshtein_distance, normalize_domain};

/// Résultat d'une détection de typosquatting.
#[derive(Debug, Clone, PartialEq)]
pub struct TyposquatMatch {
    pub technique: String,
    pub brand: String,
    pub domain_tested: String,
    pub confidence: f64,
    pub distance: Option<usize>,
}

/// Mots-clés suspects fréquemment combinés avec des noms de marques (combosquatting).
const COMBO_KEYWORDS: &[&str] = &[
    "login",
    "secure",
    "account",
    "verify",
    "update",
    "auth",
    "signin",
    "support",
    "help",
    "service",
    "portal",
    "online",
    "web",
    "mail",
    "alert",
    "confirm",
    "billing",
    "payment",
    "recovery",
    "reset",
    "notification",
    "security",
    "admin",
    "center",
    "connect",
    "validation",
    "access",
    "client",
    "user",
    "team",
    "info",
    "app",
    "cloud",
    "my",
    "password",
    "helpdesk",
];

/// Voyelles pour la détection de vowel-swapping.
const VOWELS: &[char] = &['a', 'e', 'i', 'o', 'u'];

// ── Bitsquatting ────────────────────────────────────────────────────────────

/// Détecte le bitsquatting : un bit-flip dans un caractère ASCII produit
/// le domaine testé à partir du nom de marque.
///
/// Ex. : `micr0soft` (0x30) vs `microsoft` (0x6F) — bit-flip sur 'o'.
pub fn detect_bitsquat(domain: &str, brand: &str) -> Option<TyposquatMatch> {
    let d = domain.to_lowercase();
    let b = brand.to_lowercase();

    if d == b || d.len() != b.len() {
        return None;
    }

    let d_bytes = d.as_bytes();
    let b_bytes = b.as_bytes();
    let mut flip_count = 0;

    for i in 0..d_bytes.len() {
        if d_bytes[i] != b_bytes[i] {
            let xor = d_bytes[i] ^ b_bytes[i];
            // Un bit-flip valide = exactement un bit de différence
            if xor.count_ones() == 1 {
                flip_count += 1;
            } else {
                return None; // Différence qui n'est pas un bit-flip
            }
        }
    }

    if flip_count == 1 {
        Some(TyposquatMatch {
            technique: "bitsquat".to_string(),
            brand: brand.to_string(),
            domain_tested: domain.to_string(),
            confidence: 0.95,
            distance: Some(1),
        })
    } else {
        None
    }
}

// ── Combosquatting ──────────────────────────────────────────────────────────

/// Détecte le combosquatting : le domaine contient le nom de la marque
/// combiné avec un mot-clé trompeur (séparé par tiret ou concaténé).
///
/// Ex. : `microsoft-login.com`, `paypal-secure.net`, `applesupport.com`
pub fn detect_combosquat(domain: &str, brand: &str) -> Option<TyposquatMatch> {
    let d = normalize_domain(domain);
    let b = brand.to_lowercase();

    // Extraire la partie avant le premier point (registrable)
    let registrable = d.split('.').next().unwrap_or(&d);

    // Le domaine doit contenir la marque entière
    if !registrable.contains(&b) {
        return None;
    }

    // Le domaine ne doit pas être exactement la marque (pas de faux positif)
    if registrable == b {
        return None;
    }

    // La marque est un préfixe ou suffixe entier, pas une sous-chaîne arbitraire.
    let remainder = registrable
        .strip_prefix(&b)
        .or_else(|| registrable.strip_suffix(&b))?;
    let remainder_clean: String = remainder
        .chars()
        .filter(|c| *c != '-' && *c != '_' && *c != '.')
        .collect();

    if remainder_clean.is_empty() {
        return None;
    }

    for keyword in COMBO_KEYWORDS {
        if remainder_clean == *keyword {
            return Some(TyposquatMatch {
                technique: "combosquat".to_string(),
                brand: brand.to_string(),
                domain_tested: domain.to_string(),
                confidence: 0.85,
                distance: None,
            });
        }
    }

    None
}

// ── TLD Squatting ───────────────────────────────────────────────────────────

/// Détecte le TLD squatting : même base de domaine, TLD différent.
///
/// Ex. : `microsoft.co` vs `microsoft.com`, `paypal.net` vs `paypal.com`
pub fn detect_tld_squat(domain: &str, brand_full: &str) -> Option<TyposquatMatch> {
    let d = normalize_domain(domain);
    let bf = normalize_domain(brand_full);

    let d_parts: Vec<&str> = d.splitn(2, '.').collect();
    let b_parts: Vec<&str> = bf.splitn(2, '.').collect();

    if d_parts.len() < 2 || b_parts.len() < 2 {
        return None;
    }

    // Même base, TLD différent
    if d_parts[0] == b_parts[0] && d_parts[1] != b_parts[1] {
        Some(TyposquatMatch {
            technique: "tld_squat".to_string(),
            brand: brand_full.to_string(),
            domain_tested: domain.to_string(),
            confidence: 0.80,
            distance: None,
        })
    } else {
        None
    }
}

// ── Transposition ───────────────────────────────────────────────────────────

/// Détecte la transposition : inversion de deux caractères adjacents.
///
/// Ex. : `mircosoft` vs `microsoft`, `pyapal` vs `paypal`
pub fn detect_transposition(domain: &str, brand: &str) -> Option<TyposquatMatch> {
    let d = domain.to_lowercase();
    let b = brand.to_lowercase();

    if d.len() != b.len() || d == b {
        return None;
    }

    let d_chars: Vec<char> = d.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();

    if d_chars.len() != b_chars.len() {
        return None;
    }

    let mut diff_positions: Vec<usize> = Vec::new();
    for i in 0..d_chars.len() {
        if d_chars[i] != b_chars[i] {
            diff_positions.push(i);
        }
    }

    // Exactement 2 positions différentes, adjacentes, et les chars sont échangés
    if diff_positions.len() == 2 {
        let (p1, p2) = (diff_positions[0], diff_positions[1]);
        if p2 == p1 + 1 && d_chars[p1] == b_chars[p2] && d_chars[p2] == b_chars[p1] {
            return Some(TyposquatMatch {
                technique: "transposition".to_string(),
                brand: brand.to_string(),
                domain_tested: domain.to_string(),
                confidence: 0.90,
                distance: Some(1),
            });
        }
    }

    None
}

// ── Doppelganger ────────────────────────────────────────────────────────────

/// Détecte les domaines doppelganger : omission du point entre sous-domaine
/// et domaine.
///
/// Ex. : `wwwgoogle.com` vs `www.google.com`, `mailmicrosoft.com`
pub fn detect_doppelganger(domain: &str, brand_full: &str) -> Option<TyposquatMatch> {
    let d = normalize_domain(domain);
    let bf = normalize_domain(brand_full);

    let registrable = d.split('.').next().unwrap_or(&d);

    let prefixes = ["www", "mail", "m", "app", "login", "my", "web", "portal"];

    for prefix in &prefixes {
        let candidate = format!("{}{}", prefix, bf.split('.').next().unwrap_or(&bf));
        if registrable == candidate {
            return Some(TyposquatMatch {
                technique: "doppelganger".to_string(),
                brand: brand_full.to_string(),
                domain_tested: domain.to_string(),
                confidence: 0.85,
                distance: None,
            });
        }
    }

    None
}

// ── Repetition ──────────────────────────────────────────────────────────────

/// Détecte le doublement de caractères dans un nom de domaine.
///
/// Ex. : `gooogle.com` vs `google.com`, `paypall.com` vs `paypal.com`
pub fn detect_repetition(domain: &str, brand: &str) -> Option<TyposquatMatch> {
    let d = domain.to_lowercase();
    let b = brand.to_lowercase();

    if d == b {
        return None;
    }

    // Pour chaque position dans la marque, dupliquer le char et vérifier
    for i in 0..b.len() {
        let mut candidate = String::with_capacity(b.len() + 1);
        for (j, ch) in b.chars().enumerate() {
            candidate.push(ch);
            if j == i {
                candidate.push(ch); // doublement
            }
        }
        if d == candidate {
            return Some(TyposquatMatch {
                technique: "repetition".to_string(),
                brand: brand.to_string(),
                domain_tested: domain.to_string(),
                confidence: 0.85,
                distance: Some(1),
            });
        }
    }

    None
}

// ── Vowel Swapping ──────────────────────────────────────────────────────────

/// Détecte la substitution de voyelles.
///
/// Ex. : `microsaft` vs `microsoft`, `fecebook` vs `facebook`
pub fn detect_vowel_swap(domain: &str, brand: &str) -> Option<TyposquatMatch> {
    let d = domain.to_lowercase();
    let b = brand.to_lowercase();

    if d.len() != b.len() || d == b {
        return None;
    }

    let d_chars: Vec<char> = d.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();

    let mut vowel_swaps = 0;
    let mut other_diffs = 0;

    if d_chars.len() != b_chars.len() {
        return None;
    }

    for i in 0..d_chars.len() {
        if d_chars[i] != b_chars[i] {
            if VOWELS.contains(&d_chars[i]) && VOWELS.contains(&b_chars[i]) {
                vowel_swaps += 1;
            } else {
                other_diffs += 1;
            }
        }
    }

    if vowel_swaps >= 1 && other_diffs == 0 {
        Some(TyposquatMatch {
            technique: "vowel_swap".to_string(),
            brand: brand.to_string(),
            domain_tested: domain.to_string(),
            confidence: 0.75,
            distance: Some(vowel_swaps),
        })
    } else {
        None
    }
}

// ── Hyphenation ─────────────────────────────────────────────────────────────

/// Détecte l'ajout ou la suppression de tirets dans un nom de domaine.
///
/// Ex. : `micro-soft.com` vs `microsoft.com`, `pay-pal.com` vs `paypal.com`
pub fn detect_hyphenation(domain: &str, brand: &str) -> Option<TyposquatMatch> {
    let d = domain.to_lowercase();
    let b = brand.to_lowercase();

    if d == b {
        return None;
    }

    // Suppression de tous les tirets → comparaison
    let d_no_hyphen: String = d.chars().filter(|c| *c != '-').collect();
    let b_no_hyphen: String = b.chars().filter(|c| *c != '-').collect();

    if d_no_hyphen == b_no_hyphen && d != b {
        Some(TyposquatMatch {
            technique: "hyphenation".to_string(),
            brand: brand.to_string(),
            domain_tested: domain.to_string(),
            confidence: 0.70,
            distance: None,
        })
    } else {
        None
    }
}

// ── Moteur centralisé ───────────────────────────────────────────────────────

/// Lance toutes les stratégies de typosquatting sur un domaine contre une liste de marques.
///
/// Retourne tous les matches triés par confiance décroissante.
pub fn check_all_typosquat(domain: &str, brands: &[&str]) -> Vec<TyposquatMatch> {
    detect_brand_imitations(domain, brands, 2)
}

/// Stratégies spécialisées et distance d'édition, sur la même frontière PSL.
/// Les références exactes sont testées collectivement avant toute stratégie.
pub fn detect_brand_imitations(
    domain: &str,
    brands: &[&str],
    max_distance: usize,
) -> Vec<TyposquatMatch> {
    let host = domain.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty()
        || host.len() > 1012
        || host.chars().count() > 253
        || host.parse::<std::net::IpAddr>().is_ok()
        || crate::visual::is_reference_domain(&host, brands)
    {
        return Vec::new();
    }
    let d_norm = registrable_domain(&host);
    let registrable = d_norm.split('.').next().unwrap_or(&d_norm);
    let prefix = host
        .strip_suffix(&d_norm)
        .unwrap_or("")
        .trim_end_matches('.');

    let mut matches: Vec<TyposquatMatch> = Vec::new();

    for brand_full in brands {
        let brand_norm = normalize_domain(brand_full);
        let brand_base = brand_norm.split('.').next().unwrap_or("").to_string();

        if brand_base.is_empty() {
            continue;
        }
        let start = matches.len();
        // Une référence complète placée dans les sous-domaines d'un autre site.
        if host.starts_with(&format!("{}.", brand_norm))
            || host.contains(&format!(".{}.", brand_norm))
            || prefix.split('.').any(|label| label == brand_base)
        {
            matches.push(TyposquatMatch {
                technique: "deceptive_subdomain".into(),
                brand: brand_norm.clone(),
                domain_tested: host.clone(),
                confidence: 0.90,
                distance: None,
            });
        }

        // TLD squat doit être vérifié même si la base est identique
        // (c'est exactement le cas : même base, TLD différent)
        if let Some(m) = detect_tld_squat(&d_norm, brand_full) {
            matches.push(m);
        }

        if registrable == brand_base {
            continue; // Correspondance exacte de la base — pas de typosquat label
        }

        // Stratégies sur le label (base du domaine)
        if let Some(m) = detect_bitsquat(registrable, &brand_base) {
            matches.push(m);
        }
        if let Some(m) = detect_transposition(registrable, &brand_base) {
            matches.push(m);
        }
        if let Some(m) = detect_repetition(registrable, &brand_base) {
            matches.push(m);
        }
        if let Some(m) = detect_vowel_swap(registrable, &brand_base) {
            matches.push(m);
        }
        if let Some(m) = detect_hyphenation(registrable, &brand_base) {
            matches.push(m);
        }
        if let Some(m) = detect_combosquat(&d_norm, &brand_base) {
            matches.push(m);
        }
        if let Some(m) = detect_doppelganger(&d_norm, brand_full) {
            matches.push(m);
        }

        // Préserve les fautes simples dans un segment (microsft-security.com).
        // Les noms courts ont un seuil réduit pour limiter le bruit.
        for label in std::iter::once(registrable).chain(registrable.split('-')) {
            let shortest = label.chars().count().min(brand_base.chars().count());
            if shortest < 4 || label == brand_base {
                continue;
            }
            let limit = max_distance.min(if shortest == 4 { 1 } else { 2 });
            let distance = levenshtein_distance(label, &brand_base);
            if distance > 0 && distance <= limit {
                matches.push(TyposquatMatch {
                    technique: "edit_distance".into(),
                    brand: brand_norm.clone(),
                    domain_tested: host.clone(),
                    confidence: 0.80,
                    distance: Some(distance),
                });
                break;
            }
        }
        for matched in &mut matches[start..] {
            matched.brand = brand_norm.clone();
            matched.domain_tested = host.clone();
        }
    }

    for matched in &mut matches {
        matched.domain_tested = host.clone();
    }
    // Tri stable : à force et technique égales, conserver la priorité YAML.
    matches.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(
                a.distance
                    .unwrap_or(usize::MAX)
                    .cmp(&b.distance.unwrap_or(usize::MAX)),
            )
            .then(a.technique.cmp(&b.technique))
    });
    matches.dedup();

    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bitsquat_detect() {
        // 'o' (0x6F) -> 'g' (0x67) = bit-flip (XOR = 0x08, 1 bit)
        assert!(detect_bitsquat("micr\x67soft", "microsoft").is_some());
    }

    #[test]
    fn test_bitsquat_no_match() {
        assert!(detect_bitsquat("microsoft", "microsoft").is_none());
        assert!(detect_bitsquat("totallyother", "microsoft").is_none());
    }

    #[test]
    fn test_combosquat_with_keyword() {
        let m = detect_combosquat("microsoft-login.com", "microsoft");
        assert!(m.is_some());
        assert_eq!(m.unwrap().technique, "combosquat");
    }

    #[test]
    fn test_combosquat_suffix() {
        let m = detect_combosquat("paypal-secure.com", "paypal");
        assert!(m.is_some());
    }

    #[test]
    fn test_combosquat_no_match_exact() {
        assert!(detect_combosquat("microsoft.com", "microsoft").is_none());
    }

    #[test]
    fn test_tld_squat() {
        let m = detect_tld_squat("microsoft.co", "microsoft.com");
        assert!(m.is_some());
        assert_eq!(m.unwrap().technique, "tld_squat");
    }

    #[test]
    fn test_tld_squat_same() {
        assert!(detect_tld_squat("microsoft.com", "microsoft.com").is_none());
    }

    #[test]
    fn test_transposition() {
        let m = detect_transposition("mircosoft", "microsoft");
        assert!(m.is_some());
        assert_eq!(m.unwrap().technique, "transposition");
    }

    #[test]
    fn test_transposition_no_match() {
        assert!(detect_transposition("microsoft", "microsoft").is_none());
    }

    #[test]
    fn test_doppelganger() {
        let m = detect_doppelganger("wwwgoogle.com", "google.com");
        assert!(m.is_some());
        assert_eq!(m.unwrap().technique, "doppelganger");
    }

    #[test]
    fn test_doppelganger_mail() {
        let m = detect_doppelganger("mailmicrosoft.com", "microsoft.com");
        assert!(m.is_some());
    }

    #[test]
    fn test_repetition() {
        let m = detect_repetition("gooogle", "google");
        assert!(m.is_some());
        assert_eq!(m.unwrap().technique, "repetition");
    }

    #[test]
    fn test_repetition_paypal() {
        let m = detect_repetition("paypall", "paypal");
        assert!(m.is_some());
    }

    #[test]
    fn test_vowel_swap() {
        let m = detect_vowel_swap("microsaft", "microsoft");
        assert!(m.is_some());
        assert_eq!(m.unwrap().technique, "vowel_swap");
    }

    #[test]
    fn test_hyphenation() {
        let m = detect_hyphenation("micro-soft", "microsoft");
        assert!(m.is_some());
        assert_eq!(m.unwrap().technique, "hyphenation");
    }

    #[test]
    fn test_check_all_typosquat_multi() {
        let brands = &["microsoft.com", "google.com", "paypal.com"];
        let matches = check_all_typosquat("microsoft-login.com", brands);
        assert!(!matches.is_empty());
        // Doit trouver au moins combosquatting
        assert!(matches.iter().any(|m| m.technique == "combosquat"));
    }

    #[test]
    fn test_check_all_typosquat_exact_no_match() {
        let brands = &["google.com"];
        let matches = check_all_typosquat("google.com", brands);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_check_all_typosquat_transposition() {
        let brands = &["paypal.com"];
        let matches = check_all_typosquat("pyapal.com", brands);
        assert!(matches.iter().any(|m| m.technique == "transposition"));
    }

    #[test]
    fn unicode_byte_length_is_not_character_length() {
        assert!(detect_transposition("ab", "é").is_none());
        assert!(detect_vowel_swap("ab", "é").is_none());
    }

    #[test]
    fn real_subdomains_and_regional_references_are_exempt() {
        let brands = &["google.com", "amazon.com", "amazon.fr", "amazon.co.uk"];
        for host in [
            "login.google.com",
            "LOGIN.GOOGLE.COM.",
            "mail.amazon.fr",
            "amazon.fr",
            "login.amazon.co.uk",
        ] {
            assert!(check_all_typosquat(host, brands).is_empty(), "{host}");
        }
        for (host, technique) in [
            ("login-google.com", "combosquat"),
            ("amazon-login.com", "combosquat"),
            ("login.amazon-login.co.uk", "combosquat"),
            ("amaazon.com", "repetition"),
            ("amazon.com.evil.test", "deceptive_subdomain"),
            ("google.com.evil.test", "deceptive_subdomain"),
        ] {
            assert!(
                check_all_typosquat(host, brands)
                    .iter()
                    .any(|m| m.technique == technique),
                "{host}"
            );
        }
        assert!(detect_combosquat("amazonian.test", "amazon").is_none());
        assert!(check_all_typosquat("notgoogle.com", brands)
            .iter()
            .all(|m| m.technique != "combosquat"));
        assert!(check_all_typosquat(&format!("{}.test", "a".repeat(10000)), brands).is_empty());
    }

    #[test]
    fn google_login_variants_and_deceptive_labels_are_detected() {
        let brands = &["google.com", "github.io", "amazonaws.com"];
        for host in [
            "google-login.com",
            "login-google.com",
            "googlelogin.com",
            "logingoogle.com",
        ] {
            assert!(
                check_all_typosquat(host, brands)
                    .iter()
                    .any(|m| m.brand == "google.com" && m.technique == "combosquat"),
                "{host}"
            );
        }
        for host in ["google.attacker.co.uk", "google.attacker.test"] {
            assert!(
                check_all_typosquat(host, brands)
                    .iter()
                    .any(|m| m.brand == "google.com" && m.technique == "deceptive_subdomain"),
                "{host}"
            );
        }
        assert!(!check_all_typosquat("notgoogle.attacker.test", brands)
            .iter()
            .any(|m| m.brand == "google.com" && m.technique == "deceptive_subdomain"));
        for host in ["google-login.github.io", "google-login.s3.amazonaws.com"] {
            assert!(
                check_all_typosquat(host, brands)
                    .iter()
                    .any(|m| m.brand == "google.com" && m.technique == "combosquat"),
                "{host}"
            );
        }
    }
}
