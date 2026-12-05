//! Logique de comparaison de domaines — pure Rust, sans dépendance Python.
//!
//! Cette couche est testée unitairement via `cargo test` et consommée
//! par les bindings PyO3 (`python.rs`) pour l'intégration Python.

use strsim::{jaro_winkler, levenshtein};

/// Résultat d'une comparaison domaine ↔ référence.
#[derive(Debug, Clone, PartialEq)]
pub struct DomainMatch {
    pub reference: String,
    pub levenshtein_distance: usize,
    pub jaro_winkler_similarity: f64,
}

/// Normalise un domaine : minuscules, suppression du préfixe `www.`.
pub fn normalize_domain(input: &str) -> String {
    let s = input.trim().to_lowercase();
    s.strip_prefix("www.").unwrap_or(&s).to_string()
}

/// Distance de Levenshtein entre deux chaînes UTF-8.
pub fn levenshtein_distance(a: &str, b: &str) -> usize {
    levenshtein(a, b)
}

/// Similarité Jaro-Winkler (0.0 = différent, 1.0 = identique).
pub fn jaro_winkler_similarity(a: &str, b: &str) -> f64 {
    jaro_winkler(a, b)
}

/// Cherche les références à distance Levenshtein ≤ `max_distance`.
/// Résultats triés par distance croissante, puis Jaro-Winkler décroissant.
pub fn find_similar_domains(
    domain: &str,
    references: &[&str],
    max_distance: usize,
) -> Vec<DomainMatch> {
    let normalized = normalize_domain(domain);
    if normalized.is_empty() || references.is_empty() {
        return Vec::new();
    }

    let mut matches: Vec<DomainMatch> = references
        .iter()
        .map(|r| {
            let ref_norm = normalize_domain(r);
            let dist = levenshtein_distance(&normalized, &ref_norm);
            let jw = jaro_winkler_similarity(&normalized, &ref_norm);
            DomainMatch {
                reference: ref_norm,
                levenshtein_distance: dist,
                jaro_winkler_similarity: jw,
            }
        })
        .filter(|m| m.levenshtein_distance <= max_distance)
        .collect();

    matches.sort_by(|a, b| {
        a.levenshtein_distance.cmp(&b.levenshtein_distance).then(
            b.jaro_winkler_similarity
                .partial_cmp(&a.jaro_winkler_similarity)
                .unwrap_or(std::cmp::Ordering::Equal),
        )
    });

    matches
}

/// Distance Levenshtein minimale vers une liste de références.
pub fn min_levenshtein_to_references(domain: &str, references: &[&str]) -> usize {
    let normalized = normalize_domain(domain);
    if normalized.is_empty() || references.is_empty() {
        return usize::MAX;
    }

    references
        .iter()
        .map(|r| levenshtein_distance(&normalized, &normalize_domain(r)))
        .min()
        .unwrap_or(usize::MAX)
}

/// Compare deux chaînes d'identité (nom affiché, marque, etc.).
pub fn compare_identity_strings(a: &str, b: &str) -> (usize, f64) {
    let na = a.trim().to_lowercase();
    let nb = b.trim().to_lowercase();
    (
        levenshtein_distance(&na, &nb),
        jaro_winkler_similarity(&na, &nb),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_domain() {
        assert_eq!(normalize_domain("WWW.Microsoft.COM"), "microsoft.com");
        assert_eq!(normalize_domain("  example.org  "), "example.org");
    }

    #[test]
    fn test_levenshtein_identical() {
        assert_eq!(levenshtein_distance("microsoft.com", "microsoft.com"), 0);
    }

    #[test]
    fn test_levenshtein_typosquat() {
        assert_eq!(levenshtein_distance("microsft.com", "microsoft.com"), 1);
    }

    #[test]
    fn test_find_similar_domains() {
        let refs = ["microsoft.com", "google.com", "apple.com"];
        let matches = find_similar_domains("microsft.com", &refs, 2);
        assert!(!matches.is_empty());
        assert_eq!(matches[0].reference, "microsoft.com");
        assert!(matches[0].levenshtein_distance <= 2);
    }

    #[test]
    fn test_find_similar_no_match() {
        let refs = ["microsoft.com", "google.com"];
        let matches = find_similar_domains("totally-different.xyz", &refs, 2);
        assert!(matches.is_empty());
    }

    #[test]
    fn test_min_levenshtein() {
        let refs = ["contoso.com", "fabrikam.com"];
        assert_eq!(min_levenshtein_to_references("contos0.com", &refs), 1);
    }

    #[test]
    fn test_jaro_winkler_high_for_similar() {
        assert!(jaro_winkler_similarity("microsoft", "microsft") > 0.9);
    }
}
