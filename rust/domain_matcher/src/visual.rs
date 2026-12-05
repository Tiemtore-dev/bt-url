//! Comparaison visuelle ciblée des noms et domaines avec Unicode confusables.
//! Les données officielles sont embarquées, sans accès réseau à l'exécution.
//! Ce contrôle n'est pas une implémentation complète de UTS #39/bidiSkeleton.

use std::collections::HashMap;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

const CONFUSABLES: &str = include_str!("../data/confusables.txt");

#[derive(Debug, Clone, PartialEq)]
pub struct VisualMatch {
    pub reference: String,
    pub key: String,
    pub characters: Vec<(String, String)>,
}

fn mapping() -> &'static HashMap<char, String> {
    static MAPPING: OnceLock<HashMap<char, String>> = OnceLock::new();
    MAPPING.get_or_init(|| {
        CONFUSABLES
            .lines()
            .filter_map(|line| {
                let data = line.split('#').next()?.trim();
                if data.is_empty() {
                    return None;
                }
                let mut parts = data.split(';');
                let source = u32::from_str_radix(parts.next()?.trim(), 16).ok()?;
                let target: Option<String> = parts
                    .next()?
                    .split_whitespace()
                    .map(|code| char::from_u32(u32::from_str_radix(code, 16).ok()?))
                    .collect();
                Some((char::from_u32(source)?, target?))
            })
            .collect()
    })
}

/// Même clé visuelle des deux côtés, y compris les confusables ASCII (m → rn).
pub fn visual_key(text: &str) -> String {
    let mut key = String::new();
    for character in text.nfd() {
        if let Some(replacement) = mapping().get(&character) {
            key.push_str(replacement);
        } else {
            key.push(character);
        }
    }
    key.nfd().collect::<String>().to_lowercase()
}

fn proof(reference: &str, candidate: &str) -> VisualMatch {
    let characters = candidate
        .chars()
        .filter_map(|character| {
            let target = mapping().get(&character)?;
            Some((character.to_string(), target.clone()))
        })
        .take(12)
        .collect();
    VisualMatch {
        reference: reference.to_string(),
        key: visual_key(candidate),
        characters,
    }
}

/// L'hôte est déjà décodé IDNA par la couche de parsing Python existante.
pub fn is_reference_domain(host: &str, references: &[&str]) -> bool {
    reference_domain(host, references).is_some()
}

/// Référence exacte la plus spécifique, dans la même frontière de contrôle PSL.
/// Le domaine d'un hébergeur ne doit pas exempter tous ses locataires.
pub fn reference_domain(host: &str, references: &[&str]) -> Option<String> {
    let observed = host.trim().trim_end_matches('.').to_lowercase();
    if observed.is_empty() || observed.chars().count() > 253 {
        return None;
    }
    let registrable = crate::domains::registrable_domain(&observed);
    references
        .iter()
        .map(|reference| reference.trim().trim_end_matches('.').to_lowercase())
        .filter(|reference| {
            !reference.is_empty()
                && (observed == *reference || observed.ends_with(&format!(".{reference}")))
                && (*reference == registrable || reference.ends_with(&format!(".{registrable}")))
        })
        .max_by_key(String::len)
}

pub fn match_visual_domain(host: &str, references: &[&str]) -> Option<VisualMatch> {
    let observed = host.trim().trim_end_matches('.').to_lowercase();
    if observed.is_empty() || observed.chars().count() > 253 {
        return None;
    }
    if is_reference_domain(&observed, references) {
        return None;
    }
    let labels: Vec<(&str, String)> = observed
        .split('.')
        .map(|label| (label, visual_key(label)))
        .collect();
    for reference in references {
        let target = reference.split('.').next().unwrap_or(reference);
        let target_key = visual_key(target);
        for (label, key) in &labels {
            if key == &target_key && label.to_lowercase() != target.to_lowercase() {
                return Some(proof(reference, label));
            }
        }
    }
    None
}

fn is_word(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

fn contains_word(text: &str, word: &str) -> bool {
    !word.is_empty()
        && text.match_indices(word).any(|(index, matched)| {
            let before = text[..index].chars().next_back();
            let after = text[index + matched.len()..].chars().next();
            !before.is_some_and(is_word) && !after.is_some_and(is_word)
        })
}

/// Les références contiennent les noms explicites et leur domaine configuré.
pub fn match_visual_display(display: &str, references: &[(&str, &str)]) -> Option<VisualMatch> {
    if display.is_empty() || display.chars().count() > 2048 {
        return None;
    }
    let key = visual_key(display);
    for (name, domain) in references {
        if name.chars().count() < 4 {
            continue;
        }
        let mut letters = name.chars();
        let title = letters
            .next()
            .map(|first| first.to_uppercase().collect::<String>() + letters.as_str())
            .unwrap_or_default();
        if (contains_word(&key, &visual_key(name)) || contains_word(&key, &visual_key(&title)))
            && !contains_word(&display.to_lowercase(), &name.to_lowercase())
        {
            return Some(proof(domain, display));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_data_is_loaded() {
        assert!(mapping().len() > 6000);
        assert!(CONFUSABLES.contains("# Version: 18.0.0"));
    }

    #[test]
    fn cyrillic_and_whole_script_matches() {
        for (observed, target) in [("pаypal.com", "paypal.com"), ("аррӏе.com", "apple.com")] {
            let result = match_visual_domain(observed, &[target]).unwrap();
            assert_eq!(result.reference, target);
            assert!(!result.characters.is_empty());
        }
    }

    #[test]
    fn legitimate_and_unrelated_names_are_not_matches() {
        for observed in [
            "paypal.com",
            "mail.paypal.com",
            "PAYPAL.COM.",
            "bücher.de",
            "пример.рф",
        ] {
            assert!(match_visual_domain(observed, &["paypal.com", "apple.com"]).is_none());
        }
        assert!(
            match_visual_display("Microsoft Support", &[("Microsoft", "microsoft.com")]).is_none()
        );
    }

    #[test]
    fn mixed_case_display_name_and_word_boundaries() {
        assert!(
            match_visual_display("Support Μicrosoft", &[("microsoft", "microsoft.com")]).is_some()
        );
        assert!(
            match_visual_display("Support Μicrosoft", &[("Microsoft", "microsoft.com")]).is_some()
        );
        assert!(match_visual_display("Μicrosoftish", &[("Microsoft", "microsoft.com")]).is_none());
    }

    #[test]
    fn ascii_and_domain_boundary() {
        assert!(match_visual_domain("rnicrosoft.com", &["microsoft.com"]).is_some());
        assert!(match_visual_domain("pаypal.com.attacker.test", &["paypal.com"]).is_some());
        assert!(!is_reference_domain("evilpaypal.com", &["paypal.com"]));
        assert!(!is_reference_domain(
            "paypal.com.attacker.test",
            &["paypal.com"]
        ));
    }

    #[test]
    fn canonical_decomposition_is_symmetric() {
        assert_eq!(visual_key("é"), visual_key("e\u{301}"));
        assert_eq!(visual_key("microsoft"), visual_key("rnicrosoft"));
    }

    #[test]
    fn reference_exemptions_respect_hosted_tenant_boundaries() {
        let references = &["github.io", "amazonaws.com", "paypal.com"];
        for host in ["paypal-login.github.io", "paypal-login.s3.amazonaws.com"] {
            assert!(!is_reference_domain(host, references), "{host}");
        }
        for host in ["github.io", "amazonaws.com", "login.paypal.com"] {
            assert!(is_reference_domain(host, references), "{host}");
        }
        assert_eq!(
            reference_domain("login.mail.paypal.com", &["paypal.com", "mail.paypal.com"]),
            Some("mail.paypal.com".into())
        );
    }
}
