//! Bindings PyO3 — exposent le module `domain_matcher` à Python.
//!
//! Compilé uniquement avec la feature `extension-module` (maturin).

use pyo3::prelude::*;
use pyo3::types::PyList;

use crate::matcher::{
    compare_identity_strings, find_similar_domains, jaro_winkler_similarity, levenshtein_distance,
    min_levenshtein_to_references, normalize_domain,
};

use crate::typosquat;

/// Enregistre toutes les fonctions exposées au module Python.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(levenshtein_distance_py, m)?)?;
    m.add_function(wrap_pyfunction!(jaro_winkler_similarity_py, m)?)?;
    m.add_function(wrap_pyfunction!(find_similar_domains_py, m)?)?;
    m.add_function(wrap_pyfunction!(min_levenshtein_to_references_py, m)?)?;
    m.add_function(wrap_pyfunction!(compare_identity_strings_py, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_domain_py, m)?)?;
    m.add_function(wrap_pyfunction!(visual_key_py, m)?)?;
    m.add_function(wrap_pyfunction!(match_visual_domain_py, m)?)?;
    m.add_function(wrap_pyfunction!(match_visual_display_py, m)?)?;
    m.add_function(wrap_pyfunction!(is_reference_domain_py, m)?)?;
    m.add_function(wrap_pyfunction!(reference_domain_py, m)?)?;
    m.add_function(wrap_pyfunction!(registrable_domain_py, m)?)?;
    m.add_function(wrap_pyfunction!(has_registrable_domain_py, m)?)?;
    // Typosquatting
    m.add_function(wrap_pyfunction!(check_all_typosquat_py, m)?)?;
    m.add_function(wrap_pyfunction!(detect_bitsquat_py, m)?)?;
    m.add_function(wrap_pyfunction!(detect_combosquat_py, m)?)?;
    m.add_function(wrap_pyfunction!(detect_tld_squat_py, m)?)?;
    m.add_function(wrap_pyfunction!(detect_transposition_py, m)?)?;
    m.add_function(wrap_pyfunction!(detect_doppelganger_py, m)?)?;
    m.add_function(wrap_pyfunction!(detect_repetition_py, m)?)?;
    m.add_function(wrap_pyfunction!(detect_vowel_swap_py, m)?)?;
    m.add_function(wrap_pyfunction!(detect_hyphenation_py, m)?)?;
    Ok(())
}

#[pyfunction]
#[pyo3(name = "levenshtein_distance", signature = (a, b))]
fn levenshtein_distance_py(a: &str, b: &str) -> usize {
    levenshtein_distance(a, b)
}

#[pyfunction]
#[pyo3(name = "jaro_winkler_similarity", signature = (a, b))]
fn jaro_winkler_similarity_py(a: &str, b: &str) -> f64 {
    jaro_winkler_similarity(a, b)
}

#[pyfunction]
#[pyo3(name = "find_similar_domains", signature = (domain, references, max_distance=2))]
fn find_similar_domains_py(
    domain: &str,
    references: &Bound<'_, PyList>,
    max_distance: usize,
) -> PyResult<Vec<(String, usize, f64)>> {
    let refs: Vec<String> = references.extract()?;
    let ref_slices: Vec<&str> = refs.iter().map(|s| s.as_str()).collect();
    Ok(find_similar_domains(domain, &ref_slices, max_distance)
        .into_iter()
        .map(|m| {
            (
                m.reference,
                m.levenshtein_distance,
                m.jaro_winkler_similarity,
            )
        })
        .collect())
}

#[pyfunction]
#[pyo3(name = "min_levenshtein_to_references", signature = (domain, references))]
fn min_levenshtein_to_references_py(
    domain: &str,
    references: &Bound<'_, PyList>,
) -> PyResult<usize> {
    let refs: Vec<String> = references.extract()?;
    let ref_slices: Vec<&str> = refs.iter().map(|s| s.as_str()).collect();
    Ok(min_levenshtein_to_references(domain, &ref_slices))
}

#[pyfunction]
#[pyo3(name = "compare_identity_strings", signature = (a, b))]
fn compare_identity_strings_py(a: &str, b: &str) -> (usize, f64) {
    compare_identity_strings(a, b)
}

#[pyfunction]
#[pyo3(name = "normalize_domain")]
fn normalize_domain_py(domain: &str) -> String {
    normalize_domain(domain)
}

type VisualProof = (String, String, Vec<(String, String)>);

#[pyfunction]
#[pyo3(name = "registrable_domain")]
fn registrable_domain_py(host: &str) -> String {
    crate::domains::registrable_domain(host)
}

#[pyfunction]
#[pyo3(name = "has_registrable_domain")]
fn has_registrable_domain_py(host: &str) -> bool {
    psl::domain_str(host).is_some()
}

#[pyfunction]
#[pyo3(name = "is_reference_domain")]
fn is_reference_domain_py(host: &str, references: Vec<String>) -> bool {
    let references: Vec<&str> = references.iter().map(String::as_str).collect();
    crate::visual::is_reference_domain(host, &references)
}

fn visual_proof(result: crate::visual::VisualMatch) -> VisualProof {
    (result.reference, result.key, result.characters)
}

#[pyfunction]
#[pyo3(name = "reference_domain")]
fn reference_domain_py(host: &str, references: Vec<String>) -> Option<String> {
    let references: Vec<&str> = references.iter().map(String::as_str).collect();
    crate::visual::reference_domain(host, &references)
}

#[pyfunction]
#[pyo3(name = "visual_key")]
fn visual_key_py(text: &str) -> String {
    crate::visual::visual_key(text)
}

#[pyfunction]
#[pyo3(name = "match_visual_domain")]
fn match_visual_domain_py(host: &str, references: Vec<String>) -> Option<VisualProof> {
    let references: Vec<&str> = references.iter().map(String::as_str).collect();
    crate::visual::match_visual_domain(host, &references).map(visual_proof)
}

#[pyfunction]
#[pyo3(name = "match_visual_display")]
fn match_visual_display_py(
    display: &str,
    references: Vec<(String, String)>,
) -> Option<VisualProof> {
    let references: Vec<(&str, &str)> = references
        .iter()
        .map(|(name, domain)| (name.as_str(), domain.as_str()))
        .collect();
    crate::visual::match_visual_display(display, &references).map(visual_proof)
}

// ── Typosquatting bindings ───────────────────────────────────────────────────

/// Convertit un TyposquatMatch en tuple Python (technique, brand, domain, confidence, distance)
type TyposquatProof = (String, String, String, f64, Option<usize>);

fn match_to_tuple(m: &typosquat::TyposquatMatch) -> TyposquatProof {
    (
        m.technique.clone(),
        m.brand.clone(),
        m.domain_tested.clone(),
        m.confidence,
        m.distance,
    )
}

#[pyfunction]
#[pyo3(name = "check_all_typosquat", signature = (domain, brands, max_distance=2))]
fn check_all_typosquat_py(
    domain: &str,
    brands: &Bound<'_, PyList>,
    max_distance: usize,
) -> PyResult<Vec<TyposquatProof>> {
    let brand_list: Vec<String> = brands.extract()?;
    let brand_slices: Vec<&str> = brand_list.iter().map(|s| s.as_str()).collect();
    Ok(
        typosquat::detect_brand_imitations(domain, &brand_slices, max_distance)
            .iter()
            .map(match_to_tuple)
            .collect(),
    )
}

#[pyfunction]
#[pyo3(name = "detect_bitsquat", signature = (domain, brand))]
fn detect_bitsquat_py(
    domain: &str,
    brand: &str,
) -> Option<(String, String, String, f64, Option<usize>)> {
    typosquat::detect_bitsquat(domain, brand)
        .as_ref()
        .map(match_to_tuple)
}

#[pyfunction]
#[pyo3(name = "detect_combosquat", signature = (domain, brand))]
fn detect_combosquat_py(
    domain: &str,
    brand: &str,
) -> Option<(String, String, String, f64, Option<usize>)> {
    typosquat::detect_combosquat(domain, brand)
        .as_ref()
        .map(match_to_tuple)
}

#[pyfunction]
#[pyo3(name = "detect_tld_squat", signature = (domain, brand_full))]
fn detect_tld_squat_py(
    domain: &str,
    brand_full: &str,
) -> Option<(String, String, String, f64, Option<usize>)> {
    typosquat::detect_tld_squat(domain, brand_full)
        .as_ref()
        .map(match_to_tuple)
}

#[pyfunction]
#[pyo3(name = "detect_transposition", signature = (domain, brand))]
fn detect_transposition_py(
    domain: &str,
    brand: &str,
) -> Option<(String, String, String, f64, Option<usize>)> {
    typosquat::detect_transposition(domain, brand)
        .as_ref()
        .map(match_to_tuple)
}

#[pyfunction]
#[pyo3(name = "detect_doppelganger", signature = (domain, brand_full))]
fn detect_doppelganger_py(
    domain: &str,
    brand_full: &str,
) -> Option<(String, String, String, f64, Option<usize>)> {
    typosquat::detect_doppelganger(domain, brand_full)
        .as_ref()
        .map(match_to_tuple)
}

#[pyfunction]
#[pyo3(name = "detect_repetition", signature = (domain, brand))]
fn detect_repetition_py(
    domain: &str,
    brand: &str,
) -> Option<(String, String, String, f64, Option<usize>)> {
    typosquat::detect_repetition(domain, brand)
        .as_ref()
        .map(match_to_tuple)
}

#[pyfunction]
#[pyo3(name = "detect_vowel_swap", signature = (domain, brand))]
fn detect_vowel_swap_py(
    domain: &str,
    brand: &str,
) -> Option<(String, String, String, f64, Option<usize>)> {
    typosquat::detect_vowel_swap(domain, brand)
        .as_ref()
        .map(match_to_tuple)
}

#[pyfunction]
#[pyo3(name = "detect_hyphenation", signature = (domain, brand))]
fn detect_hyphenation_py(
    domain: &str,
    brand: &str,
) -> Option<(String, String, String, f64, Option<usize>)> {
    typosquat::detect_hyphenation(domain, brand)
        .as_ref()
        .map(match_to_tuple)
}
