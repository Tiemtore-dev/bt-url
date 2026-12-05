//! Crate `domain_matcher` — comparaison haute performance de domaines.
//!
//! - `matcher` : logique Rust pure (`cargo test` sans Python)
//! - `typosquat` : détection avancée de typosquatting (8 stratégies)
//! - `python`  : bindings PyO3 (feature `extension-module`, build maturin)

pub mod domains;
pub mod matcher;
pub mod typosquat;
pub mod visual;

pub use matcher::{
    compare_identity_strings, find_similar_domains, jaro_winkler_similarity, levenshtein_distance,
    min_levenshtein_to_references, normalize_domain, DomainMatch,
};

pub use typosquat::{
    check_all_typosquat, detect_bitsquat, detect_combosquat, detect_doppelganger,
    detect_hyphenation, detect_repetition, detect_tld_squat, detect_transposition,
    detect_vowel_swap, TyposquatMatch,
};

#[cfg(feature = "extension-module")]
mod python;

#[cfg(feature = "extension-module")]
use pyo3::prelude::*;

/// Point d'entrée PyO3 — requis par maturin.
#[cfg(feature = "extension-module")]
#[pymodule]
fn domain_matcher(m: &Bound<'_, PyModule>) -> PyResult<()> {
    python::register(m)
}
