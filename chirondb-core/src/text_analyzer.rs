//! BM25 text analysis. One analyzer per collection, fixed at creation, runs
//! on both indexed payload text and the query so their terms always agree.
//!
//! `standard` is the original behavior: split on non-alphanumeric characters
//! and ASCII-lowercase. `english` follows Lucene's `EnglishAnalyzer` shape:
//! possessive `'s` removal, Unicode lowercase, diacritic folding, the Lucene
//! English stop set, and the Snowball English (Porter2) stemmer.
use crate::model::TextAnalyzer;
use rust_stemmers::{Algorithm, Stemmer};
use std::sync::OnceLock;
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

/// Lucene `EnglishAnalyzer.ENGLISH_STOP_WORDS_SET`.
const ENGLISH_STOP_WORDS: [&str; 33] = [
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "if", "in", "into", "is", "it",
    "no", "not", "of", "on", "or", "such", "that", "the", "their", "then", "there", "these",
    "they", "this", "to", "was", "will", "with",
];

fn english_stemmer() -> &'static Stemmer {
    static STEMMER: OnceLock<Stemmer> = OnceLock::new();
    STEMMER.get_or_init(|| Stemmer::create(Algorithm::English))
}

/// The terms `text` contributes under `analyzer`, in text order.
pub(crate) fn analyze(analyzer: TextAnalyzer, text: &str) -> Vec<String> {
    match analyzer {
        TextAnalyzer::Standard => crate::filter::tokenize(text),
        TextAnalyzer::English => english(text),
    }
}

fn is_apostrophe(character: char) -> bool {
    matches!(character, '\'' | '\u{2019}')
}

fn english(text: &str) -> Vec<String> {
    let stemmer = english_stemmer();
    let mut terms = Vec::new();
    // Apostrophes stay inside a token so "policy's" is one word, as in
    // Lucene's StandardTokenizer; the possessive is then dropped.
    for raw in
        text.split(|character: char| !(character.is_alphanumeric() || is_apostrophe(character)))
    {
        let raw = raw.trim_matches(is_apostrophe);
        if raw.is_empty() {
            continue;
        }
        let lowered = raw.to_lowercase();
        let without_possessive = lowered
            .strip_suffix("'s")
            .or_else(|| lowered.strip_suffix("\u{2019}s"))
            .unwrap_or(&lowered);
        let folded: String = without_possessive
            .nfkd()
            .filter(|character| !is_combining_mark(*character) && !is_apostrophe(*character))
            .collect();
        // Folding can expose separators (e.g. compatibility forms); split again.
        for token in folded.split(|character: char| !character.is_alphanumeric()) {
            if token.is_empty() || ENGLISH_STOP_WORDS.contains(&token) {
                continue;
            }
            terms.push(stemmer.stem(token).into_owned());
        }
    }
    terms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_is_the_original_tokenizer() {
        assert_eq!(
            analyze(TextAnalyzer::Standard, "The Refund-Policies of ACME's café"),
            ["the", "refund", "policies", "of", "acme", "s", "café"]
        );
    }

    #[test]
    fn english_stems_folds_and_drops_stop_words() {
        assert_eq!(
            analyze(
                TextAnalyzer::English,
                "The Refund-Policies of ACME's Café: running, ran; connections"
            ),
            ["refund", "polici", "acm", "cafe", "run", "ran", "connect"]
        );
        // Query and document forms meet on the same stem.
        assert_eq!(
            analyze(TextAnalyzer::English, "policy"),
            analyze(TextAnalyzer::English, "policies")
        );
        assert!(analyze(TextAnalyzer::English, "the and of").is_empty());
        assert_eq!(
            analyze(TextAnalyzer::English, "naïve résumé"),
            ["naiv", "resum"]
        );
    }
}
