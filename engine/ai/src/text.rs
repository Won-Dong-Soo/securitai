//! TF-IDF inference that reproduces the exported sklearn `TfidfVectorizer`.
//!
//! Only the inference path is implemented: no fitting, no vocabulary pruning, no
//! re-training. The vocabulary and the IDF vector come from the bundle, so the
//! terms and weights are exactly those of the trained model.

use std::collections::HashMap;

/// A frozen TF-IDF vectorizer.
#[derive(Debug)]
pub struct Vectorizer {
    terms: Vec<String>,
    index: HashMap<String, u32>,
    idf: Vec<f64>,
    min_n: usize,
    max_n: usize,
    lowercase: bool,
    sublinear_tf: bool,
    normalize_l2: bool,
}

impl Vectorizer {
    pub fn new(
        terms: Vec<String>,
        idf: Vec<f64>,
        ngram: (usize, usize),
        lowercase: bool,
        sublinear_tf: bool,
        norm: &str,
    ) -> Result<Self, String> {
        if terms.len() != idf.len() {
            return Err(format!(
                "vocabulary has {} terms but the idf vector has {} entries",
                terms.len(),
                idf.len()
            ));
        }
        if ngram.0 == 0 || ngram.1 < ngram.0 {
            return Err(format!("invalid ngram range {ngram:?}"));
        }
        let index = terms
            .iter()
            .enumerate()
            .map(|(position, term)| (term.clone(), position as u32))
            .collect();
        Ok(Self {
            terms,
            index,
            idf,
            min_n: ngram.0,
            max_n: ngram.1,
            lowercase,
            sublinear_tf,
            normalize_l2: norm == "l2",
        })
    }

    pub fn len(&self) -> usize {
        self.terms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    pub fn term(&self, index: u32) -> Option<&str> {
        self.terms.get(index as usize).map(String::as_str)
    }

    /// Transforms one document into `(feature index, weight)` pairs sorted by
    /// index. Terms outside the frozen vocabulary are ignored, exactly like
    /// `transform` on a fitted vectorizer.
    pub fn transform(&self, document: &str) -> Vec<(u32, f64)> {
        let lowered;
        let text = if self.lowercase {
            lowered = document.to_lowercase();
            lowered.as_str()
        } else {
            document
        };
        self.transform_tokens(&tokenize(text))
    }

    fn transform_tokens(&self, tokens: &[&str]) -> Vec<(u32, f64)> {
        if tokens.is_empty() {
            return Vec::new();
        }
        let mut counts: HashMap<u32, f64> = HashMap::new();
        for n in self.min_n..=self.max_n.min(tokens.len()) {
            for window in tokens.windows(n) {
                // Unigrams avoid building a String per token; longer n-grams
                // are joined with the single space sklearn uses.
                let joined;
                let term: &str = if n == 1 {
                    window[0]
                } else {
                    joined = window.join(" ");
                    &joined
                };
                if let Some(&index) = self.index.get(term) {
                    *counts.entry(index).or_insert(0.0) += 1.0;
                }
            }
        }
        let mut vector: Vec<(u32, f64)> = counts
            .into_iter()
            .map(|(index, count)| {
                let tf = if self.sublinear_tf {
                    1.0 + count.ln()
                } else {
                    count
                };
                (index, tf * self.idf[index as usize])
            })
            .collect();
        vector.sort_unstable_by_key(|(index, _)| *index);
        if self.normalize_l2 {
            let norm = vector
                .iter()
                .map(|(_, value)| value * value)
                .sum::<f64>()
                .sqrt();
            if norm > 0.0 {
                for (_, value) in vector.iter_mut() {
                    *value /= norm;
                }
            }
        }
        vector
    }
}

/// Splits text like sklearn's default `(?u)\b\w\w+\b` token pattern: runs of
/// word characters that are at least two characters long.
pub fn tokenize(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut length = 0usize;
    for (offset, ch) in text.char_indices() {
        if is_word_char(ch) {
            if start.is_none() {
                start = Some(offset);
            }
            length += 1;
        } else if let Some(begin) = start.take() {
            if length >= 2 {
                tokens.push(&text[begin..offset]);
            }
            length = 0;
        }
    }
    if let Some(begin) = start {
        if length >= 2 {
            tokens.push(&text[begin..]);
        }
    }
    tokens
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_matches_the_sklearn_pattern() {
        assert_eq!(tokenize("GET /a?id=1 HTTP/1.1"), vec!["GET", "id", "HTTP"]);
        assert_eq!(tokenize("a bb ccc"), vec!["bb", "ccc"]);
        assert_eq!(
            tokenize("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10_3)"),
            vec!["Mozilla", "Macintosh", "Intel", "Mac", "OS", "10_10_3"]
        );
        assert!(tokenize("!@#$ %^&*").is_empty());
    }

    #[test]
    fn unigrams_and_bigrams_are_looked_up_in_the_frozen_vocabulary() {
        let vectorizer = Vectorizer::new(
            vec![
                "hello".to_string(),
                "hello world".to_string(),
                "world".to_string(),
            ],
            vec![1.0, 2.0, 1.0],
            (1, 2),
            true,
            false,
            "l2",
        )
        .unwrap();
        let vector = vectorizer.transform("Hello world");
        // tf = 1 for every term, so the raw weights are the idf values and the
        // L2 norm is sqrt(1 + 4 + 1).
        let norm = 6.0f64.sqrt();
        assert_eq!(vector.len(), 3);
        assert!((vector[0].1 - 1.0 / norm).abs() < 1e-12);
        assert!((vector[1].1 - 2.0 / norm).abs() < 1e-12);
        assert!((vector[2].1 - 1.0 / norm).abs() < 1e-12);
    }

    #[test]
    fn sublinear_tf_and_l2_normalisation_keep_the_unit_norm() {
        let vectorizer = Vectorizer::new(
            vec!["spam".to_string()],
            vec![1.5],
            (1, 1),
            true,
            true,
            "l2",
        )
        .unwrap();
        let vector = vectorizer.transform("spam spam spam");
        assert_eq!(vector.len(), 1);
        assert!((vector[0].1 - 1.0).abs() < 1e-12);
    }

    #[test]
    fn unknown_terms_produce_an_empty_vector() {
        let vectorizer = Vectorizer::new(
            vec!["known".to_string()],
            vec![1.0],
            (1, 2),
            true,
            true,
            "l2",
        )
        .unwrap();
        assert!(vectorizer.transform("nothing here matches").is_empty());
    }
}
