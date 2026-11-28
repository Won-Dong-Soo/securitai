//! One-vs-rest logistic regression inference.
//!
//! The exported model is `OneVsRestClassifier(LogisticRegression)` with one
//! coefficient row per class. Scoring is therefore 14 independent dot products
//! plus intercepts; `predict` picks the largest score, and each class's
//! probability is its own sigmoid (they do not sum to one, as in sklearn).

/// A frozen one-vs-rest logistic regression.
///
/// sklearn normalises the per-class sigmoids to a row sum only when the
/// classifier was fitted on single-label multiclass targets. A multilabel
/// model (like the shipped 14-class one) returns the raw sigmoids instead, so
/// the bundle records which behaviour the trained model used.
#[derive(Debug)]
pub struct Logistic {
    classes: Vec<i64>,
    labels: Vec<String>,
    n_features: usize,
    coef: Vec<f64>,
    intercept: Vec<f64>,
    normalize_row: bool,
}

impl Logistic {
    pub fn new(
        classes: Vec<i64>,
        labels: Vec<String>,
        n_features: usize,
        coef: Vec<f64>,
        intercept: Vec<f64>,
        normalize_row: bool,
    ) -> Result<Self, String> {
        if classes.len() != labels.len() {
            return Err(format!(
                "{} classes but {} labels",
                classes.len(),
                labels.len()
            ));
        }
        if intercept.len() != classes.len() {
            return Err(format!(
                "{} classes but {} intercepts",
                classes.len(),
                intercept.len()
            ));
        }
        let expected = classes.len().saturating_mul(n_features);
        if coef.len() != expected {
            return Err(format!(
                "coefficient matrix has {} values, expected {expected}",
                coef.len()
            ));
        }
        Ok(Self {
            classes,
            labels,
            n_features,
            coef,
            intercept,
            normalize_row,
        })
    }

    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    pub fn classes(&self) -> &[i64] {
        &self.classes
    }

    pub fn n_features(&self) -> usize {
        self.n_features
    }

    /// Raw decision values, one per class, in class order.
    pub fn scores(&self, features: &[(u32, f64)]) -> Vec<f64> {
        let mut scores = self.intercept.clone();
        for &(index, value) in features {
            let index = index as usize;
            if index >= self.n_features || value == 0.0 {
                continue;
            }
            for (position, score) in scores.iter_mut().enumerate() {
                *score += self.coef[position * self.n_features + index] * value;
            }
        }
        scores
    }

    pub fn probabilities(&self, features: &[(u32, f64)]) -> Vec<f64> {
        let mut probabilities: Vec<f64> = self.scores(features).into_iter().map(sigmoid).collect();
        if self.normalize_row {
            let total: f64 = probabilities.iter().sum();
            if total > 0.0 {
                for probability in probabilities.iter_mut() {
                    *probability /= total;
                }
            }
        }
        probabilities
    }

    pub fn predict(&self, features: &[(u32, f64)]) -> usize {
        let scores = self.scores(features);
        argmax(&scores)
    }

    /// Index of the "normal" class, used to turn probabilities into a risk
    /// score. Falls back to class 0 when the label list does not identify it.
    pub fn normal_index(&self) -> usize {
        self.labels
            .iter()
            .position(|label| label.trim_start().starts_with("000"))
            .or_else(|| self.classes.iter().position(|class| *class == 0))
            .unwrap_or(0)
    }
}

pub fn sigmoid(value: f64) -> f64 {
    if value >= 0.0 {
        1.0 / (1.0 + (-value).exp())
    } else {
        let exp = value.exp();
        exp / (1.0 + exp)
    }
}

pub fn argmax(values: &[f64]) -> usize {
    let mut best = 0usize;
    for (index, value) in values.iter().enumerate() {
        if *value > values[best] {
            best = index;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny() -> Logistic {
        // Two classes, two features, no bias.
        Logistic::new(
            vec![0, 1],
            vec![
                "000 - Normal".to_string(),
                "066 - SQL Injection".to_string(),
            ],
            2,
            vec![1.0, 0.0, 0.0, 2.0],
            vec![0.0, 0.0],
            false,
        )
        .unwrap()
    }

    #[test]
    fn scores_are_dot_products_per_class() {
        let model = tiny();
        let scores = model.scores(&[(0, 2.0), (1, 3.0)]);
        assert_eq!(scores, vec![2.0, 6.0]);
    }

    #[test]
    fn prediction_picks_the_largest_score_and_normal_index_is_found() {
        let model = tiny();
        assert_eq!(model.predict(&[(0, 2.0), (1, 3.0)]), 1);
        assert_eq!(model.predict(&[(0, 5.0)]), 0);
        assert_eq!(model.normal_index(), 0);
    }

    #[test]
    fn sigmoid_is_stable_at_the_extremes() {
        assert!((sigmoid(0.0) - 0.5).abs() < 1e-12);
        assert_eq!(sigmoid(1_000.0), 1.0);
        assert_eq!(sigmoid(-1_000.0), 0.0);
    }

    #[test]
    fn a_wrong_coefficient_count_is_rejected() {
        let error = Logistic::new(vec![0], vec!["0".into()], 3, vec![1.0], vec![0.0], false)
            .unwrap_err();
        assert!(error.contains("expected 3"));
    }

    #[test]
    fn row_normalisation_matches_multiclass_one_vs_rest() {
        let model = Logistic::new(
            vec![0, 1, 2],
            vec!["a".into(), "b".into(), "c".into()],
            2,
            vec![1.0, 0.0, 0.0, 1.0, -1.0, 0.0],
            vec![0.0, 0.0, 0.0],
            true,
        )
        .unwrap();
        let probabilities = model.probabilities(&[(0, 1.0)]);
        let total: f64 = probabilities.iter().sum();
        assert!((total - 1.0).abs() < 1e-12, "sum was {total}");

        let raw = Logistic::new(
            vec![0, 1, 2],
            vec!["a".into(), "b".into(), "c".into()],
            2,
            vec![1.0, 0.0, 0.0, 1.0, -1.0, 0.0],
            vec![0.0, 0.0, 0.0],
            false,
        )
        .unwrap();
        let probabilities = raw.probabilities(&[(0, 1.0)]);
        assert!(probabilities.iter().sum::<f64>() > 1.0);
    }
}
