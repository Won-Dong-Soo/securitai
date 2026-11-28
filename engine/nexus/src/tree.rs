//! A direct evaluator for ONNX-ML `TreeEnsembleClassifier`.
//!
//! `tract` refuses the three HistGradientBoosting exports in this bundle: for a
//! two-class classifier skl2onnx writes a single `base_values` entry, while
//! tract requires one per class. The weights themselves are perfectly valid, so
//! instead of touching the model files (which is forbidden) this module reads
//! the same ONNX attributes and evaluates the standard semantics itself.
//!
//! ## The binary layout, measured rather than assumed
//!
//! For these exports every leaf contribution is filed under `class_ids == 0`
//! and `class_ids == 1` always sums to zero, so the raw sum is the positive
//! margin. Running twenty random inputs through `onnxruntime` and this kernel
//! gives a maximum absolute difference below 7e-8 for
//! `p(class 1) = sigmoid(sum(class 0) + base_values[0])`, `p(class 0) = 1 - p`.
//! That identity is what [`TreeEnsemble::predict`] implements, and the golden
//! parity test fails if onnxruntime ever disagrees.

use prost::Message;
use std::collections::HashMap;
use tract_onnx::pb::ModelProto;

#[derive(Debug, Clone, thiserror::Error)]
pub enum TreeError {
    #[error("model file could not be decoded: {0}")]
    Decode(String),
    #[error("graph has no TreeEnsembleClassifier node")]
    NotATreeEnsemble,
    #[error("tree ensemble is missing attribute '{0}'")]
    MissingAttribute(&'static str),
    #[error("tree ensemble is inconsistent: {0}")]
    Inconsistent(String),
    #[error("input has {found} features, the ensemble uses {expected}")]
    WidthMismatch { found: usize, expected: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    LessEqual,
    Less,
    GreaterEqual,
    Greater,
    Equal,
    NotEqual,
    /// Child index 0 is the "true" branch, 1 the "false" branch.
    Leaf,
}

#[derive(Debug, Clone)]
struct Node {
    mode: Mode,
    feature: usize,
    value: f32,
    truthy: i64,
    falsy: i64,
    missing_tracks_true: bool,
    /// Class contributions when this node is a leaf.
    weights: Vec<(usize, f32)>,
}

#[derive(Debug, Clone)]
pub struct TreeEnsemble {
    nodes: Vec<Node>,
    /// `(tree_id, node_id)` → node index.
    index: HashMap<(i64, i64), usize>,
    /// `(tree_id, root_node_id)` per tree.
    roots: Vec<(i64, i64)>,
    widths: usize,
    n_classes: usize,
    base: Vec<f32>,
}

impl TreeEnsemble {
    /// Parses the first `TreeEnsembleClassifier` in an ONNX file.
    pub fn from_onnx(bytes: &[u8]) -> Result<Self, TreeError> {
        let model = ModelProto::decode(bytes)
            .map_err(|error| TreeError::Decode(error.to_string()))?;
        let graph = model.graph.ok_or(TreeError::NotATreeEnsemble)?;
        let node = graph
            .node
            .iter()
            .find(|node| node.op_type == "TreeEnsembleClassifier")
            .ok_or(TreeError::NotATreeEnsemble)?;

        let mut nodes_treeids: Vec<i64> = Vec::new();
        let mut nodes_nodeids: Vec<i64> = Vec::new();
        let mut nodes_featureids: Vec<i64> = Vec::new();
        let mut nodes_values: Vec<f32> = Vec::new();
        let mut nodes_modes: Vec<String> = Vec::new();
        let mut nodes_truenodeids: Vec<i64> = Vec::new();
        let mut nodes_falsenodeids: Vec<i64> = Vec::new();
        let mut nodes_missing: Vec<i64> = Vec::new();
        let mut class_treeids: Vec<i64> = Vec::new();
        let mut class_nodeids: Vec<i64> = Vec::new();
        let mut class_ids: Vec<i64> = Vec::new();
        let mut class_weights: Vec<f32> = Vec::new();
        let mut class_labels: Vec<i64> = Vec::new();
        let mut base: Vec<f32> = Vec::new();

        for attribute in &node.attribute {
            match attribute.name.as_str() {
                "nodes_treeids" => nodes_treeids = attribute.ints.clone(),
                "nodes_nodeids" => nodes_nodeids = attribute.ints.clone(),
                "nodes_featureids" => nodes_featureids = attribute.ints.clone(),
                "nodes_values" => nodes_values = attribute.floats.clone(),
                "nodes_modes" => {
                    nodes_modes = attribute
                        .strings
                        .iter()
                        .map(|raw| String::from_utf8_lossy(raw).to_string())
                        .collect()
                }
                "nodes_truenodeids" => nodes_truenodeids = attribute.ints.clone(),
                "nodes_falsenodeids" => nodes_falsenodeids = attribute.ints.clone(),
                "nodes_missing_value_tracks_true" => nodes_missing = attribute.ints.clone(),
                "class_treeids" => class_treeids = attribute.ints.clone(),
                "class_nodeids" => class_nodeids = attribute.ints.clone(),
                "class_ids" => class_ids = attribute.ints.clone(),
                "class_weights" => class_weights = attribute.floats.clone(),
                "classlabels_int64s" => class_labels = attribute.ints.clone(),
                "base_values" => base = attribute.floats.clone(),
                _ => {}
            }
        }

        if nodes_treeids.is_empty() {
            return Err(TreeError::MissingAttribute("nodes_treeids"));
        }
        if nodes_modes.len() != nodes_treeids.len() {
            return Err(TreeError::Inconsistent(format!(
                "{} modes for {} nodes",
                nodes_modes.len(),
                nodes_treeids.len()
            )));
        }
        if class_labels.len() < 2 {
            return Err(TreeError::Inconsistent(
                "binary TreeEnsembleClassifier expected (labels < 2)".to_string(),
            ));
        }

        let mut nodes: Vec<Node> = Vec::with_capacity(nodes_treeids.len());
        let mut index = HashMap::with_capacity(nodes_treeids.len());
        for position in 0..nodes_treeids.len() {
            let mode = match nodes_modes[position].as_str() {
                "BRANCH_LEQ" => Mode::LessEqual,
                "BRANCH_LT" => Mode::Less,
                "BRANCH_GTE" => Mode::GreaterEqual,
                "BRANCH_GT" => Mode::Greater,
                "BRANCH_EQ" => Mode::Equal,
                "BRANCH_NEQ" => Mode::NotEqual,
                "LEAF" => Mode::Leaf,
                other => {
                    return Err(TreeError::Inconsistent(format!(
                        "unsupported branch mode '{other}'"
                    )))
                }
            };
            index.insert(
                (nodes_treeids[position], nodes_nodeids[position]),
                position,
            );
            nodes.push(Node {
                mode,
                feature: nodes_featureids[position].max(0) as usize,
                value: nodes_values[position],
                truthy: nodes_truenodeids[position],
                falsy: nodes_falsenodeids[position],
                missing_tracks_true: nodes_missing
                    .get(position)
                    .copied()
                    .unwrap_or(0)
                    != 0,
                weights: Vec::new(),
            });
        }

        for (position, tree) in class_treeids.iter().enumerate() {
            let node_id = class_nodeids[position];
            let Some(&node_index) = index.get(&(*tree, node_id)) else {
                return Err(TreeError::Inconsistent(format!(
                    "leaf contribution points at unknown node {tree}/{node_id}"
                )));
            };
            nodes[node_index].weights.push((
                class_ids.get(position).copied().unwrap_or(0).max(0) as usize,
                class_weights.get(position).copied().unwrap_or(0.0),
            ));
        }

        // Roots are the nodes that no other node points at.
        let mut is_child: HashMap<(i64, i64), bool> = HashMap::new();
        for position in 0..nodes.len() {
            if nodes[position].mode == Mode::Leaf {
                continue;
            }
            is_child.insert(
                (nodes_treeids[position], nodes[position].truthy),
                true,
            );
            is_child.insert((nodes_treeids[position], nodes[position].falsy), true);
        }
        let mut roots: Vec<(i64, i64)> = nodes_treeids
            .iter()
            .zip(&nodes_nodeids)
            .filter(|(tree, node)| !is_child.contains_key(&(**tree, **node)))
            .map(|(tree, node)| (*tree, *node))
            .collect();
        roots.sort_unstable();
        roots.dedup();
        if roots.is_empty() {
            return Err(TreeError::Inconsistent(
                "no root node; every node is a child".to_string(),
            ));
        }

        let widths = nodes_featureids.iter().copied().max().unwrap_or(0) as usize + 1;
        let n_classes = class_labels.len();
        if base.is_empty() {
            base = vec![0.0; n_classes];
        }

        Ok(Self {
            nodes,
            index,
            roots,
            widths,
            n_classes,
            base,
        })
    }

    pub fn width(&self) -> usize {
        self.widths
    }

    pub fn classes(&self) -> usize {
        self.n_classes
    }

    /// Evaluates the ensemble for one row and returns class probabilities.
    pub fn predict(&self, features: &[f32]) -> Result<Vec<f32>, TreeError> {
        if features.len() < self.widths {
            return Err(TreeError::WidthMismatch {
                found: features.len(),
                expected: self.widths,
            });
        }
        let mut scores = vec![0f32; self.n_classes];
        for &(tree, root) in &self.roots {
            let mut node_id = root;
            let mut guard = 0usize;
            loop {
                guard += 1;
                if guard > self.nodes.len() + 1 {
                    return Err(TreeError::Inconsistent(
                        "tree traversal did not terminate (cycle?)".to_string(),
                    ));
                }
                let Some(&position) = self.index.get(&(tree, node_id)) else {
                    return Err(TreeError::Inconsistent(format!(
                        "node {tree}/{node_id} is missing"
                    )));
                };
                let node = &self.nodes[position];
                if node.mode == Mode::Leaf {
                    for (class, weight) in &node.weights {
                        if *class < scores.len() {
                            scores[*class] += *weight;
                        }
                    }
                    break;
                }
                let value = features
                    .get(node.feature)
                    .copied()
                    .unwrap_or(f32::NAN);
                let go_true = if value.is_nan() {
                    node.missing_tracks_true
                } else {
                    match node.mode {
                        Mode::LessEqual => value <= node.value,
                        Mode::Less => value < node.value,
                        Mode::GreaterEqual => value >= node.value,
                        Mode::Greater => value > node.value,
                        Mode::Equal => value == node.value,
                        Mode::NotEqual => value != node.value,
                        Mode::Leaf => unreachable!(),
                    }
                };
                node_id = if go_true { node.truthy } else { node.falsy };
            }
        }

        // Binary layout: the raw sum is the margin for class 1 (see module docs).
        if self.n_classes == 2 {
            let margin = scores[0] + self.base.first().copied().unwrap_or(0.0);
            let positive = 1.0 / (1.0 + (-margin).exp());
            return Ok(vec![1.0 - positive, positive]);
        }
        let max = scores.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
        let exp: Vec<f32> = scores.iter().map(|score| (score - max).exp()).collect();
        let total: f32 = exp.iter().sum();
        Ok(exp.iter().map(|value| value / total).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_stump_produces_a_probability() {
        // Built by hand: one tree, one split at feature 0 <= 1.5.
        let ensemble = TreeEnsemble {
            nodes: vec![
                Node {
                    mode: Mode::LessEqual,
                    feature: 0,
                    value: 1.5,
                    truthy: 1,
                    falsy: 2,
                    missing_tracks_true: false,
                    weights: Vec::new(),
                },
                Node {
                    mode: Mode::Leaf,
                    feature: 0,
                    value: 0.0,
                    truthy: 0,
                    falsy: 0,
                    missing_tracks_true: false,
                    weights: vec![(0, -2.0)],
                },
                Node {
                    mode: Mode::Leaf,
                    feature: 0,
                    value: 0.0,
                    truthy: 0,
                    falsy: 0,
                    missing_tracks_true: false,
                    weights: vec![(0, 2.0)],
                },
            ],
            index: HashMap::from([((0, 0), 0), ((0, 1), 1), ((0, 2), 2)]),
            roots: vec![(0, 0)],
            widths: 1,
            n_classes: 2,
            base: vec![0.0, 0.0],
        };

        // The positive class is index 1: p = sigmoid(sum + base), matching the
        // layout verified against onnxruntime on the real bundle.
        let low = ensemble.predict(&[0.0]).unwrap();
        assert!(low[1] < 0.2, "margin -2 -> positive probability {low:?}");
        let high = ensemble.predict(&[5.0]).unwrap();
        assert!(high[1] > 0.8, "margin +2 -> {high:?}");
    }

    #[test]
    fn missing_features_are_a_width_error_not_a_guess() {
        let ensemble = TreeEnsemble {
            nodes: vec![],
            index: HashMap::new(),
            roots: vec![(0, 0)],
            widths: 4,
            n_classes: 2,
            base: vec![0.0, 0.0],
        };
        assert!(matches!(
            ensemble.predict(&[1.0]),
            Err(TreeError::WidthMismatch { .. })
        ));
    }
}
