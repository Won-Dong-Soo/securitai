//! ONNX execution through `tract`, entirely offline and in-process.
//!
//! Every graph is specialised to a concrete input shape before it runs (the
//! exported models declare symbolic batch/node dimensions). Plans are cached by
//! `(model, shape)` so a steady request rate does not re-compile a graph on each
//! call; a graph whose node count changes (model E) gets its own cached plan.
//!
//! Nothing here writes files, spawns processes or touches the network.

use crate::manifest::{BundleFiles, ModelEntry};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;
use tract_onnx::prelude::*;

type Runnable = SimplePlan<TypedFact, Box<dyn TypedOp>, Graph<TypedFact, Box<dyn TypedOp>>>;

#[derive(Debug, Clone, thiserror::Error)]
pub enum NexusError {
    #[error("model '{0}' is not in the bundle")]
    UnknownModel(String),
    #[error("model '{0}' failed its integrity check")]
    Integrity(String),
    #[error("model '{0}' could not be loaded: {1}")]
    Load(String, String),
    #[error("model '{0}' rejected the input: {1}")]
    Input(String, String),
    #[error("model '{0}' produced an unusable output: {1}")]
    Output(String, String),
    #[error("inference for '{0}' exceeded its {1} ms budget")]
    Timeout(String, u64),
    #[error("model '{0}' cannot be executed by this runtime: {1}")]
    Unavailable(String, String),
}

/// Input for one model, already in the model's own feature space.
#[derive(Debug, Clone, PartialEq)]
pub enum Feeds {
    /// `[1, width]` float matrix (A, C).
    Features { width: usize, values: Vec<f32> },
    /// `[1, time, width]` float tensor (B).
    Sequence {
        time: usize,
        width: usize,
        values: Vec<f32>,
    },
    /// `[1, len]` int64 token ids (D).
    Tokens { values: Vec<i64> },
    /// Node/edge graph with `[nodes, width]` features (E).
    Graph {
        x_width: usize,
        x: Vec<f32>,
        src: Vec<i64>,
        dst: Vec<i64>,
        weight: Vec<f32>,
    },
}

impl Feeds {
    fn shape_key(&self) -> (String, Vec<usize>) {
        match self {
            Feeds::Features { width, .. } => ("f".to_string(), vec![1, *width]),
            Feeds::Sequence { time, width, .. } => ("s".to_string(), vec![1, *time, *width]),
            Feeds::Tokens { values } => ("t".to_string(), vec![1, values.len()]),
            Feeds::Graph {
                x_width, x, src, ..
            } => {
                let nodes = if *x_width > 0 { x.len() / *x_width } else { 0 };
                ("g".to_string(), vec![nodes, *x_width, src.len()])
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ModelOutput {
    /// Flattened probabilities as the graph produced them.
    pub probabilities: Vec<f32>,
    /// Probability of the positive class (malicious/anomaly), when derivable.
    pub positive_probability: Option<f32>,
    pub predicted_index: Option<usize>,
    pub label: Option<String>,
    pub elapsed_us: u64,
}

impl ModelOutput {
    /// Confidence in whichever class the model picked.
    pub fn confidence(&self) -> f32 {
        match self.positive_probability {
            Some(value) => value.max(1.0 - value),
            None => 0.5,
        }
    }
}

pub struct Runner {
    bundle: BundleFiles,
    plans: Mutex<HashMap<(String, Vec<usize>), Runnable>>,
    /// Models served by the built-in tree-ensemble evaluator.
    trees: HashMap<String, crate::tree::TreeEnsemble>,
    /// Which engine serves each model, reported by `models verify`.
    engines: HashMap<String, String>,
    /// Models that could not be executed, with the reason. They are reported,
    /// never silently replaced by an approximation.
    unavailable: HashMap<String, String>,
    budget: std::time::Duration,
}

impl std::fmt::Debug for Runner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runner")
            .field("models", &self.bundle.models.len())
            .field("budget_ms", &self.budget.as_millis())
            .finish()
    }
}

impl Runner {
    pub fn load(root: impl AsRef<std::path::Path>) -> Result<Self, NexusError> {
        let bundle =
            BundleFiles::load(root).map_err(|error| NexusError::Load("bundle".into(), error))?;
        let mut trees = HashMap::new();
        let mut engines = HashMap::new();
        for (id, file) in &bundle.models {
            let bytes = std::fs::read(&file.path).unwrap_or_default();
            match crate::tree::TreeEnsemble::from_onnx(&bytes) {
                Ok(ensemble) => {
                    trees.insert(id.clone(), ensemble);
                    engines.insert(id.clone(), "builtin-tree-ensemble".to_string());
                }
                Err(_) => {
                    engines.insert(id.clone(), "tract".to_string());
                }
            }
        }
        let mut runner = Self {
            bundle,
            plans: Mutex::new(HashMap::new()),
            trees,
            engines,
            unavailable: HashMap::new(),
            // The unoptimized transformer plan used for D is slower in debug
            // builds; keep a generous ceiling so a healthy probe is not marked
            // unavailable just because it is not JIT-optimized.
            budget: std::time::Duration::from_secs(10),
        };
        runner.probe_models();
        Ok(runner)
    }

    /// Runs one zero input through every model once, so a graph that this
    /// runtime cannot execute is discovered at start-up instead of in the
    /// request path. A panic inside the inference library is contained here.
    fn probe_models(&mut self) {
        // A graph this runtime cannot execute makes tract panic. Containment is
        // the point of the probe, so the default hook would only print noise
        // about a failure we already record.
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let ids: Vec<String> = self.bundle.models.keys().cloned().collect();
        for id in ids {
            let Some(feeds) = self.probe_feeds(&id) else {
                continue;
            };
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.infer(&id, &feeds)));
            match outcome {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    self.unavailable.insert(id, error.to_string());
                }
                Err(_) => {
                    self.unavailable.insert(
                        id,
                        "the inference library panicked on this graph".to_string(),
                    );
                }
            }
        }
        std::panic::set_hook(previous);
    }

    fn probe_feeds(&self, id: &str) -> Option<Feeds> {
        let entry = self.entry(id)?;
        let width = entry.feature_width();
        match id {
            "A_static_ember" => Some(Feeds::Features {
                width: width.unwrap_or(crate::pe::FEATURE_WIDTH),
                values: vec![0.0; width.unwrap_or(crate::pe::FEATURE_WIDTH)],
            }),
            "B_temporal_cse2018" => Some(Feeds::Sequence {
                time: 16,
                width: width.unwrap_or(12),
                values: vec![0.0; 16 * width.unwrap_or(12)],
            }),
            "F_http_sequence" => Some(Feeds::Sequence {
                time: 16,
                width: crate::http::FEATURES.len(),
                values: vec![0.0; 16 * crate::http::FEATURES.len()],
            }),
            "D_semantic_hdfs" => Some(Feeds::Tokens {
                values: vec![0; 32],
            }),
            other if other.starts_with("E_graph") => {
                let node_width = if other.ends_with("hdfs") { 5 } else { 17 };
                Some(Feeds::Graph {
                    x_width: node_width,
                    x: vec![0.0; 2 * node_width],
                    src: vec![0],
                    dst: vec![1],
                    weight: vec![1.0],
                })
            }
            _ => Some(Feeds::Features {
                width: width?,
                values: vec![0.0; width?],
            }),
        }
    }

    /// Models this runtime could not execute, with the reason.
    pub fn unavailable(&self) -> &HashMap<String, String> {
        &self.unavailable
    }

    pub fn is_available(&self, model_id: &str) -> bool {
        !self.unavailable.contains_key(model_id)
    }

    /// Engine that serves a model, for `models verify` / `models status`.
    pub fn engine_for(&self, model_id: &str) -> &str {
        self.engines
            .get(model_id)
            .map(String::as_str)
            .unwrap_or("unknown")
    }

    /// Models that are executed by the built-in tree evaluator (the three
    /// HistGradientBoosting exports tract cannot load).
    pub fn tree_models(&self) -> Vec<&str> {
        self.trees.keys().map(String::as_str).collect()
    }

    pub fn with_budget(mut self, budget: std::time::Duration) -> Self {
        self.budget = budget;
        self
    }

    pub fn bundle(&self) -> &BundleFiles {
        &self.bundle
    }

    pub fn entry(&self, id: &str) -> Option<&ModelEntry> {
        self.bundle.get(id).map(|file| &file.entry)
    }

    pub fn model_ids(&self) -> Vec<String> {
        self.bundle.models.keys().cloned().collect()
    }

    pub fn infer(&self, model_id: &str, feeds: &Feeds) -> Result<ModelOutput, NexusError> {
        let file = self
            .bundle
            .get(model_id)
            .ok_or_else(|| NexusError::UnknownModel(model_id.to_string()))?;
        if !file.sha256_ok {
            return Err(NexusError::Integrity(model_id.to_string()));
        }
        if let Some(reason) = self.unavailable.get(model_id) {
            return Err(NexusError::Unavailable(
                model_id.to_string(),
                reason.clone(),
            ));
        }
        let key = {
            let (kind, shape) = feeds.shape_key();
            let mut shape_key = vec![kind.len()];
            shape_key.extend(shape);
            (format!("{model_id}::{kind}"), shape_key)
        };

        let started = Instant::now();
        if let Some(ensemble) = self.trees.get(model_id) {
            let features = match feeds {
                Feeds::Features { values, .. } => values.as_slice(),
                _ => {
                    return Err(NexusError::Input(
                        model_id.to_string(),
                        "tree ensemble expects a feature vector".to_string(),
                    ))
                }
            };
            let probabilities = ensemble
                .predict(features)
                .map_err(|error| NexusError::Output(model_id.to_string(), error.to_string()))?;
            let label = probabilities
                .iter()
                .enumerate()
                .max_by(|left, right| {
                    left.1
                        .partial_cmp(right.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(index, _)| index)
                .and_then(|index| file.entry.labels.get(index).cloned());
            return Ok(ModelOutput {
                positive_probability: probabilities.get(1).copied(),
                predicted_index: probabilities
                    .iter()
                    .enumerate()
                    .max_by(|left, right| {
                        left.1
                            .partial_cmp(right.1)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .map(|(index, _)| index),
                probabilities,
                label,
                elapsed_us: started.elapsed().as_micros() as u64,
            });
        }

        let mut plans = self
            .plans
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !plans.contains_key(&key) {
            let plan = self.compile(model_id, feeds)?;
            plans.insert(key.clone(), plan);
        }
        let plan = plans.get(&key).expect("plan was just inserted").clone();
        drop(plans);

        let inputs = build_inputs(feeds)?;
        // The inference library can panic on a graph it cannot lower; contain
        // that so one model can never take the gateway down.
        let outputs = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| plan.run(inputs)))
            .map_err(|_| {
                NexusError::Output(
                    model_id.to_string(),
                    "the inference library panicked on this input".to_string(),
                )
            })?
            .map_err(|error| NexusError::Output(model_id.to_string(), format!("{error}")))?;

        if started.elapsed() > self.budget {
            return Err(NexusError::Timeout(
                model_id.to_string(),
                self.budget.as_millis() as u64,
            ));
        }

        let probabilities = flatten_probabilities(&outputs)
            .map_err(|error| NexusError::Output(model_id.to_string(), error))?;
        let labels = &file.entry.labels;
        let positive = labels.iter().position(|label| {
            label.eq_ignore_ascii_case("malicious") || label.eq_ignore_ascii_case("anomaly")
        });
        let (positive_probability, predicted_index) = if probabilities.len() == labels.len().max(1)
        {
            let index = probabilities
                .iter()
                .enumerate()
                .max_by(|left, right| {
                    left.1
                        .partial_cmp(right.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(index, _)| index);
            (positive.map(|index| probabilities[index]), index)
        } else if probabilities.len() == 1 {
            // A single sigmoid output: the positive class is the second label.
            (Some(probabilities[0]), None)
        } else {
            (None, None)
        };

        let label = predicted_index
            .and_then(|index| labels.get(index).cloned())
            .or_else(|| {
                if probabilities.len() == 1 {
                    let p = probabilities[0];
                    let index = if p >= 0.5 { 1 } else { 0 };
                    labels.get(index).cloned()
                } else {
                    None
                }
            });

        Ok(ModelOutput {
            probabilities,
            positive_probability,
            predicted_index,
            label,
            elapsed_us: started.elapsed().as_micros() as u64,
        })
    }

    fn compile(&self, model_id: &str, feeds: &Feeds) -> Result<Runnable, NexusError> {
        let file = self
            .bundle
            .get(model_id)
            .ok_or_else(|| NexusError::UnknownModel(model_id.to_string()))?;
        let mut model = tract_onnx::onnx()
            .model_for_path(&file.path)
            .map_err(|error| NexusError::Load(model_id.to_string(), format!("{error:?}")))?;

        match feeds {
            Feeds::Features { width, .. } => {
                set_fact(&mut model, 0, FactKind::F32(vec![1, *width]), model_id)?;
            }
            Feeds::Sequence { time, width, .. } => {
                set_fact(
                    &mut model,
                    0,
                    FactKind::F32(vec![1, *time, *width]),
                    model_id,
                )?;
            }
            Feeds::Tokens { values } => {
                // The exported transformer declares a symbolic batch dimension;
                // specialising it to 1 makes tract mis-broadcast inside the
                // attention block, so the graph is left with its own symbols.
                let _ = values;
            }
            Feeds::Graph {
                x_width, x, src, ..
            } => {
                let nodes = if *x_width > 0 { x.len() / *x_width } else { 1 };
                set_fact(
                    &mut model,
                    0,
                    FactKind::F32(vec![nodes, *x_width]),
                    model_id,
                )?;
                set_fact(&mut model, 1, FactKind::I64(vec![src.len()]), model_id)?;
                set_fact(&mut model, 2, FactKind::I64(vec![src.len()]), model_id)?;
                set_fact(&mut model, 3, FactKind::F32(vec![src.len()]), model_id)?;
            }
        }

        // D's transformer has a dynamic batch dimension and 5-D attention
        // reshapes. tract's optimized binary codegen miscomputes the broadcast
        // for this graph and takes a SIMD unicast kernel down with a panic. The
        // typed (unoptimized) plan preserves the graph semantics and matches
        // ONNX Runtime's golden output, so keep this one model unoptimized.
        let runnable = if matches!(feeds, Feeds::Tokens { .. }) {
            model.into_typed().and_then(|model| model.into_runnable())
        } else {
            model
                .into_optimized()
                .and_then(|model| model.into_runnable())
        };
        // `anyhow`'s Debug rendering carries the cause chain, which is where
        // the actionable detail (unsupported op, bad attribute) is.
        runnable.map_err(|error| NexusError::Load(model_id.to_string(), format!("{error:?}")))
    }
}

enum FactKind {
    F32(Vec<usize>),
    I64(Vec<usize>),
}

fn set_fact(
    model: &mut InferenceModel,
    index: usize,
    kind: FactKind,
    model_id: &str,
) -> Result<(), NexusError> {
    let fact = match kind {
        FactKind::F32(dims) => InferenceFact::dt_shape(DatumType::F32, dims.as_slice()),
        FactKind::I64(dims) => InferenceFact::dt_shape(DatumType::I64, dims.as_slice()),
    };
    model
        .set_input_fact(index, fact)
        .map_err(|error| NexusError::Input(model_id.to_string(), format!("input {index}: {error}")))
}

fn build_inputs(feeds: &Feeds) -> Result<TVec<TValue>, NexusError> {
    use tract_ndarray::Array;
    let fail = |message: &str| NexusError::Input("feeds".to_string(), message.to_string());
    let tensor: Tensor = match feeds {
        Feeds::Features { width, values } => Array::from_shape_vec((1, *width), values.clone())
            .map_err(|_| fail("feature width mismatch"))?
            .into(),
        Feeds::Sequence {
            time,
            width,
            values,
        } => Array::from_shape_vec((1, *time, *width), values.clone())
            .map_err(|_| fail("sequence shape mismatch"))?
            .into(),
        Feeds::Tokens { values } => Array::from_shape_vec((1, values.len()), values.clone())
            .map_err(|_| fail("token shape mismatch"))?
            .into(),
        Feeds::Graph {
            x_width,
            x,
            src,
            dst,
            weight,
        } => {
            let nodes = if *x_width > 0 {
                x.len().checked_div(*x_width).unwrap_or(1)
            } else {
                1
            };
            let x = Array::from_shape_vec((nodes, *x_width), x.clone())
                .map_err(|_| fail("node feature shape mismatch"))?;
            let src = Array::from_shape_vec((src.len(),), src.clone())
                .map_err(|_| fail("src shape mismatch"))?;
            let dst = Array::from_shape_vec((dst.len(),), dst.clone())
                .map_err(|_| fail("dst shape mismatch"))?;
            let weight = Array::from_shape_vec((weight.len(),), weight.clone())
                .map_err(|_| fail("weight shape mismatch"))?;
            return Ok(tvec!(
                Tensor::from(x).into(),
                Tensor::from(src).into(),
                Tensor::from(dst).into(),
                Tensor::from(weight).into()
            ));
        }
    };
    Ok(tvec!(tensor.into()))
}

fn flatten_probabilities(outputs: &TVec<TValue>) -> Result<Vec<f32>, String> {
    let mut values = Vec::new();
    let Some((index, output)) = outputs.iter().enumerate().next() else {
        return Err("model produced no outputs".to_string());
    };
    {
        let view = output
            .to_array_view::<f32>()
            .map_err(|_| format!("output {index} is not f32"))?;
        let last_row: Vec<f32> = if view.ndim() >= 2 {
            let rows = view.shape()[0];
            let values = view
                .index_axis(tract_ndarray::Axis(0), rows.saturating_sub(1))
                .iter()
                .copied()
                .collect();
            values
        } else {
            view.iter().copied().collect()
        };
        values.extend(last_row);
        Ok(values)
    }
}
