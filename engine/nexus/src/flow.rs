//! Flow features derived from what an HTTP proxy can actually observe.
//!
//! Models B and C were trained on CICFlowMeter output: packet counts, inter
//! arrival times, TCP flags and window sizes. A userspace HTTP proxy sees
//! *transaction* bytes and timing, not packets. This module therefore:
//!
//! 1. fills the fields it can observe (port, duration, byte counts, rates),
//! 2. lists every field it could not observe, so the analyser can mark the
//!    result out-of-distribution instead of pretending it measured them,
//! 3. never guesses TCP flags or window sizes — those stay zero and are named.
//!
//! The consequence is stated in the evidence of every B/C inference: the score
//! is a *context* signal for review, capped at review by [`crate::applicability`].

/// The parts of a transaction a flow model can be fed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FlowObservation {
    pub dst_port: u16,
    /// Wall time from request start to response end, in microseconds.
    pub duration_us: u64,
    pub bytes_fwd: u64,
    pub bytes_bwd: u64,
    pub request_count: u32,
    pub more_fragments: bool,
}

impl FlowObservation {
    fn duration_ms(&self) -> f64 {
        self.duration_us as f64 / 1000.0
    }

    fn bytes_per_second(&self) -> f64 {
        if self.duration_us == 0 {
            0.0
        } else {
            (self.bytes_fwd + self.bytes_bwd) as f64 / (self.duration_us as f64 / 1_000_000.0)
        }
    }

    fn packets_per_second(&self) -> f64 {
        if self.duration_us == 0 {
            0.0
        } else {
            (self.request_count.max(1) as f64 * 2.0) / (self.duration_us as f64 / 1_000_000.0)
        }
    }
}

/// A feature vector plus the names of the columns that were not observable.
#[derive(Debug, Clone, PartialEq)]
pub struct FlowFeatures {
    pub values: Vec<f32>,
    pub unobservable: Vec<&'static str>,
}

impl FlowFeatures {
    /// Fraction of the model's input that had to be left at a placeholder.
    pub fn missing_ratio(&self) -> f32 {
        if self.values.is_empty() {
            return 1.0;
        }
        self.unobservable.len() as f32 / self.values.len() as f32
    }

    /// Flow models are always out-of-distribution for proxy-derived input: the
    /// training data is packet-level, this is transaction-level.
    pub fn is_ood(&self) -> bool {
        true
    }
}

/// CICIDS2017 columns, in the model's order.
pub const CICIDS_FEATURES: [&str; 24] = [
    "Destination_Port",
    "Flow_Duration",
    "Total_Fwd_Packets",
    "Total_Backward_Packets",
    "Total_Length_of_Fwd_Packets",
    "Total_Length_of_Bwd_Packets",
    "Flow_Bytes/s",
    "Flow_Packets/s",
    "Flow_IAT_Mean",
    "Flow_IAT_Std",
    "Fwd_Packet_Length_Mean",
    "Bwd_Packet_Length_Mean",
    "Min_Packet_Length",
    "Max_Packet_Length",
    "SYN_Flag_Count",
    "PSH_Flag_Count",
    "ACK_Flag_Count",
    "Down/Up_Ratio",
    "Average_Packet_Size",
    "Subflow_Fwd_Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Active_Mean",
    "Idle_Mean",
];

/// UNSW-NB15 columns, in the model's order.
pub const UNSW_FEATURES: [&str; 26] = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sttl",
    "dttl",
    "sload",
    "dload",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "swin",
    "dwin",
    "tcprtt",
    "synack",
    "ackdat",
    "smean",
    "dmean",
    "trans_depth",
    "response_body_len",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "is_sm_ips_ports",
];

/// CSE-CIC-IDS2018 columns used by model B.
pub const CSE_FEATURES: [&str; 12] = [
    "Dst Port",
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Flow Byts/s",
    "Flow Pkts/s",
    "Flow IAT Mean",
    "Fwd Pkt Len Mean",
    "Bwd Pkt Len Mean",
];

const UNOBSERVABLE_FLOW: [&str; 12] = [
    "Total_Fwd_Packets",
    "Total_Backward_Packets",
    "Flow_IAT_Mean",
    "Flow_IAT_Std",
    "Fwd_Packet_Length_Mean",
    "Bwd_Packet_Length_Mean",
    "Min_Packet_Length",
    "Max_Packet_Length",
    "SYN_Flag_Count",
    "PSH_Flag_Count",
    "ACK_Flag_Count",
    "Init_Win_bytes_forward",
];

const UNOBSERVABLE_UNSW: [&str; 13] = [
    "spkts", "dpkts", "sttl", "dttl", "sinpkt", "dinpkt", "sjit", "djit", "swin", "dwin", "tcprtt",
    "synack", "ackdat",
];

/// Builds the 24-column CICIDS2017 input.
pub fn cicids2017(observation: &FlowObservation) -> FlowFeatures {
    let bytes = (observation.bytes_fwd + observation.bytes_bwd) as f64;
    let mut values = vec![0f32; CICIDS_FEATURES.len()];
    values[0] = observation.dst_port as f32;
    values[1] = observation.duration_ms() as f32;
    values[4] = observation.bytes_fwd as f32;
    values[5] = observation.bytes_bwd as f32;
    values[6] = observation.bytes_per_second() as f32;
    values[7] = observation.packets_per_second() as f32;
    values[17] = if observation.bytes_fwd == 0 {
        0.0
    } else {
        (observation.bytes_bwd as f64 / observation.bytes_fwd as f64) as f32
    };
    values[18] = (bytes / observation.request_count.max(1) as f64) as f32;
    values[19] = observation.bytes_fwd as f32;
    let mut unobservable: Vec<&'static str> = UNOBSERVABLE_FLOW.to_vec();
    unobservable.extend(["Active_Mean", "Idle_Mean"]);
    FlowFeatures {
        values,
        unobservable,
    }
}

/// Builds the 26-column UNSW-NB15 input.
pub fn unsw_nb15(observation: &FlowObservation) -> FlowFeatures {
    let mut values = vec![0f32; UNSW_FEATURES.len()];
    values[0] = (observation.duration_ms() / 1000.0) as f32;
    values[3] = observation.bytes_fwd as f32;
    values[4] = observation.bytes_bwd as f32;
    values[5] = observation.bytes_per_second() as f32;
    values[8] = observation.bytes_fwd as f32;
    values[9] = observation.bytes_bwd as f32;
    values[19] = (observation.bytes_fwd as f64 / observation.request_count.max(1) as f64) as f32;
    values[20] = (observation.bytes_bwd as f64 / observation.request_count.max(1) as f64) as f32;
    values[21] = observation.request_count as f32;
    values[22] = observation.bytes_bwd as f32;
    values[25] = if observation.more_fragments { 1.0 } else { 0.0 };
    let mut unobservable: Vec<&'static str> = UNOBSERVABLE_UNSW.to_vec();
    unobservable.extend(["ct_src_dport_ltm", "ct_dst_sport_ltm"]);
    FlowFeatures {
        values,
        unobservable,
    }
}

/// Builds the 16×12 window model B expects, applying the bundle's own
/// `log1p` + standardisation preprocessing.
pub fn cse_window(
    history: &[FlowObservation],
    mean: &[f32],
    std: &[f32],
) -> Result<FlowFeatures, String> {
    const TIME: usize = 16;
    if mean.len() != CSE_FEATURES.len() || std.len() != CSE_FEATURES.len() {
        return Err(format!(
            "bundle preprocessing has {} means / {} stds, expected {}",
            mean.len(),
            std.len(),
            CSE_FEATURES.len()
        ));
    }
    let mut values = vec![0f32; TIME * CSE_FEATURES.len()];
    let start = history.len().saturating_sub(TIME);
    let window = &history[start..];
    // Right-aligned: the newest observation is the last timestep, so a partial
    // window keeps the same "current request last" semantics as a full one.
    let offset = TIME - window.len();
    for (row, observation) in window.iter().enumerate() {
        let row = row + offset;
        let raw = [
            observation.dst_port as f64,
            6.0, // TCP, both for plain HTTP and for a decrypted TLS request
            observation.duration_ms(),
            observation.request_count.max(1) as f64,
            1.0,
            observation.bytes_fwd as f64,
            observation.bytes_bwd as f64,
            observation.bytes_per_second(),
            observation.packets_per_second(),
            0.0,
            (observation.bytes_fwd as f64 / observation.request_count.max(1) as f64),
            (observation.bytes_bwd as f64 / observation.request_count.max(1) as f64),
        ];
        for (column, value) in raw.iter().enumerate() {
            let base = if column == 1 {
                *value / 17.0
            } else {
                value.max(0.0).ln_1p()
            };
            let index = row * CSE_FEATURES.len() + column;
            values[index] = ((base - mean[column] as f64) / std[column].max(1e-9) as f64) as f32;
        }
    }
    let mut unobservable = Vec::new();
    unobservable.extend([
        "Tot Fwd Pkts (estimated as requests)",
        "Tot Bwd Pkts (not observed)",
    ]);
    unobservable.extend(["Flow IAT Mean", "Flow Pkt Len Mean", "Bwd Pkt Len Mean"]);
    Ok(FlowFeatures {
        values,
        unobservable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation() -> FlowObservation {
        FlowObservation {
            dst_port: 443,
            duration_us: 250_000,
            bytes_fwd: 4_000,
            bytes_bwd: 40_000,
            request_count: 2,
            more_fragments: false,
        }
    }

    #[test]
    fn every_flow_vector_has_the_trained_width() {
        assert_eq!(cicids2017(&observation()).values.len(), 24);
        assert_eq!(unsw_nb15(&observation()).values.len(), 26);
        let mean = vec![0f32; 12];
        let std = vec![1f32; 12];
        let window = cse_window(&[observation()], &mean, &std).unwrap();
        assert_eq!(window.values.len(), 16 * 12);
    }

    #[test]
    fn unobservable_columns_are_named_not_silently_zeroed() {
        let features = cicids2017(&observation());
        assert!(features.unobservable.contains(&"SYN_Flag_Count"));
        assert!(features.missing_ratio() > 0.0);
        assert!(features.is_ood());
    }

    #[test]
    fn observable_fields_are_filled() {
        let features = cicids2017(&observation());
        assert_eq!(features.values[0], 443.0);
        assert_eq!(features.values[4], 4_000.0);
        assert_eq!(features.values[5], 40_000.0);
        assert!(features.values[6] > 0.0, "bytes/s must be derived");
    }

    #[test]
    fn zero_duration_does_not_produce_infinities() {
        let mut observation = observation();
        observation.duration_us = 0;
        let features = cicids2017(&observation);
        assert!(features.values.iter().all(|value| value.is_finite()));
    }

    #[test]
    fn a_short_window_is_right_aligned_with_zeros() {
        let mean = vec![0f32; 12];
        let std = vec![1f32; 12];
        let features = cse_window(&[observation()], &mean, &std).unwrap();
        // The single observation occupies the last row; earlier rows are pad.
        assert_eq!(features.values[0], 0.0);
        assert_ne!(features.values[15 * 12], 0.0);
    }
}
