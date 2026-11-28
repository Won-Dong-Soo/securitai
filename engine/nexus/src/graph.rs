//! A host graph for the experimental graph model (E).
//!
//! E was trained on provenance graphs (OpTC) and HDFS block graphs. A proxy can
//! only build a *transaction* graph: client → host, weighted by observed
//! traffic. That is a different graph, so [`crate::applicability`] marks E as
//! record-only: the score is executed and stored for comparison, and by default
//! it cannot change a decision.
//!
//! The 17 node features are a documented projection of HTTP activity onto the
//! model's 17-wide input, not the provenance event counts it was trained on.

/// Number of node features model E expects.
pub const NODE_WIDTH: usize = 17;

/// Aggregate HTTP activity for one host inside the observation window.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostActivity {
    pub host_index: usize,
    pub requests: u32,
    pub responses: u32,
    /// 2xx
    pub success: u32,
    /// 3xx
    pub redirects: u32,
    /// 4xx
    pub client_errors: u32,
    /// 5xx
    pub server_errors: u32,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub methods: [u32; 6],
    pub distinct_paths: u32,
    pub distinct_agents: u32,
    pub tls_requests: u32,
    pub blocked: u32,
    pub total_latency_ms: u64,
}

impl HostActivity {
    fn features(&self) -> [f32; NODE_WIDTH] {
        [
            self.requests as f32,
            self.responses as f32,
            self.success as f32,
            self.redirects as f32,
            self.client_errors as f32,
            self.server_errors as f32,
            (self.bytes_out as f64).ln_1p() as f32,
            (self.bytes_in as f64).ln_1p() as f32,
            self.methods[0] as f32,
            self.methods[1] as f32,
            self.methods[2] as f32,
            self.methods[3] as f32,
            self.methods[4] as f32,
            self.methods[5] as f32,
            self.distinct_paths as f32,
            self.distinct_agents as f32,
            self.blocked as f32,
        ]
    }
}

/// A graph ready to feed model E.
#[derive(Debug, Clone, PartialEq)]
pub struct HostGraph {
    pub x: Vec<f32>,
    pub src: Vec<i64>,
    pub dst: Vec<i64>,
    pub weight: Vec<f32>,
    pub nodes: usize,
    pub host_node: i64,
}

/// Builds a two-tier graph: node 0 is the client, nodes 1..N are hosts.
///
/// Returns `None` when there is nothing to describe, so the caller records
/// "not applicable" rather than running a model on an empty graph.
pub fn build(client_activity: &HostActivity, hosts: &[HostActivity]) -> Option<HostGraph> {
    if hosts.is_empty() {
        return None;
    }
    let nodes = hosts.len() + 1;
    let mut x = Vec::with_capacity(nodes * NODE_WIDTH);
    x.extend_from_slice(&pad(client_activity.features()));
    for host in hosts {
        x.extend_from_slice(&host.features());
    }
    let mut src = Vec::with_capacity(hosts.len());
    let mut dst = Vec::with_capacity(hosts.len());
    let mut weight = Vec::with_capacity(hosts.len());
    for (index, host) in hosts.iter().enumerate() {
        src.push(0);
        dst.push((index + 1) as i64);
        weight.push((host.requests.max(1)) as f32);
    }
    Some(HostGraph {
        x,
        src,
        dst,
        weight,
        nodes,
        host_node: 1,
    })
}

fn pad(mut features: [f32; NODE_WIDTH]) -> [f32; NODE_WIDTH] {
    // The client node has no response fields of its own; leaving them at zero
    // is honest (it issued requests, it received no responses directly).
    features[1] = 0.0;
    features[2] = 0.0;
    features[3] = 0.0;
    features[4] = 0.0;
    features[5] = 0.0;
    features
}

/// Records a method into the six-slot bucket used by the node features.
pub fn method_slot(method: &str) -> usize {
    match method.to_ascii_uppercase().as_str() {
        "GET" => 0,
        "POST" => 1,
        "PUT" => 2,
        "DELETE" => 3,
        "HEAD" => 4,
        _ => 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_graph_needs_at_least_one_host() {
        assert!(build(&HostActivity::default(), &[]).is_none());
    }

    #[test]
    fn node_features_have_the_trained_width() {
        let mut host = HostActivity {
            requests: 3,
            responses: 3,
            success: 2,
            client_errors: 1,
            bytes_out: 100,
            bytes_in: 900,
            ..HostActivity::default()
        };
        host.methods[0] = 3;
        let graph = build(&HostActivity::default(), &[host]).unwrap();
        assert_eq!(graph.nodes, 2);
        assert_eq!(graph.x.len(), 2 * NODE_WIDTH);
        assert_eq!(graph.src, vec![0]);
        assert_eq!(graph.dst, vec![1]);
    }

    #[test]
    fn method_slots_are_bounded() {
        assert_eq!(method_slot("get"), 0);
        assert_eq!(method_slot("CONNECT"), 5);
    }
}
