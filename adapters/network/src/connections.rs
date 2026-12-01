//! TCP connection sampling from the OS socket table.

use serde::Serialize;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetError {
    #[error("connection enumeration is not available on this platform")]
    Unsupported,
    #[error("connection enumeration failed: {0}")]
    Failed(String),
}

/// Parses `netstat -an` style TCP output.
///
/// Accepts the macOS and Linux column layouts (proto, recv-q, send-q, local,
/// foreign, state) and ignores anything that does not look like a TCP socket.
pub fn parse_netstat_tcp(text: &str) -> Vec<ConnectionInfo> {
    let mut connections = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(protocol) = fields.next() else {
            continue;
        };
        if !protocol.starts_with("tcp") {
            continue;
        }
        let (Some(_recv_q), Some(_send_q)) = (fields.next(), fields.next()) else {
            continue;
        };
        let (Some(local), Some(remote)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Some((local_address, local_port)) = split_endpoint(local) else {
            continue;
        };
        let Some((remote_address, remote_port)) = split_endpoint(remote) else {
            continue;
        };
        let state = fields.next().unwrap_or("unknown").to_ascii_lowercase();
        connections.push(ConnectionInfo {
            protocol: protocol.to_string(),
            local_address,
            local_port,
            remote_address,
            remote_port,
            state,
        });
    }
    connections
}

fn split_endpoint(value: &str) -> Option<(String, u16)> {
    let (host, port) = value.rsplit_once('.')?;
    let port: u16 = port.parse().ok()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host == "*" {
        return Some(("*".to_string(), port));
    }
    Some((host.to_string(), port))
}

/// Samples the OS TCP table.
#[cfg(target_os = "macos")]
pub fn collect_connections() -> Result<Vec<ConnectionInfo>, NetError> {
    let output = std::process::Command::new("netstat")
        .args(["-anv", "-p", "tcp"])
        .output()
        .map_err(|error| NetError::Failed(error.to_string()))?;
    if !output.status.success() {
        return Err(NetError::Failed(format!(
            "netstat exited with {}",
            output.status
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if text.trim().is_empty() {
        // An empty table and a denied/blocked netstat both look like silence;
        // reporting success would claim "no connections" when we cannot see any.
        return Err(NetError::Failed(
            "netstat produced no output (the socket table may be restricted)".to_string(),
        ));
    }
    Ok(parse_netstat_tcp(&text))
}

/// Samples the OS TCP table (Linux uses `netstat -an -t`).
#[cfg(target_os = "linux")]
pub fn collect_connections() -> Result<Vec<ConnectionInfo>, NetError> {
    let output = std::process::Command::new("netstat")
        .args(["-an", "-t"])
        .output()
        .map_err(|error| NetError::Failed(error.to_string()))?;
    if !output.status.success() {
        return Err(NetError::Failed(format!(
            "netstat exited with {}",
            output.status
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if text.trim().is_empty() {
        return Err(NetError::Failed(
            "netstat produced no output (the socket table may be restricted)".to_string(),
        ));
    }
    Ok(parse_netstat_tcp(&text))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn collect_connections() -> Result<Vec<ConnectionInfo>, NetError> {
    Err(NetError::Unsupported)
}

/// Reports only connections that have not been seen before.
#[derive(Debug, Default)]
pub struct ConnectionCollector {
    seen: HashSet<String>,
    seeded: bool,
}

impl ConnectionCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn diff(&mut self, current: &[ConnectionInfo]) -> Vec<ConnectionInfo> {
        let mut fresh = Vec::new();
        let keys: HashSet<String> = current.iter().map(key_of).collect();
        if self.seeded {
            for connection in current {
                if !self.seen.contains(&key_of(connection)) {
                    fresh.push(connection.clone());
                }
            }
        }
        self.seen = keys;
        self.seeded = true;
        fresh
    }
}

fn key_of(connection: &ConnectionInfo) -> String {
    format!(
        "{}|{}:{}|{}:{}|{}",
        connection.protocol,
        connection.local_address,
        connection.local_port,
        connection.remote_address,
        connection.remote_port,
        connection.state
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MACOS: &str = "\
Active Internet connections
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.54321        127.0.0.1.8080         ESTABLISHED
tcp4       0      0  192.168.1.5.49999      203.0.113.9.4444       ESTABLISHED
tcp6       0      0  ::1.9000               ::1.9001               LISTEN
udp4       0      0  *.5353                 *.*
";

    #[test]
    fn parses_established_connections() {
        let connections = parse_netstat_tcp(MACOS);
        assert_eq!(connections.len(), 3);
        assert_eq!(connections[0].local_port, 54321);
        assert_eq!(connections[0].remote_port, 8080);
        assert_eq!(connections[0].state, "established");
        assert_eq!(connections[1].remote_address, "203.0.113.9");
        assert_eq!(connections[2].state, "listen");
    }

    #[test]
    fn ignores_non_tcp_and_malformed_lines() {
        let text = "tcp4 0 0 noport\nudp4 0 0 *.1 *.*\nheader line\n";
        assert!(parse_netstat_tcp(text).is_empty());
    }

    #[test]
    fn collector_reports_only_new_connections() {
        let mut collector = ConnectionCollector::new();
        let first = parse_netstat_tcp(MACOS);
        assert!(collector.diff(&first).is_empty(), "first sample seeds");

        let mut second = first.clone();
        second.push(ConnectionInfo {
            protocol: "tcp4".into(),
            local_address: "10.0.0.2".into(),
            local_port: 50000,
            remote_address: "198.51.100.7".into(),
            remote_port: 4444,
            state: "established".into(),
        });
        let fresh = collector.diff(&second);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].remote_port, 4444);
        assert!(collector.diff(&second).is_empty());
    }
}
