//! Attack-surface expiry map.
//!
//! Joins the local source map (routes and risky sinks), virtual-patch expiry
//! times and the embedded SBOM component count into one read-only view. It does
//! not claim CVE correlation: there is no vulnerability feed in this build.
//! Instead it ranks routes by the sink categories found in their source file
//! and surfaces patch expiry so a temporary patch cannot quietly become
//! permanent.

use crate::advisory::AdvisoryReport;
use crate::source_context::{SourceApiRoute, SourceCanary, SourceContextReport, SourceDataFlow};
use crate::{EngineError, SecurityEngine};
use securitai_storage::VirtualPatchRecord;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct SourceContextExposure {
    pub report: SourceContextReport,
    pub routes: Vec<SourceApiRoute>,
    pub canaries: Vec<SourceCanary>,
    pub data_flows: Vec<SourceDataFlow>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PatchExpiry {
    pub rule_id: String,
    pub name: String,
    pub expires_at: i64,
    pub hours_remaining: f64,
    pub expired: bool,
    pub enabled: bool,
    /// True when the patch is still active and expires within the alert window.
    pub expires_within_alert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomExposure {
    /// Components in the embedded Cargo.lock CycloneDX document.
    pub components: usize,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExposurePriority {
    pub route: String,
    pub file: String,
    pub priority: String,
    pub sink_weight: u32,
    pub sinks: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExposureMapReport {
    pub generated_at: i64,
    pub source_context: Option<SourceContextExposure>,
    pub virtual_patches: Vec<PatchExpiry>,
    pub sbom: SbomExposure,
    pub priorities: Vec<ExposurePriority>,
    /// Patch expiry alerts (expired or inside the alert window).
    pub patch_alerts: Vec<String>,
    /// Offline SBOM advisory assessment when a feed was supplied.
    pub advisories: Option<AdvisoryReport>,
    pub limitations: Vec<String>,
}

fn patch_expiry(record: &VirtualPatchRecord, now: i64, alert_hours: u32) -> PatchExpiry {
    let remaining_ms = record.expires_at.saturating_sub(now);
    let expired = remaining_ms <= 0;
    let alert_ms = i64::from(alert_hours) * 3_600_000;
    PatchExpiry {
        rule_id: record.rule_id.clone(),
        name: record.name.clone(),
        expires_at: record.expires_at,
        hours_remaining: remaining_ms as f64 / 3_600_000.0,
        expired,
        enabled: record.enabled,
        expires_within_alert: !expired && remaining_ms <= alert_ms,
    }
}

impl SecurityEngine {
    /// Read-only exposure map for routes, virtual patches and SBOM size.
    pub fn exposure_map(&self) -> Result<ExposureMapReport, EngineError> {
        self.exposure_map_with_advisories(None, None, 30, 24)
    }

    /// Exposure map plus optional offline advisory feed matching and an
    /// expiry-alert window in hours.
    pub fn exposure_map_with_advisories(
        &self,
        feed_raw: Option<&str>,
        feed_key: Option<&[u8]>,
        max_age_days: u32,
        expiring_hours: u32,
    ) -> Result<ExposureMapReport, EngineError> {
        let now = securitai_core::time::now_millis();
        let alert_hours = expiring_hours.clamp(1, 720);
        let source_context = self.source_context().map(|context| {
            let routes = context.api_map();
            let canaries = context.canaries();
            SourceContextExposure {
                report: context.report().clone(),
                routes,
                canaries,
                data_flows: context.data_flows().to_vec(),
            }
        });
        let virtual_patches: Vec<PatchExpiry> = self
            .storage()
            .list_virtual_patches()?
            .iter()
            .map(|record| patch_expiry(record, now, alert_hours))
            .collect();
        let document = crate::sbom::cyclonedx(crate::sbom::EMBEDDED_CARGO_LOCK, crate::VERSION);
        let components = document
            .get("components")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        let priorities = source_context
            .as_ref()
            .map(|exposure| {
                exposure
                    .routes
                    .iter()
                    .map(|route| ExposurePriority {
                        route: route.route.clone(),
                        file: route.file.clone(),
                        priority: route.priority.clone(),
                        sink_weight: route.sink_weight,
                        sinks: route.sinks.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let patch_alerts: Vec<String> = virtual_patches
            .iter()
            .filter_map(|patch| {
                if patch.expired {
                    Some(format!(
                        "virtual patch '{}' ({}) is EXPIRED; run patch expire or renew it",
                        patch.rule_id, patch.name
                    ))
                } else if patch.expires_within_alert {
                    Some(format!(
                        "virtual patch '{}' ({}) expires in {:.1} hour(s)",
                        patch.rule_id, patch.name, patch.hours_remaining
                    ))
                } else {
                    None
                }
            })
            .collect();
        let advisories = match feed_raw {
            Some(raw) => Some(self.assess_advisories(raw, feed_key, max_age_days)?),
            None => None,
        };
        let mut limitations = vec![
            "no CVE or advisory feed is queried by default; attach an offline feed with --advisory-feed"
                .to_string(),
            "source sinks are line-level text matches, not a proof of exploitability".to_string(),
            "virtual patches are listed globally; route-to-patch coverage is not inferred"
                .to_string(),
            "routes are visible only when a gateway attached local application source context"
                .to_string(),
        ];
        if source_context.is_none() {
            limitations.push(
                "source context is not attached; start the proxy with --app-source <PATH> to populate the route map"
                    .to_string(),
            );
        }
        Ok(ExposureMapReport {
            generated_at: now,
            source_context,
            virtual_patches,
            sbom: SbomExposure {
                components,
                note: "CycloneDX document generated from the embedded Cargo.lock; offline and read-only"
                    .to_string(),
            },
            priorities,
            patch_alerts,
            advisories,
            limitations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    #[test]
    fn exposure_map_reports_route_priorities_patches_and_sbom() {
        let dir = std::env::temp_dir().join(format!("securitai-exposure-{}", uuid::Uuid::new_v4()));
        let source = dir.join("source");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("app.py"),
            r#"
@app.get("/api/search")
def search():
    return db.execute("SELECT * FROM docs WHERE body = " + q)
"#,
        )
        .unwrap();
        std::fs::write(
            source.join("health.py"),
            r#"
@app.get("/api/health")
def health():
    return "ok"
"#,
        )
        .unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let context = crate::SourceContext::analyze(&source).unwrap();
        engine.enable_source_context(context).unwrap();

        let report = engine.exposure_map().unwrap();
        let exposure = report
            .source_context
            .as_ref()
            .expect("source context is attached");
        assert!(exposure.report.routes >= 2);
        assert!(!exposure.canaries.is_empty());
        assert_eq!(exposure.canaries.len(), exposure.routes.len());
        assert!(report.sbom.components > 0);
        assert_eq!(
            report.priorities[0].route, "/api/search",
            "the SQL sink route sorts before the sink-free health route"
        );
        assert_eq!(report.priorities[0].priority, "high");
        assert!(report
            .limitations
            .iter()
            .any(|item| item.contains("no CVE")));

        let canary = &exposure.canaries[0];
        let mut probe = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", canary.path.clone());
        probe.features.remove("query");
        let hit = engine
            .source_context()
            .unwrap()
            .canary_hit(&probe)
            .expect("canary path matches");
        assert_eq!(hit.route, canary.route);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
