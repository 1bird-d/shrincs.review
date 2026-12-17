//! External-repo campaigns (`campaigns/<slug>/campaign.yaml`). Mirrors checker/src/campaigns.ts.
//! Ported so far: the lookups. A file is `{ path, data }`, and `data` the `CampaignConfig`. Validation belongs to part 3.
use indexmap::{IndexMap, IndexSet};
use serde_json::Value;

/// The manifests with an ID. A later file with the same ID wins.
pub fn campaign_by_id(campaigns: &[Value]) -> IndexMap<&str, &Value> {
    campaigns.iter().filter_map(|c| Some((c.get("data")?.get("id")?.as_str()?, &c["data"]))).collect()
}

fn pin_keys(data: &Value) -> impl Iterator<Item = &str> {
    data.get("targets").and_then(Value::as_array).into_iter().flatten().filter_map(|t| t.get("pin_key")?.as_str())
}

pub fn campaign_by_pin_key(campaigns: &[Value]) -> IndexMap<&str, &Value> {
    campaigns.iter().filter_map(|c| c.get("data")).flat_map(|d| pin_keys(d).map(move |k| (k, d))).collect()
}

/// Pin keys whose campaigns disable ADR-0040 automatic question sourcing.
pub fn excluded_campaign_pin_keys(campaigns: &[Value]) -> IndexSet<&str> {
    campaigns.iter().filter_map(|c| c.get("data")).filter(|d| d.pointer("/dispatch/replenish_auto_source") == Some(&Value::Bool(false))).flat_map(pin_keys).collect()
}

/// Campaign IDs configured to bypass the active task window (`dispatch.bypass_active_window: true`).
pub fn bypass_window_campaign_ids(campaigns: &[Value]) -> IndexSet<&str> {
    campaigns.iter().filter_map(|c| c.get("data")).filter(|d| d.pointer("/dispatch/bypass_active_window") == Some(&Value::Bool(true)))
        .filter_map(|d| d.get("id")?.as_str()).collect()
}

/// Per-campaign `dispatch.max_window_share_pct` (1..=100) for windowed campaigns (those without `bypass_active_window: true`).
pub fn campaign_max_window_share_pct(campaigns: &[Value]) -> IndexMap<&str, i64> {
    campaigns
        .iter()
        .filter_map(|c| c.get("data"))
        .filter(|d| d.pointer("/dispatch/bypass_active_window") != Some(&Value::Bool(true)))
        .filter_map(|d| {
            let id = d.get("id")?.as_str()?;
            let pct = d.pointer("/dispatch/max_window_share_pct")?.as_i64().filter(|p| (1..=100).contains(p))?;
            Some((id, pct))
        })
        .collect()
}
