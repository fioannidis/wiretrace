use crate::store::Store;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AdapterLinkSpeed {
    pub name: String,
    pub link_speed: String,
    pub speed_mbps: Option<u32>,
    pub full_duplex: Option<bool>,
}

pub fn probe_local_adapters() -> Vec<AdapterLinkSpeed> {
    let mut out = Vec::new();
    let ps = "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object Name, LinkSpeed, FullDuplex | ConvertTo-Json -Compress";
    if let Ok(output) = crate::cmd_util::silent_command("powershell")
        .args(["-NoProfile", "-Command", ps])
        .output()
    {
        let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if raw.is_empty() {
            return out;
        }
        let parsed: Result<Vec<serde_json::Value>, _> = if raw.starts_with('[') {
            serde_json::from_str(&raw)
        } else {
            serde_json::from_str::<serde_json::Value>(&raw).map(|v| vec![v])
        };
        if let Ok(items) = parsed {
            for item in items {
                let name = item["Name"].as_str().unwrap_or("Adapter").to_string();
                let ls = item["LinkSpeed"].as_str().unwrap_or("").to_string();
                let duplex = item["FullDuplex"].as_bool();
                let mbps = parse_link_speed_mbps(&ls);
                out.push(AdapterLinkSpeed {
                    name,
                    link_speed: ls,
                    speed_mbps: mbps,
                    full_duplex: duplex,
                });
            }
        }
    }
    out
}

fn parse_link_speed_mbps(s: &str) -> Option<u32> {
    let lower = s.to_ascii_lowercase();
    let num_str: String = lower
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let val = num_str.parse::<f64>().ok()?;
    if lower.contains("gbps") {
        Some((val * 1000.0) as u32)
    } else if lower.contains("mbps") {
        Some(val as u32)
    } else {
        None
    }
}

pub fn is_ghost_bottleneck(category: &str, speed_mbps: Option<u32>, full_duplex: Option<bool>) -> bool {
    let is_gigabit_cable = category.eq_ignore_ascii_case("cat6")
        || category.eq_ignore_ascii_case("cat6a")
        || category.to_ascii_lowercase().contains("cat6");
    if !is_gigabit_cable {
        return false;
    }
    let slow = speed_mbps.map(|s| s <= 100).unwrap_or(false);
    let half = full_duplex == Some(false);
    slow || half
}

pub async fn run_speed_audit(store: Store) -> Vec<AdapterLinkSpeed> {
    let adapters = tokio::task::spawn_blocking(probe_local_adapters)
        .await
        .unwrap_or_default();

    let best_speed = adapters.iter().filter_map(|a| a.speed_mbps).min();
    let best_duplex = adapters.iter().filter_map(|a| a.full_duplex).next();

    let mut flagged = 0usize;
    {
        let mut guard = store.data.write().await;
        for link in guard.cable_links.iter_mut() {
            if link.speed_mbps.is_none() {
                link.speed_mbps = best_speed;
            }
            if link.full_duplex.is_none() {
                link.full_duplex = best_duplex;
            }
            link.bottleneck = is_ghost_bottleneck(&link.category, link.speed_mbps, link.full_duplex);
            if link.bottleneck {
                flagged += 1;
            }
        }
    }
    store.save().await;

    if flagged > 0 {
        store
            .add_log(
                "cable",
                "warn",
                format!("Ghost Cable audit flagged {} bottlenecked Cat6/Cat6a link(s)", flagged),
                None,
            )
            .await;
    } else {
        store
            .add_log(
                "cable",
                "success",
                format!("Speed audit complete ({} active adapters checked)", adapters.len()),
                None,
            )
            .await;
    }

    adapters
}
