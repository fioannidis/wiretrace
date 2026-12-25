use crate::cmd_util::silent_command;
use crate::models::HostRecord;
use crate::scanner;
use crate::store::Store;
use serde::Serialize;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Default)]
pub struct SecurityAlert {
    pub arp_spoof_detected: bool,
    pub gateway_ip: Option<String>,
    pub expected_mac: Option<String>,
    pub observed_mac: Option<String>,
    pub message: String,
    pub wan_jitter_ms: f32,
    pub wan_loss_pct: f32,
    pub wan_samples: Vec<Option<u64>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceHop {
    pub hop: u32,
    pub rtt: String,
    pub ip: String,
}

pub async fn check_gateway_arp(store: &Store, diag: &Arc<RwLock<SecurityAlert>>) {
    let arp = tokio::task::spawn_blocking(scanner::read_arp_table)
        .await
        .unwrap_or_default();

    let (gw_ip, baseline_mac) = {
        let guard = store.data.read().await;
        let gw = guard
            .hosts
            .iter()
            .find(|h| h.ip.ends_with(".1") || h.ip.ends_with(".254"))
            .map(|h| h.ip.clone());
        (gw, guard.baseline_gateway_mac.clone())
    };

    if let Some(ip) = gw_ip {
        if let Some(obs_mac) = arp.get(&ip).cloned() {
            if let Some(exp_mac) = baseline_mac {
                if !exp_mac.eq_ignore_ascii_case(&obs_mac) {
                    let mut d = diag.write().await;
                    d.arp_spoof_detected = true;
                    d.gateway_ip = Some(ip.clone());
                    d.expected_mac = Some(exp_mac.clone());
                    d.observed_mac = Some(obs_mac.clone());
                    d.message = format!(
                        "ARP SPOOF ALERT: Gateway {} MAC changed {} -> {}",
                        ip, exp_mac, obs_mac
                    );
                    drop(d);
                    store
                        .add_log(
                            "system",
                            "error",
                            format!("ARP SPOOF ALERT: Gateway {} changed {} -> {}", ip, exp_mac, obs_mac),
                            Some(ip),
                        )
                        .await;
                    return;
                }
            } else {
                let mut guard = store.data.write().await;
                guard.baseline_gateway_mac = Some(obs_mac.clone());
                drop(guard);
                store.save().await;
            }
            let mut d = diag.write().await;
            d.arp_spoof_detected = false;
            d.gateway_ip = Some(ip);
            d.expected_mac = Some(obs_mac.clone());
            d.observed_mac = Some(obs_mac);
            d.message = "Gateway ARP integrity verified".to_string();
        }
    }
}

pub async fn probe_wan_jitter(diag: &Arc<RwLock<SecurityAlert>>) {
    let res = scanner::ping_once("1.1.1.1", Some(443)).await;
    let sample = match res {
        Ok((true, lat, _)) => Some(lat.unwrap_or(1)),
        _ => None,
    };

    let mut d = diag.write().await;
    d.wan_samples.push(sample);
    if d.wan_samples.len() > 30 {
        d.wan_samples.remove(0);
    }
    let total = d.wan_samples.len().max(1) as f32;
    let ok: Vec<u64> = d.wan_samples.iter().filter_map(|&v| v).collect();
    d.wan_loss_pct = ((total - ok.len() as f32) / total) * 100.0;
    if ok.len() >= 2 {
        let mut diffs = 0.0_f32;
        for w in ok.windows(2) {
            diffs += (w[1] as f32 - w[0] as f32).abs();
        }
        d.wan_jitter_ms = diffs / (ok.len() - 1) as f32;
    }
}

pub async fn run_traceroute(target_ip: &str) -> Result<Vec<TraceHop>, String> {
    let valid: IpAddr = target_ip.trim().parse().map_err(|_| "Invalid IP".to_string())?;
    let ip_s = valid.to_string();
    let out = tokio::task::spawn_blocking(move || {
        silent_command("tracert")
            .args(["-d", "-h", "15", "-w", "400", &ip_s])
            .output()
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;

    let text = String::from_utf8_lossy(&out.stdout);
    let mut hops = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(first) = parts.first() {
            if let Ok(hop_num) = first.parse::<u32>() {
                let last = parts.last().copied().unwrap_or("*");
                let rtt = if parts.len() >= 2 {
                    parts[1..parts.len().saturating_sub(1)].join(" ")
                } else {
                    "*".to_string()
                };
                hops.push(TraceHop {
                    hop: hop_num,
                    rtt,
                    ip: last.to_string(),
                });
            }
        }
    }
    Ok(hops)
}

#[allow(dead_code)]
pub fn host_matches_filter(h: &HostRecord, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    for token in q.split_whitespace() {
        if let Some(val) = token.strip_prefix("type:") {
            if !h.device_type.as_label().to_ascii_lowercase().contains(val) {
                return false;
            }
        } else if let Some(val) = token.strip_prefix("port:") {
            if let Ok(p) = val.parse::<u16>() {
                if !h.ports.iter().any(|pi| pi.port == p) {
                    return false;
                }
            } else {
                return false;
            }
        } else if let Some(val) = token.strip_prefix("status:") {
            let matched = match val {
                "new" => h.is_new && !h.trusted,
                "trusted" => h.trusted,
                "intruder" => h.intruder,
                "online" => h.online,
                "offline" => !h.online,
                _ => true,
            };
            if !matched {
                return false;
            }
        } else if let Some(val) = token.strip_prefix("vendor:") {
            if !h
                .vendor
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains(val)
            {
                return false;
            }
        } else {
            let hay = format!(
                "{} {} {} {} {} {} {}",
                h.ip,
                h.mac.as_deref().unwrap_or(""),
                h.vendor.as_deref().unwrap_or(""),
                h.friendly_name.as_deref().unwrap_or(""),
                h.os_guess.as_deref().unwrap_or(""),
                h.device_type.as_label(),
                h.ports
                    .iter()
                    .map(|p| format!("{} {}", p.port, p.service))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .to_ascii_lowercase();
            if !hay.contains(token) {
                return false;
            }
        }
    }
    true
}
