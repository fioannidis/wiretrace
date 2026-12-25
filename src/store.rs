use crate::models::{
    AppData, CableLink, CableRun, ChangedHost, CustomPortProfile, DeviceType, HostRecord, LogEntry,
    Snapshot, TopologyDiff,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Clone)]
pub struct Store {
    pub data: Arc<RwLock<AppData>>,
    pub file_path: PathBuf,
    pub custom_ports_path: PathBuf,
    pub snapshots_dir: PathBuf,
    pub revision: Arc<AtomicU64>,
}

impl Store {
    pub fn new(file_path: PathBuf) -> Self {
        let mut data = if file_path.exists() {
            match std::fs::read_to_string(&file_path) {
                Ok(raw) => serde_json::from_str::<AppData>(&raw).unwrap_or_default(),
                Err(_) => AppData::default(),
            }
        } else {
            AppData::default()
        };

        let data_dir = file_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("data");
        let custom_ports_path = data_dir.join("custom_ports.json");
        let snapshots_dir = data_dir.join("snapshots");
        let _ = std::fs::create_dir_all(&snapshots_dir);

        if custom_ports_path.exists() {
            if let Ok(raw) = std::fs::read_to_string(&custom_ports_path) {
                if let Ok(ports) = serde_json::from_str::<Vec<CustomPortProfile>>(&raw) {
                    data.custom_ports = ports;
                }
            }
        }

        Self {
            data: Arc::new(RwLock::new(data)),
            file_path,
            custom_ports_path,
            snapshots_dir,
            revision: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn bump_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::Relaxed) + 1
    }

    #[allow(dead_code)]
    pub fn current_revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    pub async fn save(&self) {
        self.bump_revision();
        let (snapshot, ports_snapshot) = {
            let guard = self.data.read().await;
            (
                serde_json::to_string_pretty(&*guard),
                serde_json::to_string_pretty(&guard.custom_ports),
            )
        };
        if let Ok(json) = snapshot {
            if let Some(parent) = self.file_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&self.file_path, json);
        }
        if let Ok(pjson) = ports_snapshot {
            if let Some(parent) = self.custom_ports_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&self.custom_ports_path, pjson);
        }
    }

    pub async fn record_snapshot(&self) -> Option<Snapshot> {
        let snap = {
            let guard = self.data.read().await;
            let mut devices = HashMap::new();
            for h in &guard.hosts {
                devices.insert(h.ip.clone(), h.clone());
            }
            Snapshot {
                timestamp: Utc::now().to_rfc3339(),
                devices,
                cables: guard.cable_links.clone(),
            }
        };

        let safe_name = snap
            .timestamp
            .replace(':', "-")
            .replace('+', "_");
        let path = self.snapshots_dir.join(format!("{}.json", safe_name));
        if let Ok(json) = serde_json::to_string_pretty(&snap) {
            let _ = std::fs::write(path, json);
            Some(snap)
        } else {
            None
        }
    }

    pub fn list_snapshots(&self) -> Vec<Snapshot> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.snapshots_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("json") {
                    if let Ok(raw) = std::fs::read_to_string(&p) {
                        if let Ok(snap) = serde_json::from_str::<Snapshot>(&raw) {
                            out.push(snap);
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        out
    }

    pub fn is_valid_timestamp(ts: &str) -> bool {
        !ts.is_empty()
            && ts.len() <= 48
            && !ts.contains("..")
            && ts
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '-' | ':' | 'T' | 'Z' | '.' | '+'))
    }

    pub fn compute_diff(&self, from_ts: &str, to_ts: &str) -> Option<TopologyDiff> {
        if !Self::is_valid_timestamp(from_ts) || !Self::is_valid_timestamp(to_ts) {
            return None;
        }
        let snaps = self.list_snapshots();
        let from = snaps.iter().find(|s| s.timestamp == from_ts)?;
        let to = snaps.iter().find(|s| s.timestamp == to_ts)?;

        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();

        for (ip, to_host) in &to.devices {
            match from.devices.get(ip) {
                None => added.push(to_host.clone()),
                Some(from_host) => {
                    let from_ports: HashSet<u16> = from_host.ports.iter().map(|p| p.port).collect();
                    let to_ports: HashSet<u16> = to_host.ports.iter().map(|p| p.port).collect();
                    let mut added_ports: Vec<u16> = to_ports.difference(&from_ports).copied().collect();
                    let mut removed_ports: Vec<u16> = from_ports.difference(&to_ports).copied().collect();
                    added_ports.sort_unstable();
                    removed_ports.sort_unstable();
                    let status_changed = from_host.online != to_host.online;
                    if !added_ports.is_empty() || !removed_ports.is_empty() || status_changed {
                        changed.push(ChangedHost {
                            ip: ip.clone(),
                            added_ports,
                            removed_ports,
                            status_changed,
                        });
                    }
                }
            }
        }

        for (ip, from_host) in &from.devices {
            if !to.devices.contains_key(ip) {
                removed.push(from_host.clone());
            }
        }

        Some(TopologyDiff {
            from_ts: from_ts.to_string(),
            to_ts: to_ts.to_string(),
            added,
            removed,
            changed,
        })
    }

    pub async fn add_log(
        &self,
        category: &str,
        level: &str,
        message: impl Into<String>,
        target: Option<String>,
    ) {
        let entry = LogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            category: category.to_string(),
            level: level.to_string(),
            message: message.into(),
            target,
        };
        {
            let mut guard = self.data.write().await;
            guard.logs.insert(0, entry);
            if guard.logs.len() > 1000 {
                guard.logs.truncate(1000);
            }
        }
        self.save().await;
    }

    pub async fn upsert_host(&self, mut host: HostRecord) {
        {
            let mut guard = self.data.write().await;
            if let Some(existing) = guard.hosts.iter_mut().find(|h| h.ip == host.ip) {
                existing.online = host.online;
                existing.last_seen = host.last_seen;
                existing.is_new = false;
                if host.latency_ms.is_some() {
                    existing.latency_ms = host.latency_ms;
                    if let Some(ms) = host.latency_ms {
                        existing.latency_history.push(ms);
                        if existing.latency_history.len() > 24 {
                            existing.latency_history.remove(0);
                        }
                    }
                }
                if host.mac.is_some() {
                    existing.mac = host.mac;
                }
                if host.vendor.is_some() {
                    existing.vendor = host.vendor;
                }
                if host.hostname.is_some() {
                    existing.hostname = host.hostname;
                }
                if !host.ports.is_empty() {
                    existing.ports = host.ports;
                }
                if !host.services.is_empty() {
                    existing.services = host.services;
                }
                if !existing.manual_override {
                    if host.device_type != DeviceType::Unknown {
                        existing.device_type = host.device_type;
                    }
                    if host.os_guess.is_some() {
                        existing.os_guess = host.os_guess;
                    }
                    if host.friendly_name.is_some() {
                        existing.friendly_name = host.friendly_name;
                    }
                    if host.model.is_some() {
                        existing.model = host.model;
                    }
                    existing.confidence = host.confidence.max(existing.confidence);
                    if !host.identity_clues.is_empty() {
                        existing.identity_clues = host.identity_clues;
                    }
                }
            } else {
                host.is_new = true;
                if let Some(ms) = host.latency_ms {
                    host.latency_history.push(ms);
                }
                guard.hosts.push(host);
            }
            guard.hosts.sort_by(|a, b| compare_ip(&a.ip, &b.ip));
        }
        self.save().await;
    }

    pub async fn upsert_cable(&self, cable: CableRun) {
        {
            let mut guard = self.data.write().await;
            if let Some(existing) = guard.cables.iter_mut().find(|c| c.id == cable.id) {
                *existing = cable;
            } else {
                guard.cables.insert(0, cable);
            }
        }
        self.save().await;
    }

    #[allow(dead_code)]
    pub async fn upsert_cable_link(&self, link: CableLink) {
        {
            let mut guard = self.data.write().await;
            if let Some(existing) = guard.cable_links.iter_mut().find(|c| c.id == link.id) {
                *existing = link;
            } else {
                guard.cable_links.insert(0, link);
            }
        }
        self.save().await;
    }

    pub async fn delete_cable(&self, id: &str) -> bool {
        let removed = {
            let mut guard = self.data.write().await;
            let before = guard.cables.len();
            guard.cables.retain(|c| c.id != id);
            guard.cables.len() < before
        };
        if removed {
            self.save().await;
        }
        removed
    }

    pub async fn upsert_custom_port(&self, profile: CustomPortProfile) {
        {
            let mut guard = self.data.write().await;
            if let Some(existing) = guard.custom_ports.iter_mut().find(|p| p.id == profile.id) {
                *existing = profile;
            } else {
                guard.custom_ports.push(profile);
            }
        }
        self.save().await;
    }

    pub async fn delete_custom_port(&self, id: &str) -> bool {
        let removed = {
            let mut guard = self.data.write().await;
            let before = guard.custom_ports.len();
            guard.custom_ports.retain(|p| p.id != id);
            guard.custom_ports.len() < before
        };
        if removed {
            self.save().await;
        }
        removed
    }

    pub async fn delete_host(&self, ip: &str) -> bool {
        let removed = {
            let mut guard = self.data.write().await;
            let before = guard.hosts.len();
            guard.hosts.retain(|h| h.ip != ip);
            guard.hosts.len() < before
        };
        if removed {
            self.save().await;
        }
        removed
    }
}

fn compare_ip(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<u8> = a.split('.').filter_map(|s| s.parse::<u8>().ok()).collect();
    let pb: Vec<u8> = b.split('.').filter_map(|s| s.parse::<u8>().ok()).collect();
    pa.cmp(&pb)
}
