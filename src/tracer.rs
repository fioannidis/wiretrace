use crate::cmd_util::silent_command;
use crate::models::DeviceType;
use crate::store::Store;
use axum::extract::ws::{Message, WebSocket};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, Semaphore};

#[derive(Debug, Clone, Serialize)]
pub struct TraceEvent {
    pub event: String,
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub device_type: String,
    pub miss_count: u32,
    pub timestamp: String,
}

#[derive(Clone)]
pub struct HostTraceState {
    pub online: bool,
    pub miss_count: u32,
    pub last_seen: Instant,
    pub last_alert_ts: Option<Instant>,
}

#[derive(Clone)]
pub struct TracerState {
    pub enabled: Arc<AtomicBool>,
    pub tx: broadcast::Sender<String>,
}

impl TracerState {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            enabled: Arc::new(AtomicBool::new(false)),
            tx,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, val: bool) {
        self.enabled.store(val, Ordering::Relaxed);
    }
}

async fn host_is_reachable(ip_str: &str, ports: &[u16]) -> bool {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };

    if !ports.is_empty() {
        let mut set = tokio::task::JoinSet::new();
        for &p in ports.iter().take(3) {
            let addr = SocketAddr::new(ip, p);
            set.spawn(async move {
                tokio::time::timeout(Duration::from_millis(320), TcpStream::connect(addr))
                    .await
                    .map(|r| r.is_ok())
                    .unwrap_or(false)
            });
        }
        while let Some(res) = set.join_next().await {
            if matches!(res, Ok(true)) {
                return true;
            }
        }
    }

    let ip_owned = ip.to_string();
    tokio::task::spawn_blocking(move || {
        let Ok(out) = silent_command("ping")
            .args(["-n", "1", "-w", "300", &ip_owned])
            .output()
        else {
            return false;
        };
        let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        out.status.success() && text.contains("ttl=")
    })
    .await
    .unwrap_or(false)
}

fn miss_threshold(dt: &DeviceType) -> u32 {
    match dt {
        DeviceType::Phone | DeviceType::TV | DeviceType::SmartHome => 4,
        _ => 3,
    }
}

pub async fn start_tracer_loop(store: Store, tracer: TracerState) {
    let mut states: HashMap<String, HostTraceState> = HashMap::new();
    let sem = Arc::new(Semaphore::new(32));

    loop {
        tokio::time::sleep(Duration::from_millis(450)).await;
        if !tracer.is_enabled() {
            states.clear();
            continue;
        }

        let hosts: Vec<(String, Option<String>, Option<String>, DeviceType, Vec<u16>)> = {
            let guard = store.data.read().await;
            guard
                .hosts
                .iter()
                .filter(|h| h.online)
                .map(|h| {
                    (
                        h.ip.clone(),
                        h.mac.clone(),
                        h.friendly_name.clone().or_else(|| h.hostname.clone()),
                        h.device_type.clone(),
                        h.ports.iter().map(|p| p.port).collect(),
                    )
                })
                .collect()
        };

        let mut handles = Vec::with_capacity(hosts.len());
        for (ip, mac, hostname, dt, ports) in hosts {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                continue;
            };
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let reachable = host_is_reachable(&ip, &ports).await;
                (ip, mac, hostname, dt, reachable)
            }));
        }

        let now = Instant::now();
        for h in handles {
            let Ok((ip, mac, hostname, dt, reachable)) = h.await else {
                continue;
            };

            let key = mac.clone().unwrap_or_else(|| ip.clone());
            let entry = states.entry(key).or_insert(HostTraceState {
                online: true,
                miss_count: 0,
                last_seen: now,
                last_alert_ts: None,
            });

            if reachable {
                let was_offline = !entry.online;
                entry.online = true;
                entry.miss_count = 0;
                entry.last_seen = now;
                if was_offline {
                    let ev = TraceEvent {
                        event: "HOST_BACK_ONLINE".to_string(),
                        ip: ip.clone(),
                        mac: mac.clone(),
                        hostname: hostname.clone(),
                        device_type: dt.as_label().to_string(),
                        miss_count: 0,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                    };
                    if let Ok(json) = serde_json::to_string(&ev) {
                        let _ = tracer.tx.send(json);
                    }
                }
            } else {
                entry.miss_count = entry.miss_count.saturating_add(1);
                let threshold = miss_threshold(&dt);
                let cooldown_ok = entry
                    .last_alert_ts
                    .map(|t| now.duration_since(t) >= Duration::from_secs(15))
                    .unwrap_or(true);

                if entry.miss_count >= threshold && entry.online && cooldown_ok {
                    entry.online = false;
                    entry.last_alert_ts = Some(now);
                    let ev = TraceEvent {
                        event: "DROP_DETECTED".to_string(),
                        ip: ip.clone(),
                        mac: mac.clone(),
                        hostname: hostname.clone(),
                        device_type: dt.as_label().to_string(),
                        miss_count: entry.miss_count,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                    };
                    if let Ok(json) = serde_json::to_string(&ev) {
                        let _ = tracer.tx.send(json);
                    }
                    store
                        .add_log(
                            "cable",
                            "warn",
                            format!(
                                "Trace DROP_DETECTED: {} ({}) [{} misses]",
                                ip,
                                mac.as_deref().unwrap_or("unknown MAC"),
                                entry.miss_count
                            ),
                            Some(ip),
                        )
                        .await;
                }
            }
        }
    }
}

pub async fn handle_trace_ws(mut socket: WebSocket, tracer: TracerState) {
    let mut rx = tracer.tx.subscribe();
    let init_msg = serde_json::json!({
        "event": "TRACE_STATUS",
        "enabled": tracer.is_enabled()
    })
    .to_string();
    if socket.send(Message::Text(init_msg)).await.is_err() {
        return;
    }

    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(txt) => {
                        if socket.send(Message::Text(txt)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(txt))) => {
                        if txt.trim() == "enable" {
                            tracer.set_enabled(true);
                        } else if txt.trim() == "disable" {
                            tracer.set_enabled(false);
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}
