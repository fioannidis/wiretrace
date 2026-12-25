use crate::scanner;
use crate::store::Store;
use axum::extract::ws::{Message, WebSocket};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize)]
pub struct TraceEvent {
    pub event: String,
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub timestamp: String,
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

pub async fn start_tracer_loop(store: Store, tracer: TracerState) {
    let mut prev_online: HashMap<String, bool> = HashMap::new();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if !tracer.is_enabled() {
            prev_online.clear();
            continue;
        }

        let hosts: Vec<(String, Option<String>, Option<String>, Option<u16>, bool)> = {
            let guard = store.data.read().await;
            guard
                .hosts
                .iter()
                .filter(|h| h.online || prev_online.get(&h.ip).copied().unwrap_or(false))
                .map(|h| {
                    (
                        h.ip.clone(),
                        h.mac.clone(),
                        h.hostname.clone(),
                        h.ports.first().map(|p| p.port),
                        h.online,
                    )
                })
                .collect()
        };

        let arp = scanner::read_arp_table();
        let mut handles = Vec::with_capacity(hosts.len());
        for (ip, mac, hostname, port, was_online) in hosts {
            let in_arp = arp.contains_key(&ip);
            handles.push(tokio::spawn(async move {
                let tcp_ok = matches!(scanner::ping_once(&ip, port).await, Ok((true, _, _)));
                let now_online = tcp_ok || in_arp;
                (ip, mac, hostname, was_online, now_online)
            }));
        }

        for h in handles {
            if let Ok((ip, mac, hostname, was_online, now_online)) = h.await {
                let prev = prev_online.insert(ip.clone(), now_online).unwrap_or(was_online);
                if prev && !now_online {
                    let ev = TraceEvent {
                        event: "DROP_DETECTED".to_string(),
                        ip: ip.clone(),
                        mac: mac.clone(),
                        hostname: hostname.clone(),
                        timestamp: chrono::Utc::now().to_rfc3339(),
                    };
                    if let Ok(json) = serde_json::to_string(&ev) {
                        let _ = tracer.tx.send(json);
                    }
                    store
                        .add_log(
                            "cable",
                            "warn",
                            format!("Trace DROP_DETECTED: {} ({})", ip, mac.as_deref().unwrap_or("unknown MAC")),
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
