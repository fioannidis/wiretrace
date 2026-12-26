use crate::crypto;
use crate::diagnostics::{self, SecurityAlert};
use crate::models::{
    CableRun, CustomPortProfile, DeviceType, MonitorStatus, ScanStatus, Wiremap,
};
use crate::qr::{get_cable_qr, pair_cable_endpoint, PairCableReq};
use crate::scanner;
use crate::security_audit;
use crate::speed_check;
use crate::store::Store;
use crate::tls::TlsState;
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Extension, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::Utc;
use serde::Deserialize;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("../static/index.html");

#[derive(Clone)]
pub struct LanServerState {
    pub store: Store,
    pub scan_status: Arc<RwLock<ScanStatus>>,
    pub monitor_status: Arc<RwLock<MonitorStatus>>,
    pub tls: Arc<TlsState>,
    pub diag: Arc<RwLock<SecurityAlert>>,
}

#[derive(Deserialize)]
struct DiffQuery {
    from: String,
    to: String,
}

#[derive(Deserialize)]
struct LoginReq {
    pin: String,
}

#[derive(Deserialize)]
struct SubnetScanReq {
    cidr: String,
}

#[derive(Deserialize)]
struct PortScanReq {
    ip: String,
    preset: String,
    custom_ports: Option<String>,
}

#[derive(Deserialize)]
struct PulseReq {
    ip: String,
    count: Option<u32>,
}

#[derive(Deserialize)]
struct WolReq {
    mac: String,
}

#[derive(Deserialize)]
struct PingReq {
    ip: String,
    port: Option<u16>,
}

#[derive(Deserialize)]
struct InspectReq {
    ip: String,
}

#[derive(Deserialize)]
struct CableReq {
    id: Option<String>,
    cable_code: String,
    cable_type: String,
    origin: String,
    destination: String,
    wiremap: Wiremap,
    port_flash_verified: bool,
    linked_ip: Option<String>,
    switch_port: Option<String>,
    length_m: Option<f32>,
    notes: Option<String>,
}

#[derive(Deserialize)]
struct CustomLogReq {
    category: Option<String>,
    level: Option<String>,
    message: String,
    target: Option<String>,
}

#[derive(Deserialize)]
struct WtraceExportReq {
    password: String,
}

#[derive(Deserialize)]
struct WtraceImportReq {
    payload_b64: String,
    password: String,
}

#[derive(Deserialize)]
struct HostOverrideReq {
    friendly_name: Option<String>,
    device_type: Option<String>,
    os_guess: Option<String>,
}

#[derive(Deserialize)]
struct TrustReq {
    trusted: bool,
    intruder: bool,
}

#[derive(Deserialize)]
struct TracerouteReq {
    ip: String,
}

#[derive(Deserialize)]
struct GithubReq {
    repo: String,
}

#[derive(Deserialize)]
struct CustomPortReq {
    id: Option<String>,
    port_spec: String,
    protocol: String,
    nickname: String,
    category: Option<String>,
    color: Option<String>,
    icon_tag: Option<String>,
    launch_template: Option<String>,
    include_in_quick: Option<bool>,
}

fn core_api_routes() -> Router<LanServerState> {
    Router::new()
        .route("/api/state", get(get_state))
        .route("/api/interfaces", get(get_interfaces))
        .route("/api/scan/status", get(get_scan_status))
        .route("/api/scan/subnet", post(post_scan_subnet))
        .route("/api/scan/ports", post(post_scan_ports))
        .route("/api/pulse", post(post_pulse))
        .route("/api/wol", post(post_wol))
        .route("/api/ping", post(post_ping))
        .route("/api/inspect", post(post_inspect))
        .route("/api/monitor/toggle", post(post_monitor_toggle))
        .route("/api/hosts/:ip", delete(delete_host))
        .route("/api/hosts/:ip/watch", post(toggle_host_watch))
        .route("/api/hosts/:ip/trust", post(post_host_trust))
        .route("/api/hosts/:ip/override", post(post_host_override))
        .route("/api/diagnostics", get(get_diagnostics))
        .route("/api/traceroute", post(post_traceroute))
        .route("/api/github/check", post(post_github_check))
        .route("/api/github/publish", post(post_github_publish))
        .route("/api/cables", post(upsert_cable))
        .route("/api/cables/:id", delete(delete_cable))
        .route("/api/logs", post(add_custom_log).delete(clear_logs))
        .route("/api/export/json", get(export_json))
        .route("/api/export/csv/hosts", get(export_hosts_csv))
        .route("/api/export/csv/cables", get(export_cables_csv))
        .route("/api/export/html", get(export_static_html))
        .route("/api/export/blueprint", get(export_static_html))
        .route("/api/ports/custom", post(post_custom_port))
        .route("/api/ports/custom/:id", delete(delete_custom_port))
        .route("/api/export/wtrace", post(post_export_wtrace))
        .route("/api/import/wtrace", post(post_import_wtrace))
        .route("/api/qr/:cable_id/:end", get(get_qr_route))
        .route("/api/cables/pair", post(post_pair_cable))
        .route("/api/speed-check", post(post_speed_check))
        .route("/api/snapshots", get(get_snapshots))
        .route("/api/diff", get(get_diff))
        .route("/api/security/audit", post(post_security_audit))
        .route("/api/security/report", get(get_security_report))
}

pub fn build_lan_router(state: LanServerState) -> Router {
    let protected = core_api_routes()
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/", get(serve_index))
        .route("/manifest.json", get(serve_manifest))
        .route("/api/auth/login", post(post_login))
        .route("/api/auth/check", get(get_auth_check))
        .route("/api/https/cert.pem", get(get_https_cert))
        .merge(protected)
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss:; manifest-src 'self'; frame-ancestors 'none';",
        ),
    );
    res
}

async fn is_request_authenticated(state: &LanServerState, headers: &HeaderMap) -> bool {
    let auth = state.tls.auth.lock().await;
    if auth.session_token.is_empty() {
        return false;
    }

    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("wt_session=") {
                if constant_time_eq(val.as_bytes(), auth.session_token.as_bytes()) {
                    return true;
                }
            }
        }
    }

    if let Some(auth_hdr) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth_hdr.strip_prefix("Bearer ") {
            if constant_time_eq(token.as_bytes(), auth.pin.as_bytes())
                || constant_time_eq(token.as_bytes(), auth.session_token.as_bytes())
            {
                return true;
            }
        }
    }

    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn require_auth(
    State(state): State<LanServerState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if is_request_authenticated(&state, req.headers()).await {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Authentication required" })),
        )
            .into_response()
    }
}

async fn post_login(
    State(state): State<LanServerState>,
    peer_ip: Option<Extension<IpAddr>>,
    Json(req): Json<LoginReq>,
) -> Response {
    let client_ip = peer_ip
        .map(|Extension(ip)| ip)
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));

    let mut auth = state.tls.auth.lock().await;
    if let Some((_cnt, Some(until))) = auth.attempts_by_ip.get(&client_ip).copied() {
        if Instant::now() < until {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": "Too many failed attempts from this IP. Wait 60s." })),
            )
                .into_response();
        } else {
            auth.attempts_by_ip.remove(&client_ip);
        }
    }

    if constant_time_eq(req.pin.trim().as_bytes(), auth.pin.as_bytes()) {
        auth.attempts_by_ip.remove(&client_ip);
        let cookie = format!(
            "wt_session={}; HttpOnly; Secure; SameSite=Strict; Path=/",
            auth.session_token
        );
        drop(auth);
        state
            .store
            .add_log("https", "info", format!("LAN client {} authenticated via PIN", client_ip), Some(client_ip.to_string()))
            .await;

        let mut res = (
            StatusCode::OK,
            Json(serde_json::json!({ "authenticated": true })),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&cookie) {
            res.headers_mut().insert(header::SET_COOKIE, hv);
        }
        res
    } else {
        let entry = auth.attempts_by_ip.entry(client_ip).or_insert((0, None));
        entry.0 += 1;
        if entry.0 >= 5 {
            entry.1 = Some(Instant::now() + Duration::from_secs(60));
        }
        drop(auth);
        state
            .store
            .add_log("https", "warn", format!("Failed PIN attempt from {}", client_ip), Some(client_ip.to_string()))
            .await;
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid PIN" })),
        )
            .into_response()
    }
}

async fn get_auth_check(State(state): State<LanServerState>, headers: HeaderMap) -> impl IntoResponse {
    let authed = is_request_authenticated(&state, &headers).await;
    Json(serde_json::json!({ "authenticated": authed, "local": false }))
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_manifest() -> impl IntoResponse {
    let manifest = serde_json::json!({
        "name": "WireTrace Network Mapper",
        "short_name": "WireTrace",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#090C10",
        "theme_color": "#090C10",
        "orientation": "portrait-primary"
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/manifest+json; charset=utf-8")],
        manifest.to_string(),
    )
}

async fn get_state(State(state): State<LanServerState>) -> impl IntoResponse {
    let data = state.store.data.read().await.clone();
    let scan_status = state.scan_status.read().await.clone();
    let monitor_status = state.monitor_status.read().await.clone();
    let mut https_status = state.tls.status.read().await.clone();
    https_status.access_pin = None; // Never leak PIN over network JSON
    let interfaces = scanner::detect_interfaces();

    Json(serde_json::json!({
        "data": data,
        "scan_status": scan_status,
        "monitor_status": monitor_status,
        "https_status": https_status,
        "interfaces": interfaces,
    }))
}

async fn get_interfaces() -> impl IntoResponse {
    Json(scanner::detect_interfaces())
}

async fn get_scan_status(State(state): State<LanServerState>) -> impl IntoResponse {
    Json(state.scan_status.read().await.clone())
}

async fn post_scan_subnet(
    State(state): State<LanServerState>,
    Json(req): Json<SubnetScanReq>,
) -> impl IntoResponse {
    {
        let st = state.scan_status.read().await;
        if st.running {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "A scan is already running" })),
            );
        }
    }
    let store = state.store.clone();
    let status = state.scan_status.clone();
    tokio::spawn(async move {
        scanner::run_subnet_scan(req.cidr, store, status).await;
    });
    (StatusCode::ACCEPTED, Json(serde_json::json!({ "started": true })))
}

async fn post_scan_ports(
    State(state): State<LanServerState>,
    Json(req): Json<PortScanReq>,
) -> impl IntoResponse {
    {
        let st = state.scan_status.read().await;
        if st.running {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": "A scan is already running" })),
            );
        }
    }
    let store = state.store.clone();
    let status = state.scan_status.clone();
    tokio::spawn(async move {
        scanner::run_port_scan(req.ip, req.preset, req.custom_ports, store, status).await;
    });
    (StatusCode::ACCEPTED, Json(serde_json::json!({ "started": true })))
}

async fn post_pulse(State(state): State<LanServerState>, Json(req): Json<PulseReq>) -> impl IntoResponse {
    match scanner::pulse_target_port(req.ip.clone(), req.count.unwrap_or(20)).await {
        Ok(sent) => {
            state
                .store
                .add_log("cable", "info", format!("Sent {} link-flash pulses to {}", sent, req.ip), Some(req.ip))
                .await;
            (StatusCode::OK, Json(serde_json::json!({ "sent": sent })))
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err }))),
    }
}

async fn post_wol(State(state): State<LanServerState>, Json(req): Json<WolReq>) -> impl IntoResponse {
    match scanner::send_wol(&req.mac).await {
        Ok(mac) => {
            state
                .store
                .add_log("system", "success", format!("Sent Wake-on-LAN packet to {}", mac), Some(mac.clone()))
                .await;
            (StatusCode::OK, Json(serde_json::json!({ "sent": true, "mac": mac })))
        }
        Err(err) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err }))),
    }
}

async fn post_ping(Json(req): Json<PingReq>) -> impl IntoResponse {
    match scanner::ping_once(&req.ip, req.port).await {
        Ok((online, latency_ms, port)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ip": req.ip, "online": online, "latency_ms": latency_ms, "port": port })),
        ),
        Err(err) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": err }))),
    }
}

async fn post_inspect(State(state): State<LanServerState>, Json(req): Json<InspectReq>) -> impl IntoResponse {
    let info = scanner::inspect_host_http(&req.ip).await;
    if let Some(hname) = info.get("hostname").and_then(|v| v.as_str()) {
        let mut guard = state.store.data.write().await;
        if let Some(host) = guard.hosts.iter_mut().find(|h| h.ip == req.ip) {
            host.hostname = Some(hname.to_string());
        }
        drop(guard);
        state.store.save().await;
    }
    Json(info)
}

async fn toggle_host_watch(State(state): State<LanServerState>, Path(ip): Path<String>) -> impl IntoResponse {
    let mut new_val = false;
    let found = {
        let mut guard = state.store.data.write().await;
        if let Some(h) = guard.hosts.iter_mut().find(|x| x.ip == ip) {
            h.watched = !h.watched;
            new_val = h.watched;
            true
        } else {
            false
        }
    };
    if found {
        state.store.save().await;
        (StatusCode::OK, Json(serde_json::json!({ "watched": new_val })))
    } else {
        (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "Host not found" })))
    }
}

async fn post_monitor_toggle(State(state): State<LanServerState>) -> impl IntoResponse {
    let mut m = state.monitor_status.write().await;
    m.active = !m.active;
    m.interval_secs = 20;
    let snapshot = m.clone();
    drop(m);
    state
        .store
        .add_log(
            "system",
            "info",
            if snapshot.active {
                "Started 20s background host uptime watchdog"
            } else {
                "Paused background host uptime watchdog"
            },
            None,
        )
        .await;
    Json(snapshot)
}

async fn delete_host(State(state): State<LanServerState>, Path(ip): Path<String>) -> impl IntoResponse {
    if state.store.delete_host(&ip).await {
        state
            .store
            .add_log("scan", "info", format!("Removed host {}", ip), Some(ip))
            .await;
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    }
}

async fn upsert_cable(State(state): State<LanServerState>, Json(req): Json<CableReq>) -> impl IntoResponse {
    let has_fault = req.wiremap.pins.iter().any(|p| {
        matches!(
            p,
            crate::models::PinStatus::Open
                | crate::models::PinStatus::Short
                | crate::models::PinStatus::Cross
        )
    });
    let all_pass = req.wiremap.pins[..8]
        .iter()
        .all(|p| matches!(p, crate::models::PinStatus::Pass));

    let status = if has_fault {
        "fault".to_string()
    } else if all_pass {
        "verified".to_string()
    } else {
        "untested".to_string()
    };

    let cable = CableRun {
        id: req.id.unwrap_or_else(|| Uuid::new_v4().to_string()),
        cable_code: req.cable_code.clone(),
        cable_type: req.cable_type,
        origin: req.origin,
        destination: req.destination,
        wiremap: req.wiremap,
        port_flash_verified: req.port_flash_verified,
        linked_ip: req.linked_ip.filter(|s| !s.trim().is_empty()),
        switch_port: req.switch_port.filter(|s| !s.trim().is_empty()),
        length_m: req.length_m,
        status: status.clone(),
        notes: req.notes.unwrap_or_default(),
        updated_at: Utc::now().to_rfc3339(),
    };

    state.store.upsert_cable(cable.clone()).await;
    state
        .store
        .add_log(
            "cable",
            if status == "fault" { "warn" } else { "success" },
            format!("Logged cable {} ({} -> {}) [{}]", cable.cable_code, cable.origin, cable.destination, status),
            cable.linked_ip.clone().or(Some(cable.cable_code.clone())),
        )
        .await;

    Json(cable)
}

async fn delete_cable(State(state): State<LanServerState>, Path(id): Path<String>) -> impl IntoResponse {
    if state.store.delete_cable(&id).await {
        state.store.add_log("cable", "info", format!("Deleted cable log {}", id), None).await;
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    }
}

async fn add_custom_log(State(state): State<LanServerState>, Json(req): Json<CustomLogReq>) -> impl IntoResponse {
    state
        .store
        .add_log(
            req.category.as_deref().unwrap_or("system"),
            req.level.as_deref().unwrap_or("info"),
            req.message,
            req.target,
        )
        .await;
    StatusCode::CREATED
}

async fn clear_logs(State(state): State<LanServerState>) -> impl IntoResponse {
    {
        let mut guard = state.store.data.write().await;
        guard.logs.clear();
    }
    state.store.save().await;
    StatusCode::OK
}

async fn get_https_cert(State(state): State<LanServerState>) -> Response {
    let pem = state.tls.cert_pem.read().await.clone();
    match pem {
        Some(body) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/x-pem-file"),
                (header::CONTENT_DISPOSITION, "attachment; filename=\"wiretrace-lan.crt\""),
            ],
            body,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "Deploy HTTPS LAN first.").into_response(),
    }
}

async fn export_json(State(state): State<LanServerState>) -> impl IntoResponse {
    let data = state.store.data.read().await.clone();
    let body = serde_json::to_string_pretty(&data).unwrap_or_default();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"wiretrace-export.json\""),
        ],
        body,
    )
}

async fn export_hosts_csv(State(state): State<LanServerState>) -> impl IntoResponse {
    let hosts = state.store.data.read().await.hosts.clone();
    let mut out = String::from("IP,Hostname,DeviceType,MAC,Vendor,SwitchPort,LatencyMs,OpenPorts,Online,LastSeen\n");
    for h in hosts {
        let ports = h.ports.iter().map(|p| format!("{}/{}", p.port, p.service)).collect::<Vec<_>>().join(" ");
        out.push_str(&format!(
            "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",{},{}\n",
            h.ip,
            h.hostname.unwrap_or_default().replace('"', "\"\""),
            h.device_type.as_label(),
            h.mac.unwrap_or_default(),
            h.vendor.unwrap_or_default().replace('"', "\"\""),
            h.switch_port.unwrap_or_default().replace('"', "\"\""),
            h.latency_ms.map(|v| v.to_string()).unwrap_or_default(),
            ports,
            h.online,
            h.last_seen
        ));
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"wiretrace-hosts.csv\""),
        ],
        out,
    )
}

async fn export_cables_csv(State(state): State<LanServerState>) -> impl IntoResponse {
    let cables = state.store.data.read().await.cables.clone();
    let mut out = String::from("CableCode,Type,Origin,Destination,SwitchPort,LinkedIP,LengthM,PortFlash,Status,Notes\n");
    for c in cables {
        out.push_str(&format!(
            "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",{},{},\"{}\"\n",
            c.cable_code.replace('"', "\"\""),
            c.cable_type.replace('"', "\"\""),
            c.origin.replace('"', "\"\""),
            c.destination.replace('"', "\"\""),
            c.switch_port.unwrap_or_default().replace('"', "\"\""),
            c.linked_ip.unwrap_or_default(),
            c.length_m.map(|v| v.to_string()).unwrap_or_default(),
            c.port_flash_verified,
            c.status,
            c.notes.replace('"', "\"\"")
        ));
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"wiretrace-cables.csv\""),
        ],
        out,
    )
}

async fn get_snapshots(State(state): State<LanServerState>) -> impl IntoResponse {
    let snaps = state.store.list_snapshots();
    let list: Vec<serde_json::Value> = snaps
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "timestamp": s.timestamp,
                "device_count": s.devices.len(),
                "cable_count": s.cables.len()
            })
        })
        .collect();
    Json(list)
}

async fn get_diff(
    State(state): State<LanServerState>,
    Query(q): Query<DiffQuery>,
) -> impl IntoResponse {
    match state.store.compute_diff(&q.from, &q.to) {
        Some(diff) => (StatusCode::OK, Json(serde_json::to_value(diff).unwrap())),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Snapshot not found" })),
        ),
    }
}

async fn post_security_audit(State(state): State<LanServerState>) -> impl IntoResponse {
    let report = security_audit::run_security_audit(&state.store).await;
    Json(report)
}

async fn get_security_report(State(state): State<LanServerState>) -> impl IntoResponse {
    let existing = {
        let guard = state.store.data.read().await;
        guard.last_security_audit.clone()
    };
    match existing {
        Some(rep) => Json(rep).into_response(),
        None => (
            StatusCode::OK,
            Json(serde_json::json!({
                "generated_at": "",
                "subnet_score": 100,
                "subnet_grade": "A",
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
                "info_count": 0,
                "device_scores": [],
                "findings": []
            })),
        )
            .into_response(),
    }
}

async fn get_qr_route(
    Path((cable_id, end)): Path<(String, String)>,
    State(state): State<LanServerState>,
) -> Response {
    get_cable_qr(Path((cable_id, end)), state.tls).await
}

async fn post_pair_cable(
    State(state): State<LanServerState>,
    Json(req): Json<PairCableReq>,
) -> impl IntoResponse {
    pair_cable_endpoint(state.store, Json(req)).await
}

async fn post_speed_check(State(state): State<LanServerState>) -> impl IntoResponse {
    let adapters = speed_check::run_speed_audit(state.store).await;
    Json(adapters)
}

async fn post_export_wtrace(
    State(state): State<LanServerState>,
    Json(req): Json<WtraceExportReq>,
) -> impl IntoResponse {
    match crypto::export_wtrace_b64(&state.store, &req.password).await {
        Ok(b64) => (
            StatusCode::OK,
            Json(serde_json::json!({ "filename": "wiretrace.wtrace", "payload_b64": b64 })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err })),
        ),
    }
}

async fn post_import_wtrace(
    State(state): State<LanServerState>,
    Json(req): Json<WtraceImportReq>,
) -> impl IntoResponse {
    match crypto::import_wtrace_b64(&state.store, &req.payload_b64, &req.password).await {
        Ok(count) => (
            StatusCode::OK,
            Json(serde_json::json!({ "imported_hosts": count })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err })),
        ),
    }
}

async fn export_static_html(State(state): State<LanServerState>) -> impl IntoResponse {
    let base_url = {
        let st = state.tls.status.read().await;
        st.primary_url
            .clone()
            .unwrap_or_else(|| "https://127.0.0.1:8443".to_string())
    };
    let html = crypto::render_static_viewer_html(&state.store, &base_url).await;
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"wiretrace-blueprint.html\"",
            ),
        ],
        html,
    )
}

async fn post_custom_port(
    State(state): State<LanServerState>,
    Json(req): Json<CustomPortReq>,
) -> impl IntoResponse {
    let profile = CustomPortProfile {
        id: req.id.unwrap_or_else(|| Uuid::new_v4().to_string()),
        port_spec: req.port_spec.trim().to_string(),
        protocol: req.protocol.trim().to_uppercase(),
        nickname: req.nickname.trim().to_string(),
        category: req.category.unwrap_or_else(|| "Custom".to_string()),
        color: req.color.unwrap_or_else(|| "#38BDF8".to_string()),
        icon_tag: req.icon_tag.unwrap_or_else(|| "APP".to_string()),
        launch_template: req.launch_template.filter(|s| !s.trim().is_empty()),
        include_in_quick: req.include_in_quick.unwrap_or(true),
    };
    state.store.upsert_custom_port(profile.clone()).await;
    state
        .store
        .add_log("port", "info", format!("Saved custom port profile {} ({})", profile.nickname, profile.port_spec), None)
        .await;
    Json(profile)
}

async fn delete_custom_port(
    State(state): State<LanServerState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if state.store.delete_custom_port(&id).await {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    }
}

async fn post_host_trust(
    State(state): State<LanServerState>,
    Path(ip): Path<String>,
    Json(req): Json<TrustReq>,
) -> impl IntoResponse {
    let mut found = false;
    {
        let mut guard = state.store.data.write().await;
        let mac_opt = guard.hosts.iter().find(|h| h.ip == ip).and_then(|h| h.mac.clone());
        if let Some(m) = &mac_opt {
            if req.trusted {
                if !guard.trusted_macs.iter().any(|x| x.eq_ignore_ascii_case(m)) {
                    guard.trusted_macs.push(m.clone());
                }
            } else {
                guard.trusted_macs.retain(|x| !x.eq_ignore_ascii_case(m));
            }
        }
        if let Some(h) = guard.hosts.iter_mut().find(|x| x.ip == ip) {
            h.trusted = req.trusted;
            h.intruder = req.intruder;
            if req.trusted || req.intruder {
                h.is_new = false;
            }
            found = true;
        }
    }
    if found {
        state.store.save().await;
        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
    } else {
        (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "Host not found" })))
    }
}

async fn get_diagnostics(State(state): State<LanServerState>) -> impl IntoResponse {
    Json(state.diag.read().await.clone())
}

async fn post_traceroute(Json(req): Json<TracerouteReq>) -> impl IntoResponse {
    match diagnostics::run_traceroute(&req.ip).await {
        Ok(hops) => (StatusCode::OK, Json(serde_json::to_value(hops).unwrap_or_default())),
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))),
    }
}

async fn post_host_override(
    State(state): State<LanServerState>,
    Path(ip): Path<String>,
    Json(req): Json<HostOverrideReq>,
) -> impl IntoResponse {
    let found = {
        let mut guard = state.store.data.write().await;
        if let Some(h) = guard.hosts.iter_mut().find(|x| x.ip == ip) {
            if let Some(name) = req.friendly_name {
                h.friendly_name = if name.trim().is_empty() { None } else { Some(name.trim().to_string()) };
            }
            if let Some(dt) = req.device_type {
                h.device_type = DeviceType::from_str_loose(&dt);
            }
            if let Some(os) = req.os_guess {
                h.os_guess = if os.trim().is_empty() { None } else { Some(os.trim().to_string()) };
            }
            h.manual_override = true;
            h.confidence = 100;
            if !h.identity_clues.iter().any(|c| c == "Manual Override") {
                h.identity_clues.insert(0, "Manual Override".to_string());
            }
            true
        } else {
            false
        }
    };
    if found {
        state.store.save().await;
        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
    } else {
        (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "Host not found" })))
    }
}

fn is_valid_github_repo(repo: &str) -> bool {
    let parts: Vec<&str> = repo.split('/').collect();
    if parts.len() != 2 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 64
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    })
}

async fn post_github_check(
    State(state): State<LanServerState>,
    Json(req): Json<GithubReq>,
) -> impl IntoResponse {
    let repo = req.repo.trim().to_string();
    if !is_valid_github_repo(&repo) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Use valid owner/repo format" })),
        );
    }
    {
        let mut guard = state.store.data.write().await;
        guard.github_repo = Some(repo.clone());
    }
    state.store.save().await;

    let ps = format!(
        "$r = Invoke-RestMethod -Uri 'https://api.github.com/repos/{}/releases/latest' -Headers @{{'User-Agent'='WireTrace'}}; $r | Select-Object tag_name, html_url, name | ConvertTo-Json -Compress",
        repo
    );
    match tokio::task::spawn_blocking(move || {
        crate::cmd_util::silent_command("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .output()
    })
    .await
    {
        Ok(Ok(out)) if out.status.success() => {
            let txt = String::from_utf8_lossy(&out.stdout).to_string();
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                return (StatusCode::OK, Json(val));
            }
            (StatusCode::OK, Json(serde_json::json!({ "tag_name": "current", "current_version": env!("CARGO_PKG_VERSION") })))
        }
        _ => (
            StatusCode::OK,
            Json(serde_json::json!({
                "tag_name": env!("CARGO_PKG_VERSION"),
                "note": "No published GitHub release found yet (or offline)"
            })),
        ),
    }
}

async fn post_github_publish(
    State(state): State<LanServerState>,
    Json(req): Json<GithubReq>,
) -> impl IntoResponse {
    let repo = req.repo.trim().to_string();
    if repo.is_empty() || !repo.contains('/') || repo.contains(' ') {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Use owner/repo format" })),
        );
    }
    let res = tokio::task::spawn_blocking(move || {
        let _ = crate::cmd_util::silent_command("git").args(["init"]).output();
        let _ = crate::cmd_util::silent_command("git").args(["add", "."]).output();
        let _ = crate::cmd_util::silent_command("git")
            .args(["commit", "-m", "WireTrace release"])
            .output();
        crate::cmd_util::silent_command("gh")
            .args(["repo", "create", &repo, "--public", "--source=.", "--push"])
            .output()
    })
    .await;

    match res {
        Ok(Ok(out)) if out.status.success() => {
            state
                .store
                .add_log("system", "success", "Published WireTrace project to GitHub", None)
                .await;
            (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
        }
        Ok(Ok(out)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": String::from_utf8_lossy(&out.stderr).trim().to_string()
            })),
        ),
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "git / gh CLI not available" })),
        ),
    }
}
