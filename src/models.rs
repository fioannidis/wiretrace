use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeviceType {
    Router,
    Switch,
    PC,
    Server,
    NAS,
    Camera,
    SmartHome,
    Printer,
    Phone,
    TV,
    Unknown,
}

impl Default for DeviceType {
    fn default() -> Self {
        Self::Unknown
    }
}

impl DeviceType {
    pub fn as_label(&self) -> &'static str {
        match self {
            Self::Router => "Router",
            Self::Switch => "Switch",
            Self::PC => "PC",
            Self::Server => "Server",
            Self::NAS => "NAS",
            Self::Camera => "Camera",
            Self::SmartHome => "SmartHome",
            Self::Printer => "Printer",
            Self::Phone => "Phone",
            Self::TV => "TV",
            Self::Unknown => "Unknown",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "router" => Self::Router,
            "switch" => Self::Switch,
            "pc" => Self::PC,
            "server" => Self::Server,
            "nas" => Self::NAS,
            "camera" => Self::Camera,
            "smarthome" | "smart_home" => Self::SmartHome,
            "printer" => Self::Printer,
            "phone" => Self::Phone,
            "tv" => Self::TV,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PinStatus {
    Pass,
    Open,
    Short,
    Cross,
    Untested,
}

impl Default for PinStatus {
    fn default() -> Self {
        Self::Untested
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Wiremap {
    pub pins: [PinStatus; 9],
}

impl Default for Wiremap {
    fn default() -> Self {
        Self {
            pins: std::array::from_fn(|_| PinStatus::Untested),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomPortProfile {
    pub id: String,
    pub port_spec: String,
    pub protocol: String,
    pub nickname: String,
    pub category: String,
    pub color: String,
    pub icon_tag: String,
    pub launch_template: Option<String>,
    #[serde(default = "default_true")]
    pub include_in_quick: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortService {
    pub port: u16,
    pub proto: String,
    pub service: String,
    pub title: Option<String>,
    pub banner: Option<String>,
    pub launch_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub protocol: String,
    pub service: String,
    pub latency_ms: u64,
    pub banner: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub launch_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CableEndpoint {
    pub device_mac: String,
    pub port_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CableLink {
    pub id: String,
    pub end_a: Option<CableEndpoint>,
    pub end_b: Option<CableEndpoint>,
    pub color: String,
    pub category: String,
    pub length_m: Option<f32>,
    pub speed_mbps: Option<u32>,
    pub full_duplex: Option<bool>,
    #[serde(default)]
    pub bottleneck: bool,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRecord {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    #[serde(default)]
    pub device_type: DeviceType,
    #[serde(default)]
    pub os_guess: Option<String>,
    #[serde(default)]
    pub friendly_name: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub confidence: u8,
    #[serde(default)]
    pub identity_clues: Vec<String>,
    #[serde(default)]
    pub manual_override: bool,
    #[serde(default)]
    pub trusted: bool,
    #[serde(default)]
    pub intruder: bool,
    pub online: bool,
    pub latency_ms: Option<u64>,
    pub ports: Vec<PortInfo>,
    #[serde(default)]
    pub services: Vec<PortService>,
    pub switch_port: Option<String>,
    pub notes: String,
    pub first_seen: String,
    pub last_seen: String,
    #[serde(default)]
    pub is_new: bool,
    #[serde(default)]
    pub watched: bool,
    #[serde(default)]
    pub uptime_checks: u32,
    #[serde(default)]
    pub uptime_ok: u32,
    #[serde(default)]
    pub latency_history: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CableRun {
    pub id: String,
    pub cable_code: String,
    pub cable_type: String,
    pub origin: String,
    pub destination: String,
    pub wiremap: Wiremap,
    pub port_flash_verified: bool,
    pub linked_ip: Option<String>,
    pub switch_port: Option<String>,
    pub length_m: Option<f32>,
    pub status: String,
    pub notes: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: String,
    pub timestamp: String,
    pub category: String,
    pub level: String,
    pub message: String,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub timestamp: String,
    pub devices: HashMap<String, HostRecord>,
    pub cables: Vec<CableLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedHost {
    pub ip: String,
    pub added_ports: Vec<u16>,
    pub removed_ports: Vec<u16>,
    pub status_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyDiff {
    pub from_ts: String,
    pub to_ts: String,
    pub added: Vec<HostRecord>,
    pub removed: Vec<HostRecord>,
    pub changed: Vec<ChangedHost>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppData {
    pub hosts: Vec<HostRecord>,
    pub cables: Vec<CableRun>,
    #[serde(default)]
    pub cable_links: Vec<CableLink>,
    #[serde(default)]
    pub custom_ports: Vec<CustomPortProfile>,
    pub logs: Vec<LogEntry>,
    pub last_subnet: Option<String>,
    #[serde(default)]
    pub github_repo: Option<String>,
    #[serde(default)]
    pub trusted_macs: Vec<String>,
    #[serde(default)]
    pub baseline_gateway_mac: Option<String>,
    #[serde(default)]
    pub last_security_audit: Option<crate::security_audit::SecurityAuditReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub ip: String,
    pub suggested_cidr: String,
    #[serde(default)]
    pub speed_mbps: Option<u32>,
    #[serde(default)]
    pub full_duplex: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanStatus {
    pub running: bool,
    pub mode: String,
    pub target: String,
    pub progress: u32,
    pub total: u32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HttpsStatus {
    pub active: bool,
    pub port: u16,
    pub urls: Vec<String>,
    pub primary_url: Option<String>,
    pub started_at: Option<String>,
    #[serde(default)]
    pub access_pin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MonitorStatus {
    pub active: bool,
    pub interval_secs: u64,
    pub last_run: Option<String>,
}
