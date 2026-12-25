use crate::diagnostics::{self, SecurityAlert, TraceHop};
use crate::models::{
    AppData, CableRun, CustomPortProfile, DeviceType, HttpsStatus, MonitorStatus,
    NetworkInterfaceInfo, PinStatus, ScanStatus, Wiremap,
};
use crate::scanner;
use crate::server::{build_lan_router, LanServerState};
use crate::store::Store;
use crate::tls::{start_https_lan, stop_https_lan, TlsState};
use crate::tracer::TracerState;
use chrono::Utc;
use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Pos2, Rect,
    RichText, Sense, Stroke, Vec2,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::RwLock;
use uuid::Uuid;

const BG_APP: Color32 = Color32::from_rgb(9, 12, 16);
const BG_BAR: Color32 = Color32::from_rgb(13, 17, 23);
const BG_CARD: Color32 = Color32::from_rgb(17, 22, 34);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(31, 41, 55);
const BORDER_DIV: Color32 = Color32::from_rgb(28, 35, 51);
const ACCENT_CYAN: Color32 = Color32::from_rgb(0, 229, 255);
const ACCENT_EMERALD: Color32 = Color32::from_rgb(16, 185, 129);
const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
const ACCENT_CRIMSON: Color32 = Color32::from_rgb(239, 68, 68);
const ACCENT_ORANGE: Color32 = Color32::from_rgb(255, 87, 34);

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    if let Ok(ui_bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe".to_owned(), Arc::new(FontData::from_owned(ui_bytes)));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe".to_owned());
    }
    let mono_path = if std::path::Path::new(r"C:\Windows\Fonts\CascadiaMono.ttf").exists() {
        r"C:\Windows\Fonts\CascadiaMono.ttf"
    } else {
        r"C:\Windows\Fonts\consola.ttf"
    };
    if let Ok(mono_bytes) = std::fs::read(mono_path) {
        fonts
            .font_data
            .insert("mono_sys".to_owned(), Arc::new(FontData::from_owned(mono_bytes)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "mono_sys".to_owned());
    }
    ctx.set_fonts(fonts);
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Map,
    Ports,
    CustomPorts,
    CamerasIot,
    Cables,
    Diagnostics,
    Logs,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum MapFilter {
    All,
    WithPorts,
    Cabled,
    NewOnly,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum HostChip {
    All,
    Online,
    New,
    CamerasIot,
    ServersNas,
    Offline,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum PortPreset {
    Quick,
    Standard,
    Custom,
}

struct PingSession {
    ip: String,
    samples: Arc<std::sync::Mutex<Vec<Option<u64>>>>,
    active: Arc<std::sync::atomic::AtomicBool>,
}

pub struct WireTraceApp {
    rt: Arc<Runtime>,
    store: Store,
    scan_status: Arc<RwLock<ScanStatus>>,
    monitor_status: Arc<RwLock<MonitorStatus>>,
    tls: Arc<TlsState>,
    tracer: TracerState,
    diag_state: Arc<RwLock<SecurityAlert>>,

    last_rev: u64,
    cached_data: AppData,
    cached_scan: ScanStatus,
    cached_https: HttpsStatus,
    cached_monitor: MonitorStatus,
    cached_diag: SecurityAlert,
    interfaces: Vec<NetworkInterfaceInfo>,

    tab: Tab,
    search: String,
    subnet_input: String,
    selected_ip: Option<String>,
    map_filter: MapFilter,
    map_pan: Vec2,
    map_zoom: f32,
    node_offsets: HashMap<String, Vec2>,
    dragging_node: Option<String>,

    override_name: String,
    override_type: DeviceType,
    override_os: String,
    override_loaded_ip: Option<String>,

    port_target_ip: String,
    port_preset: PortPreset,
    custom_ports: String,
    host_chip: HostChip,

    cable_edit_id: Option<String>,
    cable_code: String,
    cable_type: String,
    cable_origin: String,
    cable_dest: String,
    cable_switch_port: String,
    cable_length: String,
    cable_linked_ip: String,
    cable_port_flash: bool,
    cable_notes: String,
    cable_pins: [PinStatus; 9],

    trace_target_ip: String,
    trace_hops: Arc<std::sync::Mutex<Vec<TraceHop>>>,
    trace_running: Arc<std::sync::atomic::AtomicBool>,

    cp_spec: String,
    cp_proto: String,
    cp_nick: String,
    cp_cat: String,
    cp_url: String,
    cp_quick: bool,

    manual_note: String,
    github_repo_input: String,
    show_settings_win: bool,
    toast_msg: Option<(String, std::time::Instant)>,
    show_https_panel: bool,
    show_install_banner: bool,
    ping_session: Option<PingSession>,
}

impl WireTraceApp {
    pub fn new(
        rt: Arc<Runtime>,
        store: Store,
        scan_status: Arc<RwLock<ScanStatus>>,
        monitor_status: Arc<RwLock<MonitorStatus>>,
        tls: Arc<TlsState>,
        tracer: TracerState,
        diag_state: Arc<RwLock<SecurityAlert>>,
    ) -> Self {
        let interfaces = scanner::detect_interfaces();
        let cached_data = store.data.blocking_read().clone();
        let default_cidr = cached_data
            .last_subnet
            .clone()
            .or_else(|| interfaces.first().map(|i| i.suggested_cidr.clone()))
            .unwrap_or_else(|| "192.168.1.0/24".to_string());
        let next_cable = format!("CBL-{:03}", cached_data.cables.len() + 1);
        let github_repo_input = cached_data.github_repo.clone().unwrap_or_default();

        Self {
            rt,
            store,
            scan_status,
            monitor_status,
            tls,
            tracer,
            diag_state,
            last_rev: 0,
            cached_data,
            cached_scan: ScanStatus::default(),
            cached_https: HttpsStatus::default(),
            cached_monitor: MonitorStatus::default(),
            cached_diag: SecurityAlert::default(),
            interfaces,
            tab: Tab::Map,
            search: String::new(),
            subnet_input: default_cidr,
            selected_ip: None,
            map_filter: MapFilter::All,
            map_pan: Vec2::ZERO,
            map_zoom: 1.0,
            node_offsets: HashMap::new(),
            dragging_node: None,
            override_name: String::new(),
            override_type: DeviceType::Unknown,
            override_os: String::new(),
            override_loaded_ip: None,
            port_target_ip: String::new(),
            port_preset: PortPreset::Quick,
            custom_ports: "1-1024,3306,8080".to_string(),
            host_chip: HostChip::All,
            cable_edit_id: None,
            cable_code: next_cable,
            cable_type: "RJ45 Cat6".to_string(),
            cable_origin: String::new(),
            cable_dest: String::new(),
            cable_switch_port: String::new(),
            cable_length: String::new(),
            cable_linked_ip: String::new(),
            cable_port_flash: false,
            cable_notes: String::new(),
            cable_pins: std::array::from_fn(|_| PinStatus::Untested),
            trace_target_ip: "1.1.1.1".to_string(),
            trace_hops: Arc::new(std::sync::Mutex::new(Vec::new())),
            trace_running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cp_spec: "8123".to_string(),
            cp_proto: "TCP".to_string(),
            cp_nick: "Home Assistant".to_string(),
            cp_cat: "SmartHome".to_string(),
            cp_url: "http://{ip}:{port}".to_string(),
            cp_quick: true,
            manual_note: String::new(),
            github_repo_input,
            show_settings_win: false,
            toast_msg: None,
            show_https_panel: false,
            show_install_banner: !is_running_from_install_dir(),
            ping_session: None,
        }
    }

    fn toast(&mut self, msg: impl Into<String>) {
        self.toast_msg = Some((msg.into(), std::time::Instant::now()));
    }

    fn refresh_cache(&mut self) {
        let rev = self.store.current_revision();
        if rev != self.last_rev {
            if let Ok(guard) = self.store.data.try_read() {
                self.cached_data = guard.clone();
                self.last_rev = rev;
            }
        }
        if let Ok(st) = self.scan_status.try_read() {
            self.cached_scan = st.clone();
        }
        if let Ok(ht) = self.tls.status.try_read() {
            self.cached_https = ht.clone();
        }
        if let Ok(mn) = self.monitor_status.try_read() {
            self.cached_monitor = mn.clone();
        }
        if let Ok(dg) = self.diag_state.try_read() {
            self.cached_diag = dg.clone();
        }
    }

    fn start_subnet_sweep(&mut self) {
        if self.cached_scan.running {
            self.toast("A scan is already running");
            return;
        }
        let cidr = self.subnet_input.trim().to_string();
        if cidr.is_empty() {
            return;
        }
        let store = self.store.clone();
        let status = self.scan_status.clone();
        self.rt.spawn(async move {
            scanner::run_subnet_scan(cidr, store, status).await;
        });
        self.toast(format!("Sweeping {}...", self.subnet_input));
    }

    fn start_port_scan(&mut self, ip: String, preset: PortPreset) {
        if self.cached_scan.running {
            self.toast("A scan is already running");
            return;
        }
        let preset_str = match preset {
            PortPreset::Quick => "quick",
            PortPreset::Standard => "standard",
            PortPreset::Custom => "custom",
        }
        .to_string();
        let custom = if preset == PortPreset::Custom {
            Some(self.custom_ports.clone())
        } else {
            None
        };
        let store = self.store.clone();
        let status = self.scan_status.clone();
        self.rt.spawn(async move {
            scanner::run_port_scan(ip, preset_str, custom, store, status).await;
        });
        self.toast("Port scan started");
    }

    fn deploy_https(&mut self) {
        let state = LanServerState {
            store: self.store.clone(),
            scan_status: self.scan_status.clone(),
            monitor_status: self.monitor_status.clone(),
            tls: self.tls.clone(),
            tracer: self.tracer.clone(),
        };
        let router = build_lan_router(state);
        let tls = self.tls.clone();
        let store = self.store.clone();
        self.rt.spawn(async move {
            let _ = start_https_lan(tls, router, 8443, store).await;
        });
        self.show_https_panel = true;
        self.toast("Deploying PIN-protected HTTPS LAN on port 8443");
    }

    fn stop_https(&mut self) {
        let tls = self.tls.clone();
        let store = self.store.clone();
        self.rt.spawn(async move {
            stop_https_lan(tls, store).await;
        });
        self.show_https_panel = false;
        self.toast("HTTPS LAN stopped");
    }

    fn pulse_ip(&mut self, ip: String) {
        let store = self.store.clone();
        self.rt.spawn(async move {
            if let Ok(sent) = scanner::pulse_target_port(ip.clone(), 24).await {
                store
                    .add_log("cable", "info", format!("Sent {} link-flash pulses to {}", sent, ip), Some(ip))
                    .await;
            }
        });
        self.toast("Sent LED flash pulses");
    }

    fn wake_mac(&mut self, mac: String) {
        let store = self.store.clone();
        self.rt.spawn(async move {
            match scanner::send_wol(&mac).await {
                Ok(m) => {
                    store.add_log("system", "success", format!("Sent WoL packet to {}", m), Some(m)).await;
                }
                Err(e) => {
                    store.add_log("system", "error", e, None).await;
                }
            }
        });
        self.toast("Sent Wake-on-LAN magic packet");
    }

    fn set_trust_state(&mut self, ip: String, mac: Option<String>, trust: bool, intruder: bool) {
        let store = self.store.clone();
        self.rt.spawn(async move {
            {
                let mut guard = store.data.write().await;
                if let Some(m) = &mac {
                    if trust {
                        if !guard.trusted_macs.iter().any(|x| x.eq_ignore_ascii_case(m)) {
                            guard.trusted_macs.push(m.clone());
                        }
                    } else {
                        guard.trusted_macs.retain(|x| !x.eq_ignore_ascii_case(m));
                    }
                }
                if let Some(h) = guard.hosts.iter_mut().find(|x| x.ip == ip) {
                    h.trusted = trust;
                    h.intruder = intruder;
                    if trust || intruder {
                        h.is_new = false;
                    }
                }
            }
            store.save().await;
        });
        self.toast(if intruder {
            "Flagged device as intruder"
        } else {
            "Device marked as trusted"
        });
    }

    fn toggle_watchdog(&mut self) {
        let mon = self.monitor_status.clone();
        let store = self.store.clone();
        self.rt.spawn(async move {
            let active = {
                let mut m = mon.write().await;
                m.active = !m.active;
                m.interval_secs = 20;
                m.active
            };
            store
                .add_log(
                    "system",
                    "info",
                    if active { "Started 20s host uptime watchdog" } else { "Paused host uptime watchdog" },
                    None,
                )
                .await;
        });
    }

    fn start_live_ping(&mut self, ip: String) {
        if let Some(old) = &self.ping_session {
            old.active.store(false, std::sync::atomic::Ordering::Relaxed);
        }
        let samples = Arc::new(std::sync::Mutex::new(Vec::new()));
        let active = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let s_clone = samples.clone();
        let a_clone = active.clone();
        let ip_clone = ip.clone();
        self.rt.spawn(async move {
            while a_clone.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok((online, lat, _)) = scanner::ping_once(&ip_clone, None).await {
                    if let Ok(mut vec) = s_clone.lock() {
                        vec.push(if online { Some(lat.unwrap_or(1)) } else { None });
                        if vec.len() > 28 {
                            vec.remove(0);
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            }
        });
        self.ping_session = Some(PingSession { ip, samples, active });
    }

    fn start_traceroute(&mut self, ip: String) {
        if self.trace_running.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        self.trace_running.store(true, std::sync::atomic::Ordering::Relaxed);
        let hops_arc = self.trace_hops.clone();
        let run_arc = self.trace_running.clone();
        self.rt.spawn(async move {
            if let Ok(hops) = diagnostics::run_traceroute(&ip).await {
                if let Ok(mut g) = hops_arc.lock() {
                    *g = hops;
                }
            }
            run_arc.store(false, std::sync::atomic::Ordering::Relaxed);
        });
    }

    fn save_override(&mut self, ip: String) {
        let name = self.override_name.trim().to_string();
        let dt = self.override_type.clone();
        let os = self.override_os.trim().to_string();
        let store = self.store.clone();
        self.rt.spawn(async move {
            {
                let mut guard = store.data.write().await;
                if let Some(h) = guard.hosts.iter_mut().find(|x| x.ip == ip) {
                    h.friendly_name = if name.is_empty() { None } else { Some(name) };
                    h.device_type = dt;
                    h.os_guess = if os.is_empty() { None } else { Some(os) };
                    h.manual_override = true;
                    h.confidence = 100;
                    if !h.identity_clues.iter().any(|c| c == "Manual Override") {
                        h.identity_clues.insert(0, "Manual Override".to_string());
                    }
                }
            }
            store.save().await;
        });
        self.toast("Saved device override");
    }

    fn reset_cable_form(&mut self) {
        self.cable_edit_id = None;
        self.cable_code = format!("CBL-{:03}", self.cached_data.cables.len() + 1);
        self.cable_origin.clear();
        self.cable_dest.clear();
        self.cable_switch_port.clear();
        self.cable_length.clear();
        self.cable_linked_ip.clear();
        self.cable_port_flash = false;
        self.cable_notes.clear();
        self.cable_pins = std::array::from_fn(|_| PinStatus::Untested);
    }

    fn save_cable(&mut self) {
        if self.cable_code.trim().is_empty() || self.cable_origin.trim().is_empty() || self.cable_dest.trim().is_empty() {
            self.toast("Cable ID, Origin, and Destination are required");
            return;
        }
        let has_fault = self.cable_pins.iter().any(|p| matches!(p, PinStatus::Open | PinStatus::Short | PinStatus::Cross));
        let all_pass = self.cable_pins[..8].iter().all(|p| matches!(p, PinStatus::Pass));
        let status = if has_fault { "fault" } else if all_pass { "verified" } else { "untested" }.to_string();

        let cable = CableRun {
            id: self.cable_edit_id.clone().unwrap_or_else(|| Uuid::new_v4().to_string()),
            cable_code: self.cable_code.trim().to_string(),
            cable_type: self.cable_type.clone(),
            origin: self.cable_origin.trim().to_string(),
            destination: self.cable_dest.trim().to_string(),
            wiremap: Wiremap { pins: self.cable_pins.clone() },
            port_flash_verified: self.cable_port_flash,
            linked_ip: if self.cable_linked_ip.trim().is_empty() { None } else { Some(self.cable_linked_ip.trim().to_string()) },
            switch_port: if self.cable_switch_port.trim().is_empty() { None } else { Some(self.cable_switch_port.trim().to_string()) },
            length_m: self.cable_length.trim().parse::<f32>().ok(),
            status: status.clone(),
            notes: self.cable_notes.trim().to_string(),
            updated_at: Utc::now().to_rfc3339(),
        };

        let store = self.store.clone();
        let code = cable.cable_code.clone();
        self.rt.spawn(async move {
            store.upsert_cable(cable.clone()).await;
            store
                .add_log(
                    "cable",
                    if status == "fault" { "warn" } else { "success" },
                    format!("Logged cable {} ({} -> {}) [{}]", cable.cable_code, cable.origin, cable.destination, status),
                    cable.linked_ip.or(Some(cable.cable_code)),
                )
                .await;
        });
        self.toast(format!("Saved {}", code));
        self.reset_cable_form();
    }

    fn allow_windows_firewall(&mut self) {
        let ps = "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -Command \"netsh advfirewall firewall delete rule name=\\\"WireTrace HTTPS LAN\\\" 2>$null; netsh advfirewall firewall add rule name=\\\"WireTrace HTTPS LAN\\\" dir=in action=allow protocol=TCP localport=8443\"'";
        let _ = crate::cmd_util::silent_command("powershell").args(["-NoProfile", "-Command", ps]).spawn();
        self.toast("Approve UAC prompt to open TCP 8443");
    }

    fn create_desktop_shortcut(&mut self) {
        let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "wiretrace.exe".to_string());
        let workdir = std::env::current_dir().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| ".".to_string());
        let script = format!(
            "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\\WireTrace.lnk'); $s.TargetPath = '{}'; $s.WorkingDirectory = '{}'; $s.IconLocation = '{},0'; $s.Save()",
            exe.replace('\'', "''"), workdir.replace('\'', "''"), exe.replace('\'', "''")
        );
        let _ = crate::cmd_util::silent_command("powershell").args(["-NoProfile", "-Command", &script]).spawn();
        self.toast("Created WireTrace.lnk on Desktop");
    }

    fn install_to_windows(&mut self) {
        let Ok(exe) = std::env::current_exe() else { return; };
        let local_app = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".to_string());
        let app_data = std::env::var("APPDATA").unwrap_or_else(|_| ".".to_string());
        let install_dir = std::path::PathBuf::from(&local_app).join("Programs\\WireTrace");
        let _ = std::fs::create_dir_all(&install_dir);
        let dest_exe = install_dir.join("wiretrace.exe");
        if exe != dest_exe {
            let _ = std::fs::copy(&exe, &dest_exe);
        }
        let ps = format!(
            "$ws = New-Object -ComObject WScript.Shell; \
             $s1 = $ws.CreateShortcut('{app_data}\\Microsoft\\Windows\\Start Menu\\Programs\\WireTrace.lnk'); $s1.TargetPath = '{dest}'; $s1.WorkingDirectory = '{dir}'; $s1.IconLocation = '{dest},0'; $s1.Save(); \
             $s2 = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\\WireTrace.lnk'); $s2.TargetPath = '{dest}'; $s2.WorkingDirectory = '{dir}'; $s2.IconLocation = '{dest},0'; $s2.Save(); \
             New-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\wiretrace.exe' -Force | Out-Null; \
             Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\wiretrace.exe' -Name '(Default)' -Value '{dest}'; \
             New-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WireTrace' -Force | Out-Null; \
             Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WireTrace' -Name 'DisplayName' -Value 'WireTrace'; \
             Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WireTrace' -Name 'DisplayIcon' -Value '{dest},0'",
            app_data = app_data.replace('\'', "''"),
            dest = dest_exe.to_string_lossy().replace('\'', "''"),
            dir = install_dir.to_string_lossy().replace('\'', "''"),
        );
        let _ = crate::cmd_util::silent_command("powershell").args(["-NoProfile", "-Command", &ps]).spawn();
        self.show_install_banner = false;
        self.toast("Installed! Search 'WireTrace' in Windows taskbar.");
    }
}

fn is_running_from_install_dir() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false; };
    let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let expected = std::path::PathBuf::from(local_app).join("Programs\\WireTrace\\wiretrace.exe");
    exe.to_string_lossy().eq_ignore_ascii_case(&expected.to_string_lossy())
}

fn short_type_tag(dt: &DeviceType) -> &'static str {
    match dt {
        DeviceType::Router => "GW",
        DeviceType::Switch => "SW",
        DeviceType::Server => "SRV",
        DeviceType::NAS => "NAS",
        DeviceType::PC => "PC",
        DeviceType::Camera => "CAM",
        DeviceType::SmartHome => "IOT",
        DeviceType::Printer => "PRT",
        DeviceType::Phone => "PHN",
        DeviceType::TV => "TV",
        DeviceType::Unknown => "DEV",
    }
}

fn pill_button(ui: &mut egui::Ui, text: &str, fill: Color32, text_col: Color32) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(12.0).strong().color(text_col))
            .corner_radius(CornerRadius::same(16))
            .fill(fill)
            .min_size(Vec2::new(0.0, 28.0)),
    )
}

fn ui_toggle(ui: &mut egui::Ui, label: &str, on: bool) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(12.0).color(Color32::LIGHT_GRAY));
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(34.0, 18.0), Sense::click());
        if resp.clicked() {
            clicked = true;
        }
        let bg = if on { ACCENT_EMERALD } else { Color32::from_rgb(38, 48, 66) };
        ui.painter().rect_filled(rect, 9.0, bg);
        let knob_x = if on { rect.right() - 9.0 } else { rect.left() + 9.0 };
        ui.painter().circle_filled(Pos2::new(knob_x, rect.center().y), 6.5, Color32::WHITE);
    });
    clicked
}

fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_APP;
    visuals.panel_fill = BG_BAR;
    visuals.extreme_bg_color = Color32::from_rgb(6, 8, 12);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(24, 31, 46);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(34, 44, 66);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(51, 65, 85));
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.bg_fill = ACCENT_ORANGE;
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    visuals.selection.bg_fill = ACCENT_CYAN;
    visuals.window_corner_radius = CornerRadius::same(10);
    ctx.set_visuals(visuals);
}

impl eframe::App for WireTraceApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        configure_theme(ctx);
        self.refresh_cache();

        if self.cached_scan.running || self.cached_monitor.active || self.ping_session.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }

        egui::TopBottomPanel::top("topbar")
            .exact_height(58.0)
            .frame(egui::Frame::new().fill(BG_BAR).inner_margin(egui::Margin::symmetric(16, 10)).stroke(Stroke::new(1.0_f32, BORDER_DIV)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (logo_rect, _) = ui.allocate_exact_size(Vec2::new(26.0, 26.0), Sense::hover());
                    let lp = ui.painter_at(logo_rect);
                    lp.rect_filled(logo_rect, 6.0, Color32::from_rgb(20, 28, 42));
                    lp.line_segment(
                        [logo_rect.left_top() + Vec2::new(5.0, 6.0), logo_rect.center() + Vec2::new(-2.0, 7.0)],
                        Stroke::new(2.2_f32, ACCENT_ORANGE),
                    );
                    lp.line_segment(
                        [logo_rect.center() + Vec2::new(-2.0, 7.0), logo_rect.center() + Vec2::new(2.0, -5.0)],
                        Stroke::new(2.2_f32, ACCENT_ORANGE),
                    );
                    lp.line_segment(
                        [logo_rect.center() + Vec2::new(2.0, -5.0), logo_rect.right_bottom() + Vec2::new(-5.0, -6.0)],
                        Stroke::new(2.2_f32, ACCENT_CYAN),
                    );
                    ui.label(RichText::new("WIRETRACE").strong().size(17.0).color(Color32::WHITE));
                    ui.label(RichText::new(" v0.2 ").monospace().size(10.0).color(ACCENT_CYAN).background_color(Color32::from_rgb(16, 30, 44)));
                    ui.add_space(8.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .desired_width(240.0)
                            .hint_text("Search IP, MAC, port, or type:camera"),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.subnet_input)
                            .desired_width(132.0)
                            .font(FontId::monospace(12.5)),
                    );
                    if pill_button(ui, "Sweep Network", ACCENT_ORANGE, Color32::WHITE).clicked() {
                        self.start_subnet_sweep();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if pill_button(ui, "Print Blueprint", Color32::from_rgb(24, 31, 46), Color32::WHITE).clicked() {
                            let store = self.store.clone();
                            let base_url = self
                                .cached_https
                                .primary_url
                                .clone()
                                .unwrap_or_else(|| "https://127.0.0.1:8443".to_string());
                            self.rt.spawn(async move {
                                let html = crate::crypto::render_static_viewer_html(&store, &base_url).await;
                                let path = std::env::temp_dir().join("wiretrace-blueprint.html");
                                if std::fs::write(&path, html).is_ok() {
                                    let _ = crate::cmd_util::silent_command("cmd")
                                        .args(["/C", "start", "", &path.to_string_lossy()])
                                        .spawn();
                                }
                            });
                            self.toast("Opened Printable Blueprint");
                        }
                        if self.cached_https.active {
                            if let Some(url) = &self.cached_https.primary_url {
                                if pill_button(ui, "Open Web UI", Color32::from_rgb(24, 34, 48), ACCENT_CYAN).clicked() {
                                    let _ = crate::cmd_util::silent_command("cmd")
                                        .args(["/C", "start", "", url])
                                        .spawn();
                                }
                            }
                            if pill_button(
                                ui,
                                &format!("LIVE :{}  PIN {}", self.cached_https.port, self.cached_https.access_pin.as_deref().unwrap_or("------")),
                                ACCENT_EMERALD,
                                Color32::BLACK,
                            )
                            .clicked()
                            {
                                self.show_https_panel = !self.show_https_panel;
                            }
                        } else if pill_button(ui, "Deploy HTTPS LAN", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                            self.deploy_https();
                        }
                    });
                });
            });

        egui::SidePanel::left("sidebar")
            .exact_width(220.0)
            .frame(egui::Frame::new().fill(BG_BAR).inner_margin(egui::Margin::symmetric(12, 14)).stroke(Stroke::new(1.0_f32, BORDER_DIV)))
            .show(ctx, |ui| {
                let total_ports: usize = self.cached_data.hosts.iter().map(|h| h.ports.len()).sum();
                let cam_iot_cnt = self.cached_data.hosts.iter().filter(|h| matches!(h.device_type, DeviceType::Camera | DeviceType::SmartHome) || h.ports.iter().any(|p| p.port == 554 || p.port == 1883)).count();
                let groups = [
                    ("DISCOVERY", vec![
                        (Tab::Map, "Network Map", self.cached_data.hosts.len()),
                        (Tab::Ports, "Ports & Hosts", total_ports),
                        (Tab::CamerasIot, "Cameras & IoT", cam_iot_cnt),
                    ]),
                    ("PHYSICAL LAYER", vec![
                        (Tab::Cables, "Cable Log", self.cached_data.cables.len()),
                        (Tab::CustomPorts, "Port Builder", self.cached_data.custom_ports.len()),
                    ]),
                    ("DIAGNOSTICS", vec![
                        (Tab::Diagnostics, "Security & Ping", 0),
                        (Tab::Logs, "Activity Log", self.cached_data.logs.len()),
                    ]),
                ];

                for (group_title, items) in groups {
                    ui.label(RichText::new(group_title).size(10.0).strong().color(Color32::from_rgb(100, 116, 139)));
                    ui.add_space(4.0);
                    for (t, label, count) in items {
                        let selected = self.tab == t;
                        let (rect, resp) = ui.allocate_exact_size(Vec2::new(196.0, 34.0), Sense::click());
                        if resp.clicked() {
                            self.tab = t;
                        }
                        let bg = if selected {
                            Color32::from_rgb(27, 36, 50)
                        } else if resp.hovered() {
                            Color32::from_rgb(20, 26, 36)
                        } else {
                            Color32::TRANSPARENT
                        };
                        ui.painter().rect_filled(rect, 8.0, bg);
                        if selected {
                            let bar = Rect::from_min_size(rect.min + Vec2::new(0.0, 6.0), Vec2::new(3.0, rect.height() - 12.0));
                            ui.painter().rect_filled(bar, 2.0, Color32::from_rgb(56, 189, 248));
                        }
                        ui.painter().text(
                            Pos2::new(rect.left() + 14.0, rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            label,
                            FontId::proportional(13.0),
                            if selected { Color32::WHITE } else { Color32::LIGHT_GRAY },
                        );
                        if count > 0 {
                            ui.painter().text(
                                Pos2::new(rect.right() - 12.0, rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                count.to_string(),
                                FontId::monospace(10.5),
                                if selected { ACCENT_CYAN } else { Color32::from_rgb(100, 116, 139) },
                            );
                        }
                        ui.add_space(2.0);
                    }
                    ui.add_space(8.0);
                }

                ui.add_space(10.0);
                ui.separator();
                if ui_toggle(ui, "Trace Mode (1s)", self.tracer.is_enabled()) {
                    let next = !self.tracer.is_enabled();
                    self.tracer.set_enabled(next);
                    self.toast(if next { "Trace Mode LIVE" } else { "Trace Mode Off" });
                }
                if ui_toggle(ui, "Watchdog (20s)", self.cached_monitor.active) {
                    self.toggle_watchdog();
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    for iface in &self.interfaces {
                        ui.label(RichText::new(format!("{}: {}", iface.name, iface.ip)).font(FontId::monospace(10.5)).color(Color32::GRAY));
                    }
                    ui.label(RichText::new("Interfaces").strong().size(11.5).color(Color32::LIGHT_GRAY));
                    ui.separator();
                    if pill_button(ui, "Settings & Tools", Color32::from_rgb(24, 31, 46), Color32::LIGHT_GRAY).clicked() {
                        self.show_settings_win = !self.show_settings_win;
                    }
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_APP).inner_margin(egui::Margin::same(14)))
            .show(ctx, |ui| {
                if self.cached_diag.arp_spoof_detected {
                    egui::Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(239, 68, 68, 35))
                        .stroke(Stroke::new(1.0_f32, ACCENT_CRIMSON))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.label(RichText::new(&self.cached_diag.message).strong().color(ACCENT_CRIMSON));
                        });
                    ui.add_space(6.0);
                }

                if self.show_install_banner {
                    egui::Frame::new()
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Portable Mode (one-time use).").strong().color(ACCENT_CYAN));
                                if pill_button(ui, "Install to Windows", ACCENT_EMERALD, Color32::BLACK).clicked() {
                                    self.install_to_windows();
                                }
                                if pill_button(ui, "Keep One-Time Use", Color32::from_rgb(30, 38, 54), Color32::WHITE).clicked() {
                                    self.show_install_banner = false;
                                }
                            });
                        });
                    ui.add_space(6.0);
                }

                if self.cached_scan.running {
                    let pct = if self.cached_scan.total > 0 {
                        self.cached_scan.progress as f32 / self.cached_scan.total as f32
                    } else {
                        0.0
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&self.cached_scan.message).color(ACCENT_CYAN));
                        ui.add(egui::ProgressBar::new(pct).desired_width(240.0));
                    });
                    ui.add_space(6.0);
                }

                if self.show_https_panel && self.cached_https.active {
                    egui::Frame::new()
                        .fill(Color32::from_rgb(14, 34, 28))
                        .stroke(Stroke::new(1.0_f32, ACCENT_EMERALD))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(10))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("HTTPS LAN Active").strong().color(ACCENT_EMERALD));
                                if let Some(url) = &self.cached_https.primary_url {
                                    ui.label(RichText::new(url).monospace().color(Color32::WHITE));
                                    if pill_button(ui, "Copy URL", Color32::from_rgb(30, 42, 58), Color32::WHITE).clicked() {
                                        ctx.copy_text(url.clone());
                                        self.toast("Copied HTTPS URL");
                                    }
                                }
                                if let Some(pin) = &self.cached_https.access_pin {
                                    ui.label(RichText::new(format!("PIN: {}", pin)).monospace().strong().color(ACCENT_AMBER));
                                    if pill_button(ui, "Copy PIN", Color32::from_rgb(30, 42, 58), Color32::WHITE).clicked() {
                                        ctx.copy_text(pin.clone());
                                        self.toast("Copied PIN");
                                    }
                                }
                                if pill_button(ui, "Stop HTTPS", ACCENT_CRIMSON, Color32::WHITE).clicked() {
                                    self.stop_https();
                                }
                            });
                        });
                    ui.add_space(6.0);
                }

                match self.tab {
                    Tab::Map => self.render_map_tab(ui),
                    Tab::Ports => self.render_ports_tab(ui, false),
                    Tab::CustomPorts => self.render_custom_ports_tab(ui),
                    Tab::CamerasIot => self.render_ports_tab(ui, true),
                    Tab::Cables => self.render_cables_tab(ui),
                    Tab::Diagnostics => self.render_diagnostics_tab(ui),
                    Tab::Logs => self.render_logs_tab(ui),
                }
            });

        self.render_ping_window(ctx);
        self.render_settings_window(ctx);

        if let Some((msg, at)) = &self.toast_msg {
            if at.elapsed().as_secs_f32() < 3.0 {
                egui::Area::new(egui::Id::new("toast_area"))
                    .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -16.0))
                    .show(ctx, |ui| {
                        egui::Frame::popup(ui.style()).fill(BG_CARD).show(ui, |ui| {
                            ui.label(RichText::new(msg).color(Color32::WHITE));
                        });
                    });
            }
        }
    }
}

impl WireTraceApp {
    fn render_map_tab(&mut self, ui: &mut egui::Ui) {
        let total_ports: usize = self.cached_data.hosts.iter().map(|h| h.ports.len()).sum();
        let new_cnt = self.cached_data.hosts.iter().filter(|h| h.is_new && !h.trusted).count();
        let fault_cables = self.cached_data.cables.iter().filter(|c| c.status == "fault").count();

        ui.horizontal(|ui| {
            stat_box(ui, "Discovered Hosts", &self.cached_data.hosts.len().to_string(), Color32::WHITE);
            stat_box(ui, "Open Ports", &total_ports.to_string(), ACCENT_CYAN);
            stat_box(ui, "New / Untrusted", &new_cnt.to_string(), ACCENT_AMBER);
            stat_box(ui, "Cable Faults", &fault_cables.to_string(), ACCENT_CRIMSON);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if pill_button(ui, "Reset View", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                    self.map_pan = Vec2::ZERO;
                    self.map_zoom = 1.0;
                    self.node_offsets.clear();
                }
                if pill_button(ui, "Speed Audit", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                    let store = self.store.clone();
                    self.rt.spawn(async move {
                        let _ = crate::speed_check::run_speed_audit(store).await;
                    });
                    self.toast("Running Ghost Cable link-speed audit");
                }
                egui::ComboBox::from_id_salt("map_filter_cb")
                    .selected_text(match self.map_filter {
                        MapFilter::All => "All Nodes",
                        MapFilter::WithPorts => "With Ports",
                        MapFilter::Cabled => "Cabled",
                        MapFilter::NewOnly => "New / Untrusted",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.map_filter, MapFilter::All, "All Nodes");
                        ui.selectable_value(&mut self.map_filter, MapFilter::WithPorts, "With Ports");
                        ui.selectable_value(&mut self.map_filter, MapFilter::Cabled, "Cabled");
                        ui.selectable_value(&mut self.map_filter, MapFilter::NewOnly, "New / Untrusted");
                    });
            });
        });

        ui.add_space(8.0);

        ui.columns(2, |cols| {
            let (rect, resp) = cols[0].allocate_exact_size(
                Vec2::new(cols[0].available_width(), 365.0),
                Sense::click_and_drag(),
            );

            let scroll = cols[0].input(|i| i.raw_scroll_delta.y);
            if resp.hovered() && scroll != 0.0 {
                self.map_zoom = (self.map_zoom * if scroll > 0.0 { 1.1 } else { 0.9 }).clamp(0.45, 2.5);
            }

            let painter = cols[0].painter_at(rect);
            painter.rect_filled(rect, 10.0, Color32::from_rgb(10, 14, 20));
            let dot_col = Color32::from_rgb(24, 32, 46);
            let mut gx = rect.left() + 16.0;
            while gx < rect.right() {
                let mut gy = rect.top() + 16.0;
                while gy < rect.bottom() {
                    painter.circle_filled(Pos2::new(gx, gy), 1.0, dot_col);
                    gy += 24.0;
                }
                gx += 24.0;
            }
            painter.rect_stroke(rect, 10.0, Stroke::new(1.0_f32, BORDER_SUBTLE), egui::StrokeKind::Inside);

            let filtered: Vec<_> = self
                .cached_data
                .hosts
                .iter()
                .filter(|h| {
                    if !diagnostics::host_matches_filter(h, &self.search) {
                        return false;
                    }
                    match self.map_filter {
                        MapFilter::All => true,
                        MapFilter::WithPorts => !h.ports.is_empty(),
                        MapFilter::Cabled => self.cached_data.cables.iter().any(|c| c.linked_ip.as_deref() == Some(h.ip.as_str())),
                        MapFilter::NewOnly => h.is_new && !h.trusted,
                    }
                })
                .collect();

            if filtered.is_empty() {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Sweep a subnet to map your network",
                    FontId::proportional(14.0),
                    Color32::GRAY,
                );
            } else {
                let mut tier1 = Vec::new();
                let mut tier2 = Vec::new();
                let mut tier3 = Vec::new();
                for h in &filtered {
                    if h.device_type == DeviceType::Router || h.ip.ends_with(".1") || h.ip.ends_with(".254") {
                        tier1.push(*h);
                    } else if matches!(h.device_type, DeviceType::Switch | DeviceType::Server | DeviceType::NAS) {
                        tier2.push(*h);
                    } else {
                        tier3.push(*h);
                    }
                }
                if tier1.is_empty() && !filtered.is_empty() {
                    tier1.push(filtered[0]);
                    tier2.retain(|x| x.ip != filtered[0].ip);
                    tier3.retain(|x| x.ip != filtered[0].ip);
                }

                let origin = Pos2::new(rect.center().x, rect.top() + 48.0) + self.map_pan;
                let mut positions: Vec<(&crate::models::HostRecord, Pos2)> = Vec::with_capacity(filtered.len());

                fn place_row<'a>(
                    nodes: &[&'a crate::models::HostRecord],
                    y_offset: f32,
                    cols_per_row: usize,
                    origin: Pos2,
                    zoom: f32,
                    offsets: &HashMap<String, Vec2>,
                    out: &mut Vec<(&'a crate::models::HostRecord, Pos2)>,
                ) {
                    let spacing_x = 112.0 * zoom;
                    let spacing_y = 42.0 * zoom;
                    for (idx, h) in nodes.iter().enumerate() {
                        let row = idx / cols_per_row.max(1);
                        let col = idx % cols_per_row.max(1);
                        let row_len = if (row + 1) * cols_per_row <= nodes.len() {
                            cols_per_row
                        } else {
                            nodes.len() - row * cols_per_row
                        };
                        let x = origin.x + (col as f32 - (row_len as f32 - 1.0) / 2.0) * spacing_x;
                        let y = origin.y + y_offset * zoom + row as f32 * spacing_y;
                        let manual = offsets.get(&h.ip).copied().unwrap_or(Vec2::ZERO);
                        out.push((*h, Pos2::new(x, y) + manual));
                    }
                }

                place_row(&tier1, 0.0, 4, origin, self.map_zoom, &self.node_offsets, &mut positions);
                place_row(&tier2, 72.0, 5, origin, self.map_zoom, &self.node_offsets, &mut positions);
                let tier3_y = if tier2.is_empty() { 82.0 } else { 150.0 };
                place_row(&tier3, tier3_y, 5, origin, self.map_zoom, &self.node_offsets, &mut positions);

                let hub_pos = positions.first().map(|(_, p)| *p).unwrap_or(origin);
                for (i, (h, p)) in positions.iter().enumerate() {
                    if i == 0 {
                        continue;
                    }
                    let cable = self.cached_data.cables.iter().find(|c| c.linked_ip.as_deref() == Some(h.ip.as_str()));
                    let link = self.cached_data.cable_links.iter().find(|l| {
                        l.end_a.as_ref().map(|e| e.device_mac.as_str()) == h.mac.as_deref()
                            || l.end_b.as_ref().map(|e| e.device_mac.as_str()) == h.mac.as_deref()
                    });
                    let is_bottleneck = link.map(|l| l.bottleneck).unwrap_or(false) || cable.map(|c| c.status == "fault").unwrap_or(false);

                    if is_bottleneck {
                        painter.add(egui::Shape::dashed_line(&[hub_pos, *p], Stroke::new(1.8_f32, ACCENT_CRIMSON), 6.0, 4.0));
                    } else {
                        let line_col = if cable.is_some() {
                            ACCENT_EMERALD
                        } else if !h.ports.is_empty() {
                            Color32::from_rgba_unmultiplied(0, 229, 255, 110)
                        } else {
                            Color32::from_rgb(38, 48, 66)
                        };
                        painter.line_segment([hub_pos, *p], Stroke::new(1.2_f32, line_col));
                    }
                }

                if resp.drag_started() {
                    if let Some(sp) = resp.interact_pointer_pos() {
                        self.dragging_node = positions
                            .iter()
                            .find(|(_, p)| Rect::from_center_size(*p, Vec2::new(98.0, 28.0)).contains(sp))
                            .map(|(h, _)| h.ip.clone());
                    }
                }
                if resp.dragged() {
                    if let Some(ref nip) = self.dragging_node {
                        let entry = self.node_offsets.entry(nip.clone()).or_insert(Vec2::ZERO);
                        *entry += resp.drag_delta();
                    } else {
                        self.map_pan += resp.drag_delta();
                    }
                }
                if resp.drag_stopped() {
                    self.dragging_node = None;
                }

                let click_pos = resp.clicked().then(|| resp.interact_pointer_pos()).flatten();
                let hover_pos = resp.hover_pos();
                let mut hovered_host = None;

                for (h, p) in positions {
                    let node_rect = Rect::from_center_size(p, Vec2::new(98.0, 28.0));
                    if let Some(cp) = click_pos {
                        if node_rect.contains(cp) {
                            self.selected_ip = Some(h.ip.clone());
                        }
                    }
                    if let Some(hp) = hover_pos {
                        if node_rect.contains(hp) {
                            hovered_host = Some(h);
                        }
                    }

                    let selected = self.selected_ip.as_deref() == Some(h.ip.as_str());
                    let border_col = if selected {
                        ACCENT_CYAN
                    } else if h.intruder {
                        ACCENT_CRIMSON
                    } else if h.is_new && !h.trusted {
                        ACCENT_AMBER
                    } else {
                        BORDER_SUBTLE
                    };
                    let dot_col = if h.intruder {
                        ACCENT_CRIMSON
                    } else if h.is_new && !h.trusted {
                        ACCENT_AMBER
                    } else if h.online {
                        ACCENT_EMERALD
                    } else {
                        Color32::GRAY
                    };

                    if selected {
                        painter.rect_stroke(
                            node_rect.expand(2.5),
                            10.0,
                            Stroke::new(2.0_f32, Color32::from_rgba_unmultiplied(0, 229, 255, 130)),
                            egui::StrokeKind::Outside,
                        );
                    }
                    painter.rect_filled(node_rect, 8.0, BG_CARD);
                    painter.rect_stroke(node_rect, 8.0, Stroke::new(if selected { 1.8_f32 } else { 1.0_f32 }, border_col), egui::StrokeKind::Inside);
                    painter.circle_filled(Pos2::new(node_rect.left() + 10.0, p.y), 3.5, dot_col);

                    let oct = h.ip.split('.').last().unwrap_or("?");
                    let short = format!("{} .{}", short_type_tag(&h.device_type), oct);
                    painter.text(Pos2::new(p.x + 5.0, p.y), egui::Align2::CENTER_CENTER, short, FontId::monospace(10.5), Color32::WHITE);
                }

                if let Some(hh) = hovered_host {
                    resp.on_hover_ui_at_pointer(|ui| {
                        ui.label(RichText::new(&hh.ip).monospace().strong().color(ACCENT_CYAN));
                        ui.label(format!(
                            "{} ({}%)",
                            hh.friendly_name.as_deref().or(hh.hostname.as_deref()).unwrap_or(hh.device_type.as_label()),
                            hh.confidence
                        ));
                        if let Some(m) = &hh.mac {
                            ui.label(RichText::new(format!("MAC: {}", m)).monospace().size(11.0));
                        }
                        if let Some(v) = &hh.vendor {
                            ui.label(format!("Vendor: {}", v));
                        }
                        if let Some(os) = &hh.os_guess {
                            ui.label(format!("OS: {}", os));
                        }
                        ui.label(format!("Ports: {}", hh.ports.len()));
                    });
                }
            }

            // Right: Upgraded Node Inspector
            egui::Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(&mut cols[1], |ui| {
                    ui.set_min_height(337.0);
                    ui.label(RichText::new("Node Inspector").strong().size(14.5));
                    ui.separator();

                    let host = self.selected_ip.as_ref().and_then(|ip| self.cached_data.hosts.iter().find(|h| &h.ip == ip)).cloned();
                    if let Some(h) = host {
                        if self.override_loaded_ip.as_deref() != Some(&h.ip) {
                            self.override_loaded_ip = Some(h.ip.clone());
                            self.override_name = h.friendly_name.clone().unwrap_or_default();
                            self.override_type = h.device_type.clone();
                            self.override_os = h.os_guess.clone().unwrap_or_default();
                        }

                        ui.horizontal(|ui| {
                            ui.label(RichText::new(h.device_type.as_label()).monospace().strong().color(Color32::BLACK).background_color(ACCENT_CYAN));
                            ui.label(RichText::new(&h.ip).monospace().strong().size(15.0));
                            ui.label(RichText::new(format!("{}%", h.confidence)).monospace().color(ACCENT_EMERALD));
                            if h.is_new && !h.trusted {
                                ui.label(RichText::new("NEW").monospace().strong().color(Color32::BLACK).background_color(ACCENT_AMBER));
                            }
                            if h.intruder {
                                ui.label(RichText::new("INTRUDER").monospace().strong().color(Color32::WHITE).background_color(ACCENT_CRIMSON));
                            }
                        });

                        ui.label(
                            RichText::new(format!(
                                "{} · {}",
                                h.friendly_name.as_deref().or(h.hostname.as_deref()).unwrap_or("Unnamed"),
                                h.os_guess.as_deref().or(h.vendor.as_deref()).unwrap_or("Unknown OS")
                            ))
                            .color(Color32::LIGHT_GRAY),
                        );

                        if let Some(mac) = &h.mac {
                            ui.label(RichText::new(format!("MAC: {} ({})", mac, h.vendor.as_deref().unwrap_or("-"))).monospace().size(11.0).color(Color32::GRAY));
                        }

                        // Presence & Uptime Bar
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Presence:").size(11.0).color(Color32::GRAY));
                            let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(150.0, 10.0), Sense::hover());
                            let bar_p = ui.painter_at(bar_rect);
                            let segs = h.latency_history.len().max(1).min(15);
                            let sw = bar_rect.width() / segs as f32;
                            for s in 0..segs {
                                let r = Rect::from_min_size(Pos2::new(bar_rect.left() + s as f32 * sw, bar_rect.top()), Vec2::new((sw - 2.0).max(2.0), 10.0));
                                bar_p.rect_filled(r, 2.0, if h.online { ACCENT_EMERALD } else { ACCENT_CRIMSON });
                            }
                        });

                        ui.horizontal_wrapped(|ui| {
                            if !h.trusted && pill_button(ui, "Trust", ACCENT_EMERALD, Color32::BLACK).clicked() {
                                self.set_trust_state(h.ip.clone(), h.mac.clone(), true, false);
                            }
                            if !h.intruder && pill_button(ui, "Flag Intruder", ACCENT_CRIMSON, Color32::WHITE).clicked() {
                                self.set_trust_state(h.ip.clone(), h.mac.clone(), false, true);
                            }
                            if pill_button(ui, "Scan", ACCENT_ORANGE, Color32::WHITE).clicked() {
                                self.start_port_scan(h.ip.clone(), PortPreset::Standard);
                            }
                            if pill_button(ui, "Ping", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                                self.start_live_ping(h.ip.clone());
                            }
                            if pill_button(ui, "Traceroute", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                                self.trace_target_ip = h.ip.clone();
                                self.start_traceroute(h.ip.clone());
                                self.tab = Tab::Diagnostics;
                            }
                            if pill_button(ui, "Pulse", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                                self.pulse_ip(h.ip.clone());
                            }
                            if let Some(mac) = &h.mac {
                                if pill_button(ui, "WoL", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                                    self.wake_mac(mac.clone());
                                }
                            }
                        });

                        egui::CollapsingHeader::new("Why was this identified?")
                            .default_open(false)
                            .show(ui, |ui| {
                                for clue in &h.identity_clues {
                                    ui.label(RichText::new(format!("• {}", clue)).size(11.0).color(Color32::LIGHT_GRAY));
                                }
                            });

                        ui.label(RichText::new(format!("Port-to-App ({})", h.ports.len())).strong().size(12.0));
                        egui::ScrollArea::vertical().max_height(68.0).show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                for p in &h.ports {
                                    let resp = ui.button(RichText::new(format!("{} {}", p.port, p.service)).monospace().size(11.0));
                                    if resp.clicked() {
                                        if let Some(url) = &p.launch_url {
                                            if url.starts_with("http") {
                                                let _ = crate::cmd_util::silent_command("cmd").args(["/C", "start", "", url]).spawn();
                                            } else if p.port == 22 {
                                                ui.ctx().copy_text(format!("ssh {}", h.ip));
                                                self.toast(format!("Copied: ssh {}", h.ip));
                                            }
                                        }
                                    }
                                    if let Some(b) = &p.banner {
                                        resp.on_hover_text(b);
                                    }
                                }
                            });
                        });

                        egui::CollapsingHeader::new("Manual Override")
                            .default_open(false)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add(egui::TextEdit::singleline(&mut self.override_name).desired_width(110.0).hint_text("Name"));
                                    egui::ComboBox::from_id_salt("ov_dt_cb")
                                        .selected_text(self.override_type.as_label())
                                        .show_ui(ui, |ui| {
                                            for dt in [
                                                DeviceType::Router, DeviceType::Switch, DeviceType::PC, DeviceType::Server,
                                                DeviceType::NAS, DeviceType::Camera, DeviceType::SmartHome, DeviceType::Printer,
                                                DeviceType::Phone, DeviceType::TV, DeviceType::Unknown,
                                            ] {
                                                ui.selectable_value(&mut self.override_type, dt.clone(), dt.as_label());
                                            }
                                        });
                                    if ui.button("Save").clicked() {
                                        self.save_override(h.ip.clone());
                                    }
                                });
                            });
                    } else {
                        ui.label(RichText::new("Click any node on the map or IP grid to inspect it.").color(Color32::GRAY));
                    }
                });
        });

        ui.add_space(6.0);
        ui.label(RichText::new("Subnet IP Utilization (.1 – .254)").strong().size(13.0));
        let base_ip = self.subnet_input.split('/').next().unwrap_or("192.168.1.0");
        let parts: Vec<&str> = base_ip.split('.').collect();
        let prefix = if parts.len() == 4 { format!("{}.{}.{}", parts[0], parts[1], parts[2]) } else { "192.168.1".to_string() };

        egui::ScrollArea::vertical().max_height(130.0).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(3.0, 3.0);
                for i in 1..=254u8 {
                    let ip = format!("{}.{}", prefix, i);
                    let host = self.cached_data.hosts.iter().find(|h| h.ip == ip);
                    let is_host = host.is_some();
                    let hover_txt = if let Some(h) = host {
                        format!(
                            "{} | {} | {} ({}ms)",
                            ip,
                            h.friendly_name.as_deref().or(h.hostname.as_deref()).unwrap_or(h.device_type.as_label()),
                            h.device_type.as_label(),
                            h.latency_ms.unwrap_or(0)
                        )
                    } else {
                        format!("{} (Free)", ip)
                    };
                    let cabled = self.cached_data.cables.iter().any(|c| c.linked_ip.as_deref() == Some(ip.as_str()));
                    let col = if (i == 1 || i == 254) && is_host {
                        ACCENT_ORANGE
                    } else if cabled {
                        ACCENT_EMERALD
                    } else if is_host {
                        ACCENT_CYAN
                    } else {
                        Color32::from_rgb(20, 26, 38)
                    };
                    let txt_col = if is_host && !cabled && i != 1 && i != 254 { Color32::BLACK } else { Color32::WHITE };
                    let r = ui.add(egui::Button::new(RichText::new(i.to_string()).monospace().size(10.0).color(txt_col)).min_size(Vec2::new(26.0, 22.0)).fill(col));
                    if r.clicked() {
                        if is_host {
                            self.selected_ip = Some(ip.clone());
                        } else {
                            ui.ctx().copy_text(ip.clone());
                            self.toast(format!("Copied free IP {}", ip));
                        }
                    }
                    r.on_hover_text(hover_txt);
                }
            });
        });
    }

    fn render_ports_tab(&mut self, ui: &mut egui::Ui, cam_iot_only: bool) {
        if !cam_iot_only {
            ui.horizontal_wrapped(|ui| {
                let chips = [
                    (HostChip::All, "All"),
                    (HostChip::Online, "Online"),
                    (HostChip::New, "New"),
                    (HostChip::CamerasIot, "Cameras & IoT"),
                    (HostChip::ServersNas, "Servers / NAS"),
                    (HostChip::Offline, "Offline"),
                ];
                for (chip, lbl) in chips {
                    let active = self.host_chip == chip;
                    if pill_button(
                        ui,
                        lbl,
                        if active { Color32::from_rgb(27, 36, 50) } else { Color32::from_rgb(17, 22, 34) },
                        if active { ACCENT_CYAN } else { Color32::LIGHT_GRAY },
                    )
                    .clicked()
                    {
                        self.host_chip = chip;
                    }
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Target IP:");
                ui.add(egui::TextEdit::singleline(&mut self.port_target_ip).desired_width(150.0).font(FontId::monospace(12.5)).hint_text("192.168.1.1"));
                egui::ComboBox::from_id_salt("port_preset_cb")
                    .selected_text(match self.port_preset {
                        PortPreset::Quick => "Quick (Top 25)",
                        PortPreset::Standard => "Standard (Top 70+)",
                        PortPreset::Custom => "Custom",
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.port_preset, PortPreset::Quick, "Quick (Top 25)");
                        ui.selectable_value(&mut self.port_preset, PortPreset::Standard, "Standard (Top 70+)");
                        ui.selectable_value(&mut self.port_preset, PortPreset::Custom, "Custom");
                    });
                if self.port_preset == PortPreset::Custom {
                    ui.add(egui::TextEdit::singleline(&mut self.custom_ports).desired_width(160.0).font(FontId::monospace(12.0)));
                }
                if pill_button(ui, "Scan Ports", ACCENT_ORANGE, Color32::WHITE).clicked() {
                    let ip = self.port_target_ip.trim().to_string();
                    if !ip.is_empty() {
                        self.start_port_scan(ip, self.port_preset);
                    }
                }
            });
            ui.separator();
        } else {
            ui.label(RichText::new("Cameras & IoT Security Audit (RTSP 554, MQTT 1883, Home Assistant 8123)").strong().size(14.0).color(ACCENT_AMBER));
            ui.separator();
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            let hosts: Vec<_> = self
                .cached_data
                .hosts
                .iter()
                .filter(|h| {
                    if cam_iot_only {
                        let is_ci = matches!(h.device_type, DeviceType::Camera | DeviceType::SmartHome)
                            || h.ports.iter().any(|p| matches!(p.port, 554 | 1883 | 8123 | 3702));
                        if !is_ci {
                            return false;
                        }
                    } else {
                        let chip_ok = match self.host_chip {
                            HostChip::All => true,
                            HostChip::Online => h.online,
                            HostChip::New => h.is_new && !h.trusted,
                            HostChip::CamerasIot => {
                                matches!(h.device_type, DeviceType::Camera | DeviceType::SmartHome)
                                    || h.ports.iter().any(|p| matches!(p.port, 554 | 1883 | 8123))
                            }
                            HostChip::ServersNas => matches!(h.device_type, DeviceType::Server | DeviceType::NAS | DeviceType::Router | DeviceType::Switch),
                            HostChip::Offline => !h.online,
                        };
                        if !chip_ok {
                            return false;
                        }
                    }
                    diagnostics::host_matches_filter(h, &self.search)
                })
                .cloned()
                .collect();

            for h in hosts {
                let oct = h.ip.split('.').last().unwrap_or("?");
                let title = format!(
                    "{} • .{}",
                    h.friendly_name.as_deref().or(h.hostname.as_deref()).unwrap_or(h.device_type.as_label()),
                    oct
                );
                let http_url = h.ports.iter().find_map(|p| p.launch_url.as_ref().filter(|u| u.starts_with("http")).cloned());

                egui::Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(45, 58, 79)))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(16))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&title).strong().size(14.5).color(Color32::WHITE));
                                    if h.is_new && !h.trusted {
                                        ui.label(RichText::new(" NEW ").monospace().size(10.5).strong().color(Color32::BLACK).background_color(ACCENT_AMBER));
                                    }
                                    if h.intruder {
                                        ui.label(RichText::new(" INTRUDER ").monospace().size(10.5).strong().color(Color32::WHITE).background_color(ACCENT_CRIMSON));
                                    }
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "{} · {} · {}",
                                        h.ip,
                                        h.mac.as_deref().unwrap_or("No MAC"),
                                        h.vendor.as_deref().unwrap_or(h.device_type.as_label())
                                    ))
                                    .monospace()
                                    .size(11.5)
                                    .color(Color32::GRAY),
                                );
                            });

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if pill_button(ui, "Inspect", Color32::from_rgb(27, 36, 50), Color32::WHITE).clicked() {
                                    self.selected_ip = Some(h.ip.clone());
                                    self.tab = Tab::Map;
                                }
                                if h.is_new && !h.trusted {
                                    if pill_button(ui, "Trust", ACCENT_EMERALD, Color32::BLACK).clicked() {
                                        self.set_trust_state(h.ip.clone(), h.mac.clone(), true, false);
                                    }
                                } else if let Some(url) = http_url {
                                    if pill_button(ui, "Open", Color32::from_rgb(24, 34, 48), ACCENT_CYAN).clicked() {
                                        let _ = crate::cmd_util::silent_command("cmd").args(["/C", "start", "", &url]).spawn();
                                    }
                                }
                            });
                        });
                        if !h.ports.is_empty() {
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                for p in h.ports.iter().take(8) {
                                    let risky = cam_iot_only && matches!(p.port, 23 | 554 | 1883 | 80);
                                    ui.label(
                                        RichText::new(format!(" {} {} ", p.port, p.service))
                                            .monospace()
                                            .size(10.5)
                                            .color(if risky { ACCENT_AMBER } else { ACCENT_EMERALD })
                                            .background_color(Color32::from_rgb(13, 22, 34)),
                                    );
                                }
                            });
                        }
                    });
                ui.add_space(10.0);
            }
        });
    }

    fn render_custom_ports_tab(&mut self, ui: &mut egui::Ui) {
        ui.columns(2, |cols| {
            egui::Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(16))
                .show(&mut cols[0], |ui| {
                    ui.label(RichText::new("Custom Port & Nickname Builder").strong().size(14.5));
                    ui.separator();
                    egui::Grid::new("cp_grid").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                        ui.label("Port / Range:");
                        ui.add(egui::TextEdit::singleline(&mut self.cp_spec).font(FontId::monospace(12.5)).hint_text("8123 or 8000-8010"));
                        ui.end_row();
                        ui.label("Protocol:");
                        egui::ComboBox::from_id_salt("cp_proto_cb").selected_text(&self.cp_proto).show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.cp_proto, "TCP".to_string(), "TCP");
                            ui.selectable_value(&mut self.cp_proto, "UDP".to_string(), "UDP");
                        });
                        ui.end_row();
                        ui.label("Nickname:");
                        ui.text_edit_singleline(&mut self.cp_nick);
                        ui.end_row();
                        ui.label("Category:");
                        ui.text_edit_singleline(&mut self.cp_cat);
                        ui.end_row();
                        ui.label("Launch URL:");
                        ui.add(egui::TextEdit::singleline(&mut self.cp_url).font(FontId::monospace(12.0)).hint_text("http://{ip}:{port}"));
                        ui.end_row();
                    });
                    ui.checkbox(&mut self.cp_quick, "Include in Quick / Subnet Scans");
                    ui.add_space(6.0);
                    if pill_button(ui, "Save Port Profile", ACCENT_ORANGE, Color32::WHITE).clicked() && !self.cp_spec.trim().is_empty() && !self.cp_nick.trim().is_empty() {
                        let profile = CustomPortProfile {
                            id: Uuid::new_v4().to_string(),
                            port_spec: self.cp_spec.trim().to_string(),
                            protocol: self.cp_proto.clone(),
                            nickname: self.cp_nick.trim().to_string(),
                            category: self.cp_cat.trim().to_string(),
                            color: "#38BDF8".to_string(),
                            icon_tag: "APP".to_string(),
                            launch_template: if self.cp_url.trim().is_empty() { None } else { Some(self.cp_url.trim().to_string()) },
                            include_in_quick: self.cp_quick,
                        };
                        let store = self.store.clone();
                        self.rt.spawn(async move {
                            store.upsert_custom_port(profile).await;
                        });
                        self.toast("Saved custom port profile");
                    }
                });

            cols[1].vertical(|ui| {
                ui.label(RichText::new("Saved Port Profiles").strong().size(14.5));
                ui.add_space(6.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let profiles = self.cached_data.custom_ports.clone();
                    for p in profiles {
                        egui::Frame::new()
                            .fill(BG_CARD)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(egui::Margin::same(12))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("{} ({})", p.nickname, p.port_spec)).strong().color(ACCENT_CYAN));
                                    ui.label(RichText::new(&p.protocol).monospace().size(11.0).color(Color32::GRAY));
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.button("Delete").clicked() {
                                            let store = self.store.clone();
                                            let id = p.id.clone();
                                            self.rt.spawn(async move {
                                                store.delete_custom_port(&id).await;
                                            });
                                        }
                                    });
                                });
                            });
                        ui.add_space(6.0);
                    }
                });
            });
        });
    }

    fn render_diagnostics_tab(&mut self, ui: &mut egui::Ui) {
        ui.columns(2, |cols| {
            egui::Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, if self.cached_diag.arp_spoof_detected { ACCENT_CRIMSON } else { BORDER_SUBTLE }))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(&mut cols[0], |ui| {
                    ui.label(RichText::new("ARP Spoofing & WAN Jitter Monitor").strong().size(14.5));
                    ui.separator();
                    ui.label(
                        RichText::new(if self.cached_diag.message.is_empty() {
                            "Checking gateway ARP integrity..."
                        } else {
                            &self.cached_diag.message
                        })
                        .color(if self.cached_diag.arp_spoof_detected { ACCENT_CRIMSON } else { ACCENT_EMERALD }),
                    );
                    if let (Some(gw), Some(mac)) = (&self.cached_diag.gateway_ip, &self.cached_diag.observed_mac) {
                        ui.label(RichText::new(format!("Gateway {} -> {}", gw, mac)).monospace().size(12.0));
                    }
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!(
                            "WAN (1.1.1.1:443) Jitter: {:.1} ms  |  Packet Loss: {:.1}%",
                            self.cached_diag.wan_jitter_ms, self.cached_diag.wan_loss_pct
                        ))
                        .monospace()
                        .color(ACCENT_CYAN),
                    );
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 90.0), Sense::hover());
                    let painter = ui.painter_at(rect);
                    painter.rect_filled(rect, 6.0, BG_APP);
                    let samples = &self.cached_diag.wan_samples;
                    let ok: Vec<u64> = samples.iter().filter_map(|&v| v).collect();
                    let max_v = ok.iter().copied().max().unwrap_or(10).max(10) as f32;
                    let step = rect.width() / samples.len().saturating_sub(1).max(1) as f32;
                    let mut pts = Vec::new();
                    for (i, s) in samples.iter().enumerate() {
                        if let Some(ms) = s {
                            let x = rect.left() + i as f32 * step;
                            let y = rect.bottom() - 8.0 - (*ms as f32 / max_v) * (rect.height() - 16.0);
                            pts.push(Pos2::new(x, y));
                        }
                    }
                    if pts.len() >= 2 {
                        painter.add(egui::Shape::line(pts, Stroke::new(2.0_f32, ACCENT_CYAN)));
                    }
                });

            egui::Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(&mut cols[1], |ui| {
                    ui.label(RichText::new("Multi-Hop Traceroute").strong().size(14.5));
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.trace_target_ip).desired_width(150.0).font(FontId::monospace(12.5)));
                        let running = self.trace_running.load(std::sync::atomic::Ordering::Relaxed);
                        if pill_button(ui, if running { "Tracing..." } else { "Run Traceroute" }, ACCENT_ORANGE, Color32::WHITE).clicked() && !running {
                            let t = self.trace_target_ip.clone();
                            self.start_traceroute(t);
                        }
                    });
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                        if let Ok(hops) = self.trace_hops.lock() {
                            for hop in hops.iter() {
                                ui.label(RichText::new(format!("{:>2}.  {:<18}  {}", hop.hop, hop.ip, hop.rtt)).monospace().size(12.0));
                            }
                        }
                    });
                });
        });
    }

    fn render_cables_tab(&mut self, ui: &mut egui::Ui) {
        ui.columns(2, |cols| {
            egui::Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(14))
                .show(&mut cols[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("UT683KIT Cable Logger").strong().size(14.5));
                        if ui.button("New").clicked() {
                            self.reset_cable_form();
                        }
                    });
                    ui.separator();
                    egui::Grid::new("cable_form_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                        ui.label("Cable ID:");
                        ui.add(egui::TextEdit::singleline(&mut self.cable_code).font(FontId::monospace(12.5)));
                        ui.end_row();
                        ui.label("Type:");
                        egui::ComboBox::from_id_salt("cbl_type_cb").selected_text(&self.cable_type).show_ui(ui, |ui| {
                            for t in ["RJ45 Cat6", "RJ45 Cat5e", "RJ45 Cat6a", "RJ11", "Fiber Patch"] {
                                ui.selectable_value(&mut self.cable_type, t.to_string(), t);
                            }
                        });
                        ui.end_row();
                        ui.label("Origin:");
                        ui.text_edit_singleline(&mut self.cable_origin);
                        ui.end_row();
                        ui.label("Destination:");
                        ui.text_edit_singleline(&mut self.cable_dest);
                        ui.end_row();
                        ui.label("Switch Port:");
                        ui.text_edit_singleline(&mut self.cable_switch_port);
                        ui.end_row();
                        ui.label("Length (m):");
                        ui.text_edit_singleline(&mut self.cable_length);
                        ui.end_row();
                        ui.label("Linked IP:");
                        ui.text_edit_singleline(&mut self.cable_linked_ip);
                        ui.end_row();
                    });

                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Wiremap (1-8 + G):").strong());
                        if ui.button("8+G Pass").clicked() {
                            self.cable_pins = std::array::from_fn(|_| PinStatus::Pass);
                        }
                        if ui.button("RJ11").clicked() {
                            self.cable_pins = std::array::from_fn(|i| if (2..=5).contains(&i) { PinStatus::Pass } else { PinStatus::Untested });
                        }
                    });
                    let labels = ["1", "2", "3", "4", "5", "6", "7", "8", "G"];
                    ui.horizontal(|ui| {
                        for i in 0..9 {
                            let (bg, txt) = match self.cable_pins[i] {
                                PinStatus::Pass => (ACCENT_EMERALD, "OK"),
                                PinStatus::Open => (ACCENT_CRIMSON, "OPN"),
                                PinStatus::Short => (ACCENT_AMBER, "SHT"),
                                PinStatus::Cross => (ACCENT_CYAN, "X"),
                                PinStatus::Untested => (Color32::from_rgb(35, 43, 56), "-"),
                            };
                            let btn = egui::Button::new(RichText::new(format!("{}\n{}", labels[i], txt)).monospace().size(11.0).color(Color32::WHITE))
                                .min_size(Vec2::new(34.0, 40.0))
                                .fill(bg);
                            if ui.add(btn).clicked() {
                                self.cable_pins[i] = match self.cable_pins[i] {
                                    PinStatus::Untested => PinStatus::Pass,
                                    PinStatus::Pass => PinStatus::Open,
                                    PinStatus::Open => PinStatus::Short,
                                    PinStatus::Short => PinStatus::Cross,
                                    PinStatus::Cross => PinStatus::Untested,
                                };
                            }
                        }
                    });

                    ui.checkbox(&mut self.cable_port_flash, "Port Flash / Blink verified");
                    ui.add(egui::TextEdit::multiline(&mut self.cable_notes).desired_rows(2).hint_text("Notes..."));
                    ui.add_space(6.0);
                    if pill_button(ui, "Save Cable Run", ACCENT_ORANGE, Color32::WHITE).clicked() {
                        self.save_cable();
                    }
                });

            cols[1].vertical(|ui| {
                ui.label(RichText::new("Logged Cable Runs").strong().size(14.5));
                egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    let cables: Vec<_> = self.cached_data.cables.iter().cloned().collect();
                    for c in cables {
                        egui::Frame::new().fill(BG_CARD).stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)).corner_radius(CornerRadius::same(8)).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&c.cable_code).monospace().strong());
                                let st_col = if c.status == "verified" { ACCENT_EMERALD } else if c.status == "fault" { ACCENT_CRIMSON } else { Color32::GRAY };
                                ui.label(RichText::new(&c.status).color(st_col).strong());
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("Del").clicked() {
                                        let store = self.store.clone();
                                        let id = c.id.clone();
                                        self.rt.spawn(async move {
                                            store.delete_cable(&id).await;
                                        });
                                    }
                                    if ui.button("Edit").clicked() {
                                        self.cable_edit_id = Some(c.id.clone());
                                        self.cable_code = c.cable_code.clone();
                                        self.cable_type = c.cable_type.clone();
                                        self.cable_origin = c.origin.clone();
                                        self.cable_dest = c.destination.clone();
                                        self.cable_switch_port = c.switch_port.clone().unwrap_or_default();
                                        self.cable_length = c.length_m.map(|v| v.to_string()).unwrap_or_default();
                                        self.cable_linked_ip = c.linked_ip.clone().unwrap_or_default();
                                        self.cable_port_flash = c.port_flash_verified;
                                        self.cable_notes = c.notes.clone();
                                        self.cable_pins = c.wiremap.pins.clone();
                                    }
                                    if let Some(ip) = &c.linked_ip {
                                        if ui.button("Pulse").clicked() {
                                            self.pulse_ip(ip.clone());
                                        }
                                    }
                                });
                            });
                            ui.label(format!("{} -> {}", c.origin, c.destination));
                        });
                        ui.add_space(3.0);
                    }
                });

                ui.add_space(8.0);
                ui.label(RichText::new("Switch 24-Port Matrix").strong());
                ui.horizontal_wrapped(|ui| {
                    for p in 1..=24 {
                        let suffix = format!("{}", p);
                        let matched = self.cached_data.cables.iter().find(|c| c.switch_port.as_deref().map(|s| s.trim_end().ends_with(&suffix)).unwrap_or(false));
                        let col = match matched {
                            Some(c) if c.status == "fault" => ACCENT_CRIMSON,
                            Some(_) => ACCENT_EMERALD,
                            None => Color32::from_rgb(24, 31, 46),
                        };
                        ui.add(egui::Button::new(RichText::new(format!("P{}", p)).monospace().size(11.0)).min_size(Vec2::new(34.0, 26.0)).fill(col));
                    }
                });
            });
        });
    }

    fn render_logs_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.manual_note).desired_width(360.0).hint_text("Add field note..."));
            if pill_button(ui, "Add Note", ACCENT_CYAN, Color32::BLACK).clicked() && !self.manual_note.trim().is_empty() {
                let msg = self.manual_note.trim().to_string();
                self.manual_note.clear();
                let store = self.store.clone();
                self.rt.spawn(async move {
                    store.add_log("cable", "info", msg, None).await;
                });
            }
            if pill_button(ui, "Clear Logs", Color32::from_rgb(30, 38, 54), Color32::WHITE).clicked() {
                let store = self.store.clone();
                self.rt.spawn(async move {
                    {
                        let mut guard = store.data.write().await;
                        guard.logs.clear();
                    }
                    store.save().await;
                });
            }
        });
        ui.separator();

        let q = self.search.trim().to_ascii_lowercase();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for l in &self.cached_data.logs {
                let hay = format!("{} {} {}", l.category, l.message, l.target.as_deref().unwrap_or("")).to_ascii_lowercase();
                if !q.is_empty() && !hay.contains(&q) {
                    continue;
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new(l.timestamp.get(11..19).unwrap_or(&l.timestamp)).monospace().color(Color32::GRAY));
                    ui.label(RichText::new(format!("[{}]", l.category)).monospace().color(ACCENT_CYAN));
                    ui.label(&l.message);
                });
            }
        });
    }

    fn render_ping_window(&mut self, ctx: &egui::Context) {
        let Some(session) = &self.ping_session else { return; };
        let mut open = true;
        let ip = session.ip.clone();
        let samples = session.samples.lock().map(|v| v.clone()).unwrap_or_default();

        egui::Window::new(format!("Live Ping — {}", ip))
            .open(&mut open)
            .resizable(false)
            .default_width(380.0)
            .show(ctx, |ui| {
                let ok: Vec<u64> = samples.iter().filter_map(|&v| v).collect();
                let avg = if ok.is_empty() { 0 } else { ok.iter().sum::<u64>() / ok.len() as u64 };
                let loss = if samples.is_empty() { 0.0 } else { ((samples.len() - ok.len()) as f32 / samples.len() as f32) * 100.0 };
                ui.label(RichText::new(format!("Probes: {} | Ok: {} | Avg: {} ms | Loss: {:.0}%", samples.len(), ok.len(), avg, loss)).monospace());
                let (rect, _) = ui.allocate_exact_size(Vec2::new(350.0, 90.0), Sense::hover());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, 6.0, BG_APP);
                let max_v = ok.iter().copied().max().unwrap_or(10).max(10) as f32;
                let step = rect.width() / samples.len().saturating_sub(1).max(1) as f32;
                let mut pts = Vec::new();
                for (i, s) in samples.iter().enumerate() {
                    if let Some(ms) = s {
                        let x = rect.left() + i as f32 * step;
                        let y = rect.bottom() - 8.0 - (*ms as f32 / max_v) * (rect.height() - 16.0);
                        pts.push(Pos2::new(x, y));
                    }
                }
                if pts.len() >= 2 {
                    painter.add(egui::Shape::line(pts, Stroke::new(2.0_f32, ACCENT_EMERALD)));
                }
            });

        if !open {
            if let Some(s) = self.ping_session.take() {
                s.active.store(false, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    fn render_settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings_win {
            return;
        }
        let mut open = true;
        egui::Window::new("Settings & Tools")
            .open(&mut open)
            .resizable(false)
            .default_width(350.0)
            .show(ctx, |ui| {
                ui.label(RichText::new("Windows Integration").strong().size(13.0));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if pill_button(ui, "Allow Firewall (8443)", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                        self.allow_windows_firewall();
                    }
                    if pill_button(ui, "Desktop Shortcut", Color32::from_rgb(28, 36, 52), Color32::WHITE).clicked() {
                        self.create_desktop_shortcut();
                    }
                });
                ui.separator();
                ui.label(RichText::new("GitHub Updates (owner/repo)").strong().size(13.0));
                ui.add(egui::TextEdit::singleline(&mut self.github_repo_input).hint_text("username/wiretrace"));
                ui.add_space(6.0);
                if pill_button(ui, "Check Updates", ACCENT_CYAN, Color32::BLACK).clicked() {
                    let repo = self.github_repo_input.trim().to_string();
                    if repo.contains('/') && !repo.contains(' ') {
                        let store = self.store.clone();
                        self.rt.spawn(async move {
                            {
                                let mut g = store.data.write().await;
                                g.github_repo = Some(repo.clone());
                            }
                            store.save().await;
                            let ps = format!("(Invoke-RestMethod -Uri 'https://api.github.com/repos/{}/releases/latest' -Headers @{{'User-Agent'='WireTrace'}}).tag_name", repo);
                            let out = tokio::task::spawn_blocking(move || crate::cmd_util::silent_command("powershell").args(["-NoProfile", "-Command", &ps]).output()).await;
                            let msg = match out {
                                Ok(Ok(o)) if o.status.success() => format!("Latest GitHub release: {}", String::from_utf8_lossy(&o.stdout).trim()),
                                _ => format!("WireTrace v{} is up to date", env!("CARGO_PKG_VERSION")),
                            };
                            store.add_log("system", "info", msg, None).await;
                        });
                        self.toast("Checked GitHub releases");
                    } else {
                        self.toast("Enter owner/repo first");
                    }
                }
            });
        if !open {
            self.show_settings_win = false;
        }
    }
}

fn stat_box(ui: &mut egui::Ui, label: &str, value: &str, col: Color32) {
    let frame_resp = egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_min_width(120.0);
            ui.label(RichText::new(label).size(10.5).color(Color32::from_rgb(148, 163, 184)));
            ui.label(RichText::new(value).monospace().strong().size(20.0).color(col));
        });
    let bar = Rect::from_min_size(frame_resp.response.rect.min + Vec2::new(0.0, 8.0), Vec2::new(3.0, frame_resp.response.rect.height() - 16.0));
    ui.painter().rect_filled(bar, 2.0, col);
}
