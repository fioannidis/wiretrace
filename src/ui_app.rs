use crate::diagnostics::SecurityAlert;
use crate::models::{HttpsStatus, MonitorStatus, NetworkInterfaceInfo, ScanStatus};
use crate::scanner;
use crate::security_audit::{self, SecurityAuditReport};
use crate::server::{build_lan_router, LanServerState};
use crate::store::Store;
use crate::tls::{set_access_pin, start_https_lan, stop_https_lan, TlsState};
use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Pos2, Rect, RichText,
    Sense, Stroke, Vec2,
};
use qrcode::{Color as QrColor, QrCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::RwLock;

const BG_APP: Color32 = Color32::from_rgb(20, 22, 26);
const BG_CARD: Color32 = Color32::from_rgb(29, 32, 38);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(46, 51, 61);
const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
const ACCENT_EMERALD: Color32 = Color32::from_rgb(16, 185, 129);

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
    if let Ok(mono_bytes) = std::fs::read(r"C:\Windows\Fonts\consola.ttf") {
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

pub struct WireTraceApp {
    rt: Arc<Runtime>,
    store: Store,
    scan_status: Arc<RwLock<ScanStatus>>,
    monitor_status: Arc<RwLock<MonitorStatus>>,
    tls: Arc<TlsState>,
    diag_state: Arc<RwLock<SecurityAlert>>,

    cached_https: HttpsStatus,
    cached_audit: Option<SecurityAuditReport>,
    audit_running: Arc<AtomicBool>,
    interfaces: Vec<NetworkInterfaceInfo>,
    selected_iface_idx: usize,
    pin_input: String,
    pin_synced: bool,
    launch_at_login: bool,
    toast_msg: Option<(String, std::time::Instant)>,
}

impl WireTraceApp {
    pub fn new(
        rt: Arc<Runtime>,
        store: Store,
        scan_status: Arc<RwLock<ScanStatus>>,
        monitor_status: Arc<RwLock<MonitorStatus>>,
        tls: Arc<TlsState>,
        diag_state: Arc<RwLock<SecurityAlert>>,
    ) -> Self {
        let interfaces = scanner::detect_interfaces();
        let launch_at_login = check_launch_at_login();

        let mut app = Self {
            rt,
            store,
            scan_status,
            monitor_status,
            tls,
            diag_state,
            cached_https: HttpsStatus::default(),
            cached_audit: None,
            audit_running: Arc::new(AtomicBool::new(false)),
            interfaces,
            selected_iface_idx: 0,
            pin_input: String::new(),
            pin_synced: false,
            launch_at_login,
            toast_msg: None,
        };
        app.start_server();
        app
    }

    fn toast(&mut self, msg: impl Into<String>) {
        self.toast_msg = Some((msg.into(), std::time::Instant::now()));
    }

    fn run_audit(&mut self) {
        if self.audit_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let store = self.store.clone();
        let flag = self.audit_running.clone();
        self.rt.spawn(async move {
            let _ = security_audit::run_security_audit(&store).await;
            flag.store(false, Ordering::SeqCst);
        });
        self.toast("Running LAN security audit...");
    }

    fn start_server(&mut self) {
        let state = LanServerState {
            store: self.store.clone(),
            scan_status: self.scan_status.clone(),
            monitor_status: self.monitor_status.clone(),
            tls: self.tls.clone(),
            diag: self.diag_state.clone(),
        };
        let router = build_lan_router(state);
        let tls = self.tls.clone();
        let store = self.store.clone();
        self.pin_synced = false;
        self.rt.spawn(async move {
            let _ = start_https_lan(tls, router, 8443, store).await;
        });
    }

    fn stop_server(&mut self) {
        let tls = self.tls.clone();
        let store = self.store.clone();
        self.rt.spawn(async move {
            stop_https_lan(tls, store).await;
        });
        self.pin_synced = false;
    }

    fn apply_pin(&mut self) {
        let pin = self.pin_input.trim().to_string();
        let tls = self.tls.clone();
        let res = self.rt.block_on(set_access_pin(tls, pin));
        match res {
            Ok(p) => {
                self.pin_input = p;
                self.toast("Updated Access PIN");
            }
            Err(e) => self.toast(e),
        }
    }

    fn selected_url(&self) -> String {
        if let Some(iface) = self.interfaces.get(self.selected_iface_idx) {
            format!("https://{}:8443", iface.ip)
        } else {
            self.cached_https
                .primary_url
                .clone()
                .unwrap_or_else(|| "https://127.0.0.1:8443".to_string())
        }
    }
}

fn check_launch_at_login() -> bool {
    let out = crate::cmd_util::silent_command("reg")
        .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "WireTrace"])
        .output();
    matches!(out, Ok(o) if o.status.success())
}

fn set_launch_at_login(enable: bool) {
    if enable {
        if let Ok(exe) = std::env::current_exe() {
            let val = format!("\"{}\"", exe.to_string_lossy());
            let _ = crate::cmd_util::silent_command("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "WireTrace",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &val,
                    "/f",
                ])
                .output();
        }
    } else {
        let _ = crate::cmd_util::silent_command("reg")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "WireTrace",
                "/f",
            ])
            .output();
    }
}

fn draw_toggle(ui: &mut egui::Ui, on: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(42.0, 22.0), Sense::click());
    let bg = if on { ACCENT_BLUE } else { Color32::from_rgb(55, 62, 74) };
    ui.painter().rect_filled(rect, 11.0, bg);
    let knob_x = if on { rect.right() - 11.0 } else { rect.left() + 11.0 };
    ui.painter().circle_filled(Pos2::new(knob_x, rect.center().y), 8.5, Color32::WHITE);
    resp.clicked()
}

fn draw_qr(ui: &mut egui::Ui, url: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(size, size), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 8.0, Color32::WHITE);
    if let Ok(code) = QrCode::new(url.as_bytes()) {
        let w = code.width();
        let pad = 6.0;
        let cell = (size - pad * 2.0) / w as f32;
        for y in 0..w {
            for x in 0..w {
                if code[(x, y)] == QrColor::Dark {
                    let r = Rect::from_min_size(
                        Pos2::new(rect.left() + pad + x as f32 * cell, rect.top() + pad + y as f32 * cell),
                        Vec2::splat(cell.ceil()),
                    );
                    painter.rect_filled(r, 0.0, Color32::BLACK);
                }
            }
        }
    }
}

impl eframe::App for WireTraceApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut visuals = egui::Visuals::dark();
        visuals.window_fill = BG_APP;
        visuals.panel_fill = BG_APP;
        visuals.widgets.inactive.bg_fill = Color32::from_rgb(42, 46, 54);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(56, 62, 74);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
        ctx.set_visuals(visuals);

        if let Ok(ht) = self.tls.status.try_read() {
            self.cached_https = ht.clone();
            if self.cached_https.active && !self.pin_synced {
                if let Some(p) = &self.cached_https.access_pin {
                    self.pin_input = p.clone();
                    self.pin_synced = true;
                }
            }
        }
        if let Ok(g) = self.store.data.try_read() {
            self.cached_audit = g.last_security_audit.clone();
        }

        ctx.request_repaint_after(std::time::Duration::from_millis(350));

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_APP).inner_margin(egui::Margin::same(16)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let active = self.cached_https.active;
                    let pill_bg = if active {
                        Color32::from_rgba_unmultiplied(16, 185, 129, 32)
                    } else {
                        Color32::from_rgb(38, 42, 50)
                    };
                    let pill_txt = if active { ACCENT_EMERALD } else { Color32::GRAY };
                    egui::Frame::new()
                        .fill(pill_bg)
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(egui::Margin::symmetric(10, 4))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(if active { "● Ready" } else { "● Stopped" })
                                    .size(12.0)
                                    .strong()
                                    .color(pill_txt),
                            );
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new("WireTrace").strong().size(13.5).color(Color32::LIGHT_GRAY));
                        if let Some(rep) = &self.cached_audit {
                            let grade_color = match rep.subnet_grade.as_str() {
                                "A" | "B" => ACCENT_EMERALD,
                                "C" => Color32::from_rgb(245, 158, 11),
                                _ => Color32::from_rgb(239, 68, 68),
                            };
                            ui.label(
                                RichText::new(format!("Grade {} ({})", rep.subnet_grade, rep.subnet_score))
                                    .size(11.5)
                                    .strong()
                                    .color(grade_color),
                            );
                        }
                    });
                });

                ui.add_space(12.0);

                egui::Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(16))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("Direct Network").strong().size(15.5).color(Color32::WHITE));
                                    ui.label(RichText::new(":8443").monospace().size(12.5).color(Color32::GRAY));
                                });
                                ui.label(RichText::new("HTTPS LAN server & background scanner").size(11.5).color(Color32::GRAY));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if draw_toggle(ui, self.cached_https.active) {
                                    if self.cached_https.active {
                                        self.stop_server();
                                    } else {
                                        self.start_server();
                                    }
                                }
                            });
                        });

                        ui.add_space(12.0);

                        let url = self.selected_url();
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                let label = self
                                    .interfaces
                                    .get(self.selected_iface_idx)
                                    .map(|i| format!("LAN · {}", i.ip))
                                    .unwrap_or_else(|| "LAN · 127.0.0.1".to_string());
                                egui::ComboBox::from_id_salt("iface_cb")
                                    .width(210.0)
                                    .selected_text(label)
                                    .show_ui(ui, |ui| {
                                        for (idx, iface) in self.interfaces.iter().enumerate() {
                                            ui.selectable_value(&mut self.selected_iface_idx, idx, format!("{} · {}", iface.name, iface.ip));
                                        }
                                    });

                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("Copy Link").strong().color(Color32::WHITE))
                                                .fill(ACCENT_BLUE)
                                                .corner_radius(CornerRadius::same(8))
                                                .min_size(Vec2::new(115.0, 32.0)),
                                        )
                                        .clicked()
                                    {
                                        ctx.copy_text(url.clone());
                                        self.toast("Copied HTTPS URL");
                                    }
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("Open").color(Color32::WHITE))
                                                .corner_radius(CornerRadius::same(8))
                                                .min_size(Vec2::new(72.0, 32.0)),
                                        )
                                        .clicked()
                                    {
                                        let _ = crate::cmd_util::silent_command("cmd").args(["/C", "start", "", &url]).spawn();
                                    }
                                });
                            });

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                draw_qr(ui, &url, 96.0);
                            });
                        });
                    });

                ui.add_space(10.0);

                egui::Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(14))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Access PIN").strong().size(13.0).color(Color32::LIGHT_GRAY));
                            ui.add(egui::TextEdit::singleline(&mut self.pin_input).desired_width(82.0).font(egui::FontId::monospace(14.0)));
                            if ui.button("Set PIN").clicked() {
                                self.apply_pin();
                            }
                            if ui.button("Firewall").clicked() {
                                let ps = "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -Command \"netsh advfirewall firewall delete rule name=\\\"WireTrace HTTPS LAN\\\" 2>$null; netsh advfirewall firewall add rule name=\\\"WireTrace HTTPS LAN\\\" dir=in action=allow protocol=TCP localport=8443\"'";
                                let _ = crate::cmd_util::silent_command("powershell").args(["-NoProfile", "-Command", ps]).spawn();
                                self.toast("Approve UAC prompt for TCP 8443");
                            }
                            let auditing = self.audit_running.load(Ordering::SeqCst);
                            if ui.add_enabled(!auditing, egui::Button::new(if auditing { "Auditing..." } else { "Audit" })).clicked() {
                                self.run_audit();
                            }
                        });
                    });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.horizontal(|ui| {
                        if ui.checkbox(&mut self.launch_at_login, "Launch at login").changed() {
                            set_launch_at_login(self.launch_at_login);
                        }
                        if let Some((msg, at)) = &self.toast_msg {
                            if at.elapsed().as_secs_f32() < 3.0 {
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(RichText::new(msg).size(11.5).color(ACCENT_EMERALD));
                                });
                            }
                        }
                    });
                });
            });
    }
}
