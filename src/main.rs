#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cmd_util;
mod crypto;
mod diagnostics;
mod fingerprint;
mod models;
mod qr;
mod scanner;
mod server;
mod speed_check;
mod store;
mod tls;
mod tracer;
mod ui_app;

use models::{MonitorStatus, ScanStatus};
use std::path::PathBuf;
use std::sync::Arc;
use store::Store;
use tls::TlsState;
use tokio::sync::RwLock;

const ICON_RGBA: &[u8] = include_bytes!("../assets/icon.rgba");

#[allow(deprecated)]
fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to create Tokio runtime"),
    );

    let data_path = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("wiretrace_data.json");

    let store = Store::new(data_path);
    let scan_status = Arc::new(RwLock::new(ScanStatus::default()));
    let monitor_status = Arc::new(RwLock::new(MonitorStatus {
        active: false,
        interval_secs: 20,
        last_run: None,
    }));
    let tls = TlsState::new();
    let tracer = tracer::TracerState::new();
    let diag = Arc::new(RwLock::new(diagnostics::SecurityAlert::default()));

    {
        let st = store.clone();
        let mon = monitor_status.clone();
        let tr = tracer.clone();
        let dg = diag.clone();
        rt.spawn(async move {
            st.add_log("system", "info", "WireTrace native desktop engine started", None)
                .await;
            let st2 = st.clone();
            tokio::spawn(tracer::start_tracer_loop(st2, tr));
            let st3 = st.clone();
            tokio::spawn(async move {
                loop {
                    diagnostics::check_gateway_arp(&st3, &dg).await;
                    diagnostics::probe_wan_jitter(&dg).await;
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                }
            });
            scanner::start_monitor_loop(st, mon).await;
        });
    }

    let icon = eframe::egui::IconData {
        rgba: ICON_RGBA.to_vec(),
        width: 64,
        height: 64,
    };

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("WireTrace")
            .with_inner_size([430.0, 420.0])
            .with_min_inner_size([400.0, 390.0])
            .with_resizable(false)
            .with_icon(Arc::new(icon)),
        ..Default::default()
    };

    let app_rt = rt.clone();
    let app_store = store.clone();
    let app_scan = scan_status.clone();
    let app_mon = monitor_status.clone();
    let app_tls = tls.clone();
    let app_tracer = tracer.clone();
    let app_diag = diag.clone();

    let _ = eframe::run_native(
        "WireTrace",
        options,
        Box::new(move |cc| {
            ui_app::install_fonts(&cc.egui_ctx);
            Ok(Box::new(ui_app::WireTraceApp::new(
                app_rt,
                app_store,
                app_scan,
                app_mon,
                app_tls,
                app_tracer,
                app_diag,
            )))
        }),
    );
}
