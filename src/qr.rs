use crate::models::{CableEndpoint, CableLink};
use crate::store::Store;
use crate::tls::TlsState;
use axum::{
    extract::Path,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use qrcode::render::svg;
use qrcode::QrCode;
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
pub struct PairCableReq {
    pub cable_id: String,
    pub end: String,
    pub device_mac: String,
    pub port_label: String,
    pub color: Option<String>,
    pub category: Option<String>,
    pub length_m: Option<f32>,
}

pub fn render_qr_svg(url: &str) -> Result<String, String> {
    let code = QrCode::new(url.as_bytes()).map_err(|e| e.to_string())?;
    let svg_str = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(svg_str)
}

pub fn is_valid_cable_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub async fn get_cable_qr(
    Path((cable_id, end)): Path<(String, String)>,
    tls: Arc<TlsState>,
) -> Response {
    if !is_valid_cable_id(&cable_id) {
        return (StatusCode::BAD_REQUEST, "Invalid cable_id").into_response();
    }
    let end_norm = if end.eq_ignore_ascii_case("B") { "B" } else { "A" };
    let base_url = {
        let st = tls.status.read().await;
        st.primary_url
            .clone()
            .unwrap_or_else(|| "https://127.0.0.1:8443".to_string())
    };
    let target = format!("{}/?scan={}&end={}", base_url, cable_id, end_norm);
    match render_qr_svg(&target) {
        Ok(svg) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
            svg,
        )
            .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

pub async fn pair_cable_endpoint(
    store: Store,
    Json(req): Json<PairCableReq>,
) -> impl IntoResponse {
    if !is_valid_cable_id(&req.cable_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid cable_id" })),
        )
            .into_response();
    }
    let endpoint = CableEndpoint {
        device_mac: req.device_mac.trim().to_uppercase(),
        port_label: req.port_label.trim().to_string(),
    };

    let updated = {
        let mut guard = store.data.write().await;
        let existing = guard
            .cable_links
            .iter_mut()
            .find(|c| c.id == req.cable_id);
        if let Some(link) = existing {
            if req.end.eq_ignore_ascii_case("B") {
                link.end_b = Some(endpoint);
            } else {
                link.end_a = Some(endpoint);
            }
            if let Some(c) = req.color {
                if !c.trim().is_empty() {
                    link.color = c;
                }
            }
            if let Some(cat) = req.category {
                if !cat.trim().is_empty() {
                    link.category = cat;
                }
            }
            if req.length_m.is_some() {
                link.length_m = req.length_m;
            }
            link.updated_at = Utc::now().to_rfc3339();
            link.clone()
        } else {
            let link = CableLink {
                id: req.cable_id.clone(),
                end_a: if req.end.eq_ignore_ascii_case("B") {
                    None
                } else {
                    Some(endpoint.clone())
                },
                end_b: if req.end.eq_ignore_ascii_case("B") {
                    Some(endpoint)
                } else {
                    None
                },
                color: req.color.unwrap_or_else(|| "Blue".to_string()),
                category: req.category.unwrap_or_else(|| "Cat6".to_string()),
                length_m: req.length_m,
                speed_mbps: None,
                full_duplex: None,
                bottleneck: false,
                updated_at: Utc::now().to_rfc3339(),
            };
            guard.cable_links.insert(0, link.clone());
            link
        }
    };

    store.save().await;
    store
        .add_log(
            "cable",
            "success",
            format!("Paired {} End {} ({})", updated.id, req.end.to_uppercase(), updated.category),
            Some(updated.id.clone()),
        )
        .await;

    Json(updated).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cable_id_validation_and_svg() {
        assert!(is_valid_cable_id("CBL-001_A"));
        assert!(!is_valid_cable_id("../etc/passwd"));
        assert!(!is_valid_cable_id(""));
        let svg = render_qr_svg("https://192.168.2.199:8443/?scan=CBL-001&end=A").unwrap();
        assert!(svg.contains("<svg"));
    }
}
