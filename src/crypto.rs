use crate::models::AppData;
use crate::store::Store;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;

const MAGIC: &[u8; 4] = b"WTRC";
const VIEWER_HTML: &str = include_str!("../static/viewer.html");

fn derive_key(password: &str, salt: &[u8; 16]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Key derivation failed: {}", e))?;
    Ok(key)
}

pub fn encrypt_wtrace(data: &AppData, password: &str) -> Result<Vec<u8>, String> {
    if password.len() < 4 {
        return Err("Password must be at least 4 characters".to_string());
    }
    let plaintext = serde_json::to_vec(data).map_err(|e| e.to_string())?;
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
        .map_err(|_| "Encryption failed".to_string())?;

    let mut out = Vec::with_capacity(4 + 16 + 12 + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_wtrace(blob: &[u8], password: &str) -> Result<AppData, String> {
    if blob.len() < 32 || &blob[..4] != MAGIC {
        return Err("Invalid .wtrace file header".to_string());
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&blob[4..20]);
    let nonce_bytes = &blob[20..32];
    let ciphertext = &blob[32..];

    let key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| "Wrong password or corrupted .wtrace file".to_string())?;

    serde_json::from_slice::<AppData>(&plaintext).map_err(|e| e.to_string())
}

pub async fn export_wtrace_b64(store: &Store, password: &str) -> Result<String, String> {
    let data = store.data.read().await.clone();
    let bytes = encrypt_wtrace(&data, password)?;
    Ok(B64.encode(bytes))
}

pub async fn import_wtrace_b64(store: &Store, b64_payload: &str, password: &str) -> Result<usize, String> {
    let bytes = B64
        .decode(b64_payload.trim())
        .map_err(|_| "Invalid base64 payload".to_string())?;
    let imported = decrypt_wtrace(&bytes, password)?;
    let count = imported.hosts.len();
    {
        let mut guard = store.data.write().await;
        *guard = imported;
    }
    store.save().await;
    store
        .add_log("system", "success", format!("Imported encrypted .wtrace blueprint ({} hosts)", count), None)
        .await;
    Ok(count)
}

pub async fn render_static_viewer_html(store: &Store, base_url: &str) -> String {
    let data = store.data.read().await.clone();
    let raw_json = serde_json::to_string(&data).unwrap_or_else(|_| "{}".to_string());
    let safe_json = raw_json
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");

    let mut qr_cards = Vec::new();
    for c in &data.cables {
        let url_a = format!("{}/?scan={}&end=A", base_url, c.cable_code);
        let url_b = format!("{}/?scan={}&end=B", base_url, c.cable_code);
        let svg_a = crate::qr::render_qr_svg(&url_a).unwrap_or_default();
        let svg_b = crate::qr::render_qr_svg(&url_b).unwrap_or_default();
        qr_cards.push(serde_json::json!({
            "code": c.cable_code,
            "svg_a": svg_a,
            "svg_b": svg_b,
        }));
    }
    let qr_json = serde_json::to_string(&qr_cards)
        .unwrap_or_else(|_| "[]".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");

    VIEWER_HTML
        .replace("__WIRETRACE_DATA__", &safe_json)
        .replace("__WIRETRACE_QRS__", &qr_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wtrace_roundtrip_and_wrong_password() {
        let mut data = AppData::default();
        data.last_subnet = Some("192.168.2.0/24".to_string());
        let encrypted = encrypt_wtrace(&data, "testpass123").unwrap();
        assert_eq!(&encrypted[..4], b"WTRC");
        let decrypted = decrypt_wtrace(&encrypted, "testpass123").unwrap();
        assert_eq!(decrypted.last_subnet.as_deref(), Some("192.168.2.0/24"));
        assert!(decrypt_wtrace(&encrypted, "wrongpass").is_err());
    }
}
