use crate::models::HttpsStatus;
use crate::scanner::detect_interfaces;
use crate::store::Store;
use axum::Router;
use chrono::Utc;
use hyper::body::Incoming;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use rand::rngs::OsRng;
use rand::Rng;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex, RwLock};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

pub struct AuthGuard {
    pub pin: String,
    pub session_token: String,
    pub attempts_by_ip: HashMap<IpAddr, (u32, Option<Instant>)>,
}

pub struct TlsState {
    pub status: RwLock<HttpsStatus>,
    pub shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    pub cert_pem: RwLock<Option<String>>,
    pub auth: Mutex<AuthGuard>,
}

impl TlsState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            status: RwLock::new(HttpsStatus {
                active: false,
                port: 8443,
                urls: Vec::new(),
                primary_url: None,
                started_at: None,
                access_pin: None,
            }),
            shutdown_tx: Mutex::new(None),
            cert_pem: RwLock::new(None),
            auth: Mutex::new(AuthGuard {
                pin: String::new(),
                session_token: String::new(),
                attempts_by_ip: HashMap::new(),
            }),
        })
    }
}

fn generate_pin_and_token() -> (String, String) {
    let mut rng = OsRng;
    let pin = std::env::var("WIRETRACE_PIN")
        .ok()
        .filter(|p| p.len() >= 4 && p.len() <= 12)
        .unwrap_or_else(|| format!("{:06}", rng.gen_range(0..1_000_000u32)));
    let token: String = (0..32)
        .map(|_| format!("{:02x}", rng.gen::<u8>()))
        .collect();
    (pin, token)
}

pub async fn start_https_lan(
    tls: Arc<TlsState>,
    router: Router,
    port: u16,
    store: Store,
) -> Result<HttpsStatus, String> {
    {
        let st = tls.status.read().await;
        if st.active {
            return Ok(st.clone());
        }
    }

    let (pin, session_token) = generate_pin_and_token();
    {
        let mut auth = tls.auth.lock().await;
        auth.pin = pin.clone();
        auth.session_token = session_token;
        auth.attempts_by_ip.clear();
    }

    let ifaces = detect_interfaces();
    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let mut urls = Vec::new();
    for iface in &ifaces {
        sans.push(iface.ip.clone());
        urls.push(format!("https://{}:{}", iface.ip, port));
    }
    if urls.is_empty() {
        urls.push(format!("https://127.0.0.1:{}", port));
    }

    let cert = generate_simple_self_signed(sans)
        .map_err(|e| format!("Failed to generate TLS certificate: {}", e))?;
    let cert_pem = cert.cert.pem();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol error: {}", e))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("TLS config error: {}", e))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(("0.0.0.0", port))
        .await
        .map_err(|e| format!("Cannot bind 0.0.0.0:{}: {}", port, e))?;

    let (tx, mut rx) = oneshot::channel::<()>();
    {
        let mut guard = tls.shutdown_tx.lock().await;
        *guard = Some(tx);
    }
    {
        let mut pem_guard = tls.cert_pem.write().await;
        *pem_guard = Some(cert_pem);
    }

    let new_status = HttpsStatus {
        active: true,
        port,
        primary_url: urls.first().cloned(),
        urls: urls.clone(),
        started_at: Some(Utc::now().to_rfc3339()),
        access_pin: Some(pin),
    };
    {
        let mut st = tls.status.write().await;
        *st = new_status.clone();
    }

    let tls_clone = tls.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => {
                    break;
                }
                accepted = listener.accept() => {
                    if let Ok((stream, peer_addr)) = accepted {
                        let acceptor = acceptor.clone();
                        let app = router.clone();
                        tokio::spawn(async move {
                            if let Ok(tls_stream) = acceptor.accept(stream).await {
                                let io = TokioIo::new(tls_stream);
                                let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                                    req.extensions_mut().insert(peer_addr.ip());
                                    let app = app.clone();
                                    async move { app.oneshot(req).await }
                                });
                                let _ = Builder::new(TokioExecutor::new())
                                    .serve_connection_with_upgrades(io, service)
                                    .await;
                            }
                        });
                    }
                }
            }
        }
        let mut st = tls_clone.status.write().await;
        st.active = false;
        st.urls.clear();
        st.primary_url = None;
        st.started_at = None;
        st.access_pin = None;
    });

    store
        .add_log(
            "https",
            "success",
            format!(
                "Deployed PIN-protected HTTPS LAN server on {}",
                new_status.primary_url.as_deref().unwrap_or("0.0.0.0")
            ),
            new_status.primary_url.clone(),
        )
        .await;

    Ok(new_status)
}

pub async fn stop_https_lan(tls: Arc<TlsState>, store: Store) -> HttpsStatus {
    let tx = {
        let mut guard = tls.shutdown_tx.lock().await;
        guard.take()
    };
    if let Some(sender) = tx {
        let _ = sender.send(());
    }
    let mut st = tls.status.write().await;
    st.active = false;
    st.urls.clear();
    st.primary_url = None;
    st.started_at = None;
    st.access_pin = None;
    let snapshot = st.clone();
    drop(st);

    store
        .add_log("https", "info", "Stopped HTTPS LAN server", None)
        .await;

    snapshot
}

pub async fn set_access_pin(tls: Arc<TlsState>, new_pin: String) -> Result<String, String> {
    let trimmed = new_pin.trim().to_string();
    if trimmed.len() < 4 || trimmed.len() > 12 || !trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("PIN must be 4-12 alphanumeric characters".to_string());
    }
    {
        let mut auth = tls.auth.lock().await;
        auth.pin = trimmed.clone();
        auth.attempts_by_ip.clear();
    }
    {
        let mut st = tls.status.write().await;
        if st.active {
            st.access_pin = Some(trimmed.clone());
        }
    }
    Ok(trimmed)
}
