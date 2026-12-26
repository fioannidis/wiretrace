use crate::models::{DeviceType, HostRecord};
use crate::store::Store;
use chrono::{DateTime, NaiveDateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn penalty(&self) -> i32 {
        match self {
            Self::Critical => 30,
            Self::High => 20,
            Self::Medium => 10,
            Self::Low => 4,
            Self::Info => 0,
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
            Self::Info => 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub severity: Severity,
    pub title: String,
    pub ip: String,
    pub port: Option<u16>,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSecurityScore {
    pub ip: String,
    pub score: u8,
    pub grade: String,
    pub findings: Vec<SecurityFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecurityAuditReport {
    pub generated_at: String,
    pub subnet_score: u8,
    pub subnet_grade: String,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    pub device_scores: Vec<DeviceSecurityScore>,
    pub findings: Vec<SecurityFinding>,
}

pub fn score_to_grade(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
}

#[derive(Debug)]
struct CertCaptureVerifier {
    captured: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for CertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Ok(mut guard) = self.captured.lock() {
            *guard = Some(end_entity.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

struct ParsedCertInfo {
    self_signed: bool,
    not_after: Option<DateTime<Utc>>,
    not_before: Option<DateTime<Utc>>,
    subject_cn: Option<String>,
}

fn read_tlv(data: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
    if offset >= data.len() {
        return None;
    }
    let tag = data[offset];
    if offset + 1 >= data.len() {
        return None;
    }
    let len_byte = data[offset + 1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || offset + 2 + num_bytes > data.len() {
            return None;
        }
        let mut l = 0usize;
        for i in 0..num_bytes {
            l = (l << 8) | (data[offset + 2 + i] as usize);
        }
        (l, 2 + num_bytes)
    };
    let start = offset + header_len;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, start, end))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<DateTime<Utc>> {
    let s = std::str::from_utf8(bytes).ok()?;
    if tag == 0x17 && s.len() >= 12 {
        let yy: i32 = s[0..2].parse().ok()?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let full = format!("{:04}{}", year, &s[2..12]);
        let ndt = NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%S").ok()?;
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
    }
    if tag == 0x18 && s.len() >= 14 {
        let ndt = NaiveDateTime::parse_from_str(&s[0..14], "%Y%m%d%H%M%S").ok()?;
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
    }
    None
}

fn extract_cn(dn_bytes: &[u8]) -> Option<String> {
    let cn_oid: [u8; 3] = [0x55, 0x04, 0x03];
    if let Some(pos) = dn_bytes.windows(3).position(|w| w == cn_oid) {
        let after_oid = pos + 3;
        if let Some((_tag, s, e)) = read_tlv(dn_bytes, after_oid) {
            let txt = String::from_utf8_lossy(&dn_bytes[s..e]).trim().to_string();
            if !txt.is_empty() {
                return Some(txt);
            }
        }
    }
    None
}

fn parse_x509_der(der: &[u8]) -> Option<ParsedCertInfo> {
    let (_, cert_s, cert_e) = read_tlv(der, 0)?;
    let (_, tbs_s, tbs_e) = read_tlv(&der[cert_s..cert_e], 0)?;
    let tbs = &der[cert_s + tbs_s..cert_s + tbs_e];

    let mut pos = 0;
    let (tag0, _, e0) = read_tlv(tbs, pos)?;
    if tag0 == 0xA0 {
        pos = e0;
    }
    let (_, _, e_serial) = read_tlv(tbs, pos)?;
    pos = e_serial;
    let (_, _, e_alg) = read_tlv(tbs, pos)?;
    pos = e_alg;
    let (_, iss_s, iss_e) = read_tlv(tbs, pos)?;
    let issuer_bytes = &tbs[iss_s..iss_e];
    pos = iss_e;

    let (_, val_s, val_e) = read_tlv(tbs, pos)?;
    let val_bytes = &tbs[val_s..val_e];
    let (nb_tag, nb_s, nb_e) = read_tlv(val_bytes, 0)?;
    let (na_tag, na_s, na_e) = read_tlv(val_bytes, nb_e)?;
    let not_before = parse_asn1_time(nb_tag, &val_bytes[nb_s..nb_e]);
    let not_after = parse_asn1_time(na_tag, &val_bytes[na_s..na_e]);
    pos = val_e;

    let (_, sub_s, sub_e) = read_tlv(tbs, pos)?;
    let subject_bytes = &tbs[sub_s..sub_e];
    let subject_cn = extract_cn(subject_bytes);

    Some(ParsedCertInfo {
        self_signed: issuer_bytes == subject_bytes,
        not_after,
        not_before,
        subject_cn,
    })
}

#[allow(deprecated)]
async fn inspect_tls_port(ip_str: &str, port: u16) -> Option<ParsedCertInfo> {
    let ip: IpAddr = ip_str.parse().ok()?;
    let addr = SocketAddr::new(ip, port);
    let stream = tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;

    let captured = Arc::new(Mutex::new(None));
    let verifier = Arc::new(CertCaptureVerifier {
        captured: captured.clone(),
    });
    let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let sni = ServerName::IpAddress(ip.into());
    let _ = tokio::time::timeout(Duration::from_millis(1400), connector.connect(sni, stream)).await;

    let der = captured.lock().ok()?.clone()?;
    parse_x509_der(&der)
}

#[allow(deprecated)]
async fn probe_http_endpoint(ip_str: &str, port: u16, path: &str, use_tls: bool) -> Option<(u16, String)> {
    let ip: IpAddr = ip_str.parse().ok()?;
    let addr = SocketAddr::new(ip, port);
    let stream = tokio::time::timeout(Duration::from_millis(650), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: WireTrace-Audit/1.0\r\nConnection: close\r\n\r\n",
        path, ip_str
    );

    let mut buf = [0u8; 2048];
    let n = if use_tls {
        let captured = Arc::new(Mutex::new(None));
        let verifier = Arc::new(CertCaptureVerifier { captured });
        let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let sni = ServerName::IpAddress(ip.into());
        let mut tls_stream = tokio::time::timeout(Duration::from_millis(900), connector.connect(sni, stream))
            .await
            .ok()?
            .ok()?;
        tls_stream.write_all(req.as_bytes()).await.ok()?;
        tokio::time::timeout(Duration::from_millis(750), tls_stream.read(&mut buf))
            .await
            .ok()?
            .ok()?
    } else {
        let mut plain = stream;
        plain.write_all(req.as_bytes()).await.ok()?;
        tokio::time::timeout(Duration::from_millis(750), plain.read(&mut buf))
            .await
            .ok()?
            .ok()?
    };

    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]).to_string();
    let first_line = text.lines().next()?;
    let status: u16 = first_line.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, text))
}

async fn audit_single_host(host: HostRecord) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    let ip = host.ip.clone();
    let port_nums: Vec<u16> = host.ports.iter().map(|p| p.port).collect();

    for p in &host.ports {
        match p.port {
            23 => findings.push(SecurityFinding {
                severity: Severity::Critical,
                title: "Cleartext Telnet Service Exposed".into(),
                ip: ip.clone(),
                port: Some(23),
                evidence: "TCP port 23 (Telnet) is open".into(),
                remediation: "Disable Telnet and switch administration to SSH (port 22) with key auth.".into(),
            }),
            2375 => findings.push(SecurityFinding {
                severity: Severity::Critical,
                title: "Unauthenticated Docker Daemon API".into(),
                ip: ip.clone(),
                port: Some(2375),
                evidence: "TCP port 2375 (Docker REST API) is reachable on LAN".into(),
                remediation: "Bind Docker to localhost or require TLS client certificates on port 2376.".into(),
            }),
            21 => findings.push(SecurityFinding {
                severity: Severity::High,
                title: "Cleartext FTP Service Exposed".into(),
                ip: ip.clone(),
                port: Some(21),
                evidence: "TCP port 21 (FTP) is open".into(),
                remediation: "Disable plain FTP and migrate file transfers to SFTP or FTPS.".into(),
            }),
            5900 => findings.push(SecurityFinding {
                severity: Severity::High,
                title: "VNC Remote Desktop Exposed".into(),
                ip: ip.clone(),
                port: Some(5900),
                evidence: "TCP port 5900 (VNC) is open".into(),
                remediation: "Tunnel VNC over SSH or restrict port 5900 via host firewall.".into(),
            }),
            3389 => findings.push(SecurityFinding {
                severity: Severity::Medium,
                title: "Windows RDP Service Open".into(),
                ip: ip.clone(),
                port: Some(3389),
                evidence: "TCP port 3389 (Remote Desktop) is open".into(),
                remediation: "Enforce Network Level Authentication (NLA) and restrict RDP to admin IPs or VPN.".into(),
            }),
            1883 => findings.push(SecurityFinding {
                severity: Severity::Medium,
                title: "Unencrypted MQTT Broker".into(),
                ip: ip.clone(),
                port: Some(1883),
                evidence: "TCP port 1883 (plain MQTT) is open".into(),
                remediation: "Enable authentication and migrate IoT clients to MQTT over TLS (port 8883).".into(),
            }),
            554 => findings.push(SecurityFinding {
                severity: Severity::Medium,
                title: "RTSP Camera Stream Exposed".into(),
                ip: ip.clone(),
                port: Some(554),
                evidence: "TCP port 554 (RTSP) is open".into(),
                remediation: "Require RTSP digest authentication and place cameras on an isolated IoT VLAN.".into(),
            }),
            _ => {}
        }

        if let Some(banner) = &p.banner {
            let bl = banner.to_ascii_lowercase();
            if p.port == 22 && (bl.contains("ssh-1.") || bl.contains("openssh_5.") || bl.contains("openssh_6.") || bl.contains("openssh_7.0") || bl.contains("openssh_7.2") || bl.contains("openssh_7.4") || bl.contains("dropbear")) {
                findings.push(SecurityFinding {
                    severity: Severity::Medium,
                    title: "Outdated or Legacy SSH Banner".into(),
                    ip: ip.clone(),
                    port: Some(22),
                    evidence: format!("SSH banner: {}", banner),
                    remediation: "Update OpenSSH/Dropbear to a current release and disable legacy ciphers.".into(),
                });
            }
            if matches!(p.port, 80 | 8080 | 443 | 8443 | 8000 | 3000)
                && (bl.contains("apache/2.2") || bl.contains("php/") || bl.contains("werkzeug") || bl.contains("simplehttp"))
            {
                findings.push(SecurityFinding {
                    severity: Severity::Low,
                    title: "Verbose or Legacy HTTP Server Banner".into(),
                    ip: ip.clone(),
                    port: Some(p.port),
                    evidence: format!("Banner: {}", banner),
                    remediation: "Suppress detailed Server version headers in production web servers.".into(),
                });
            }
        }
    }

    for tls_port in [443u16, 8443] {
        if port_nums.contains(&tls_port) {
            if let Some(cert) = inspect_tls_port(&ip, tls_port).await {
                let now = Utc::now();
                let cn_label = cert.subject_cn.as_deref().unwrap_or("unknown CN");
                if let Some(na) = cert.not_after {
                    if now > na {
                        findings.push(SecurityFinding {
                            severity: Severity::High,
                            title: "Expired TLS Certificate".into(),
                            ip: ip.clone(),
                            port: Some(tls_port),
                            evidence: format!("CN={} expired on {}", cn_label, na.format("%Y-%m-%d")),
                            remediation: "Renew or regenerate the TLS certificate on this device.".into(),
                        });
                    } else if (na - now).num_days() < 30 {
                        findings.push(SecurityFinding {
                            severity: Severity::Medium,
                            title: "TLS Certificate Expiring Soon".into(),
                            ip: ip.clone(),
                            port: Some(tls_port),
                            evidence: format!("CN={} expires on {}", cn_label, na.format("%Y-%m-%d")),
                            remediation: "Schedule certificate renewal before expiration.".into(),
                        });
                    }
                }
                if let Some(nb) = cert.not_before {
                    if now < nb {
                        findings.push(SecurityFinding {
                            severity: Severity::Medium,
                            title: "TLS Certificate Not Yet Valid".into(),
                            ip: ip.clone(),
                            port: Some(tls_port),
                            evidence: format!("CN={} valid from {}", cn_label, nb.format("%Y-%m-%d")),
                            remediation: "Check device system clock (NTP) or reissue certificate.".into(),
                        });
                    }
                }
                if cert.self_signed {
                    findings.push(SecurityFinding {
                        severity: Severity::Low,
                        title: "Self-Signed TLS Certificate".into(),
                        ip: ip.clone(),
                        port: Some(tls_port),
                        evidence: format!("CN={} is self-signed", cn_label),
                        remediation: "Use an internal CA or Let's Encrypt certificate if browsers connect regularly.".into(),
                    });
                }
            }
        }
    }

    for http_port in [80u16, 8080, 8000, 3000, 5000, 8123] {
        if port_nums.contains(&http_port) {
            if let Some((status, body)) = probe_http_endpoint(&ip, http_port, "/", false).await {
                let lower = body.to_ascii_lowercase();
                let is_login = lower.contains("type=\"password\"") || lower.contains("type='password'") || lower.contains("<title>login");
                if status < 400 && is_login {
                    findings.push(SecurityFinding {
                        severity: Severity::Medium,
                        title: "Unencrypted HTTP Login Panel".into(),
                        ip: ip.clone(),
                        port: Some(http_port),
                        evidence: format!("Cleartext HTTP {} serves a password login form", http_port),
                        remediation: "Enable HTTPS or place behind an HTTPS reverse proxy so passwords are encrypted.".into(),
                    });
                } else if status < 400 && matches!(http_port, 80 | 8080) {
                    findings.push(SecurityFinding {
                        severity: Severity::Low,
                        title: "Unencrypted HTTP Service".into(),
                        ip: ip.clone(),
                        port: Some(http_port),
                        evidence: format!("HTTP port {} responded with status {}", http_port, status),
                        remediation: "Prefer HTTPS where supported by the device firmware.".into(),
                    });
                }
            }
        }
    }

    let check_ports: Vec<(u16, bool)> = port_nums
        .iter()
        .filter_map(|&p| match p {
            80 | 8080 | 8000 | 3000 | 5000 => Some((p, false)),
            443 => Some((p, true)),
            _ => None,
        })
        .collect();

    for (port, is_tls) in check_ports {
        for path in ["/.env", "/metrics", "/server-status", "/status"] {
            if let Some((status, resp)) = probe_http_endpoint(&ip, port, path, is_tls).await {
                if status == 200 {
                    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
                    let bl = body.to_ascii_lowercase();
                    let is_html = bl.contains("<!doctype html") || bl.contains("<html");
                    if path == "/.env" && !is_html && body.contains('=') && !body.trim().is_empty() {
                        findings.push(SecurityFinding {
                            severity: Severity::Critical,
                            title: "Exposed Environment File (/.env)".into(),
                            ip: ip.clone(),
                            port: Some(port),
                            evidence: format!("GET /.env on port {} returned HTTP 200 with key=value content", port),
                            remediation: "Immediately block access to dotfiles in web server config and rotate any exposed secrets.".into(),
                        });
                    } else if path != "/.env" && !is_html && body.len() > 24 {
                        findings.push(SecurityFinding {
                            severity: Severity::Medium,
                            title: format!("Exposed Diagnostics Endpoint ({})", path),
                            ip: ip.clone(),
                            port: Some(port),
                            evidence: format!("GET {} on port {} returned HTTP 200 ({} bytes)", path, port, body.len()),
                            remediation: "Restrict internal metrics and status endpoints to localhost or authenticated admin sessions.".into(),
                        });
                    }
                }
            }
        }
    }

    findings
}

pub async fn run_security_audit(store: &Store) -> SecurityAuditReport {
    let hosts = {
        let g = store.data.read().await;
        g.hosts.clone()
    };

    let mut mac_to_ips: HashMap<String, Vec<String>> = HashMap::new();
    for h in &hosts {
        if let Some(mac) = &h.mac {
            let norm = mac.trim().to_ascii_uppercase();
            if !norm.is_empty() && norm != "FF:FF:FF:FF:FF:FF" {
                mac_to_ips.entry(norm).or_default().push(h.ip.clone());
            }
        }
    }

    let mut network_findings: Vec<SecurityFinding> = Vec::new();
    for (mac, ips) in &mac_to_ips {
        if ips.len() > 1 {
            network_findings.push(SecurityFinding {
                severity: Severity::Medium,
                title: "Duplicate MAC Across Multiple IPs".into(),
                ip: ips[0].clone(),
                port: None,
                evidence: format!("MAC {} seen on IPs: {}", mac, ips.join(", ")),
                remediation: "Verify whether this is a multi-IP device/proxy or an ARP conflict on the LAN.".into(),
            });
        }
    }

    let snapshots = store.list_snapshots();
    if let Some(gw) = hosts
        .iter()
        .find(|h| h.device_type == DeviceType::Router || h.ip.ends_with(".1") || h.ip.ends_with(".254"))
    {
        if let Some(curr_mac) = &gw.mac {
            for snap in snapshots.iter().rev().skip(1) {
                if let Some(prev_gw) = snap.devices.get(&gw.ip) {
                    if let Some(prev_mac) = &prev_gw.mac {
                        if !prev_mac.eq_ignore_ascii_case(curr_mac) {
                            network_findings.push(SecurityFinding {
                                severity: Severity::Critical,
                                title: "Gateway MAC Changed (Possible ARP Spoofing)".into(),
                                ip: gw.ip.clone(),
                                port: None,
                                evidence: format!("Gateway {} MAC changed from {} to {}", gw.ip, prev_mac, curr_mac),
                                remediation: "Inspect the LAN immediately for rogue routers or ARP spoofing hosts.".into(),
                            });
                        }
                    }
                    break;
                }
            }
        }
    }

    let sem = Arc::new(Semaphore::new(16));
    let mut tasks = Vec::with_capacity(hosts.len());
    for h in hosts.iter().cloned() {
        let Ok(permit) = sem.clone().acquire_owned().await else {
            continue;
        };
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let f = audit_single_host(h.clone()).await;
            (h.ip, f)
        }));
    }

    let mut host_findings_map: HashMap<String, Vec<SecurityFinding>> = HashMap::new();
    for t in tasks {
        if let Ok((ip, list)) = t.await {
            host_findings_map.insert(ip, list);
        }
    }
    for nf in network_findings {
        host_findings_map.entry(nf.ip.clone()).or_default().push(nf);
    }

    let mut all_findings = Vec::new();
    let mut device_scores = Vec::new();
    let mut score_sum: u32 = 0;

    for h in &hosts {
        let mut f_list = host_findings_map.remove(&h.ip).unwrap_or_default();
        f_list.sort_by_key(|f| f.severity.rank());
        let mut penalty = 0i32;
        for f in &f_list {
            penalty += f.severity.penalty();
        }
        let score = (100 - penalty).clamp(0, 100) as u8;
        let grade = score_to_grade(score).to_string();
        score_sum += score as u32;
        all_findings.extend(f_list.clone());
        device_scores.push(DeviceSecurityScore {
            ip: h.ip.clone(),
            score,
            grade,
            findings: f_list,
        });
    }

    all_findings.sort_by_key(|f| f.severity.rank());
    let subnet_score = if device_scores.is_empty() {
        100
    } else {
        (score_sum / device_scores.len() as u32).min(100) as u8
    };

    let critical_count = all_findings.iter().filter(|f| f.severity == Severity::Critical).count();
    let high_count = all_findings.iter().filter(|f| f.severity == Severity::High).count();
    let medium_count = all_findings.iter().filter(|f| f.severity == Severity::Medium).count();
    let low_count = all_findings.iter().filter(|f| f.severity == Severity::Low).count();
    let info_count = all_findings.iter().filter(|f| f.severity == Severity::Info).count();

    let report = SecurityAuditReport {
        generated_at: Utc::now().to_rfc3339(),
        subnet_score,
        subnet_grade: score_to_grade(subnet_score).to_string(),
        critical_count,
        high_count,
        medium_count,
        low_count,
        info_count,
        device_scores,
        findings: all_findings,
    };

    {
        let mut guard = store.data.write().await;
        guard.last_security_audit = Some(report.clone());
    }
    store.save().await;
    store
        .add_log(
            "security",
            if critical_count > 0 || high_count > 0 { "warn" } else { "success" },
            format!(
                "Security audit complete: Grade {} ({}/100), {} findings ({} critical, {} high)",
                report.subnet_grade,
                report.subnet_score,
                report.findings.len(),
                critical_count,
                high_count
            ),
            None,
        )
        .await;

    report
}
