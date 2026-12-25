use crate::fingerprint;
use crate::models::{
    CustomPortProfile, DeviceType, HostRecord, MonitorStatus, NetworkInterfaceInfo, PortInfo,
    PortService, ScanStatus,
};
use crate::store::Store;
use chrono::Utc;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{RwLock, Semaphore};

pub fn detect_interfaces() -> Vec<NetworkInterfaceInfo> {
    let mut out = Vec::new();
    if let Ok(ifas) = local_ip_address::list_afinet_netifas() {
        for (name, ip) in ifas {
            if let IpAddr::V4(v4) = ip {
                if !v4.is_loopback() && !v4.is_link_local() {
                    let octets = v4.octets();
                    let cidr = format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]);
                    out.push(NetworkInterfaceInfo {
                        name,
                        ip: v4.to_string(),
                        suggested_cidr: cidr,
                        speed_mbps: None,
                        full_duplex: None,
                    });
                }
            }
        }
    }
    out
}

pub fn read_arp_table() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let output = crate::cmd_util::silent_command("arp").arg("-a").output();
    if let Ok(out) = output {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                if parts[0].parse::<Ipv4Addr>().is_ok() {
                    let mac = parts[1].replace('-', ":").to_uppercase();
                    if mac.len() == 17 && mac != "FF:FF:FF:FF:FF:FF" {
                        map.insert(parts[0].to_string(), mac);
                    }
                }
            }
        }
    }
    map
}

#[allow(dead_code)]
pub fn lookup_vendor(mac: &str) -> Option<String> {
    fingerprint::lookup_oui_vendor(mac).map(|s| s.to_string())
}

pub fn service_name(port: u16) -> &'static str {
    match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        67 | 68 => "DHCP",
        80 => "HTTP",
        110 => "POP3",
        123 => "NTP",
        135 => "MS-RPC",
        139 => "NetBIOS",
        143 => "IMAP",
        161 => "SNMP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        502 => "Modbus",
        514 => "Syslog",
        548 => "AFP",
        554 => "RTSP",
        587 => "SMTP-TLS",
        631 => "IPP/Print",
        873 => "Rsync",
        993 => "IMAPS",
        995 => "POP3S",
        1433 => "MSSQL",
        1883 => "MQTT",
        2049 => "NFS",
        2375 | 2376 => "Docker",
        3000 => "Web/Dev",
        3306 => "MySQL",
        3389 => "RDP",
        5000 | 5001 => "Synology/Web",
        5353 => "mDNS",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        6443 => "Kubernetes",
        8000 | 8008 | 8080 | 8081 => "HTTP-Alt",
        8443 => "HTTPS-Alt",
        8883 => "MQTT-TLS",
        9000 => "Admin/Portainer",
        9090 => "Prometheus/Web",
        9100 => "JetDirect Print",
        9200 => "Elasticsearch",
        27017 => "MongoDB",
        _ => "TCP",
    }
}

#[allow(dead_code)]
pub fn infer_device_type(ip: &str, ports: &[PortInfo], vendor: Option<&str>) -> String {
    if ip.ends_with(".1") || ip.ends_with(".254") {
        return "Router / Gateway".to_string();
    }
    let port_nums: Vec<u16> = ports.iter().map(|p| p.port).collect();
    if port_nums.contains(&9100) || port_nums.contains(&631) {
        return "Printer".to_string();
    }
    if port_nums.contains(&554) || vendor == Some("Hikvision") {
        return "IP Camera".to_string();
    }
    if port_nums.contains(&5000) || port_nums.contains(&5001) || vendor == Some("Synology NAS") {
        return "NAS / Storage".to_string();
    }
    if port_nums.contains(&3389) || port_nums.contains(&445) || port_nums.contains(&135) {
        return "Windows Host".to_string();
    }
    if port_nums.contains(&22) && (port_nums.contains(&80) || port_nums.contains(&443)) {
        return "Server / Appliance".to_string();
    }
    if port_nums.contains(&22) {
        return "Linux / SSH Host".to_string();
    }
    if vendor == Some("Ubiquiti") || vendor == Some("MikroTik") || vendor == Some("TP-Link") {
        return "Network Gear".to_string();
    }
    if vendor == Some("Espressif IoT") || port_nums.contains(&1883) {
        return "IoT Device".to_string();
    }
    "Network Host".to_string()
}

pub fn parse_cidr(cidr: &str) -> Result<Vec<Ipv4Addr>, String> {
    let trimmed = cidr.trim();
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let base: Ipv4Addr = ip_str.parse().map_err(|_| "Invalid IPv4 address".to_string())?;
        let prefix: u32 = prefix_str.parse().map_err(|_| "Invalid CIDR prefix".to_string())?;
        if prefix > 32 {
            return Err("CIDR prefix must be <= 32".to_string());
        }
        let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        let net = u32::from(base) & mask;
        let count = 1u32.checked_shl(32 - prefix).unwrap_or(1024);
        let mut ips = Vec::new();
        if prefix >= 31 {
            for i in 0..count {
                ips.push(Ipv4Addr::from(net + i));
            }
        } else {
            let max_hosts = count.saturating_sub(2).min(1024);
            for i in 1..=max_hosts {
                ips.push(Ipv4Addr::from(net + i));
            }
        }
        Ok(ips)
    } else {
        let single: Ipv4Addr = trimmed.parse().map_err(|_| "Invalid IPv4 or CIDR".to_string())?;
        Ok(vec![single])
    }
}

pub fn parse_ports_spec(preset: &str, custom: Option<&str>) -> Vec<u16> {
    match preset {
        "quick" => vec![
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 554, 1433, 1883, 3000, 3306,
            3389, 5000, 5432, 5900, 6379, 8080, 8443, 9100,
        ],
        "standard" => vec![
            20, 21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 123, 135, 139, 143, 161, 389, 443, 445,
            465, 502, 514, 548, 554, 587, 631, 636, 873, 993, 995, 1080, 1433, 1521, 1883, 2049,
            2181, 2375, 2376, 3000, 3001, 3128, 3306, 3389, 4000, 4200, 4443, 5000, 5001, 5173,
            5432, 5672, 5900, 5901, 6379, 6443, 7000, 7070, 8000, 8008, 8080, 8081, 8088, 8443,
            8883, 8888, 9000, 9090, 9100, 9200, 9443, 10000, 27017,
        ],
        "custom" => {
            let mut ports = Vec::new();
            if let Some(spec) = custom {
                for part in spec.split(',') {
                    let p = part.trim();
                    if let Some((a, b)) = p.split_once('-') {
                        if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                            let (lo, hi) = if start <= end { (start, end) } else { (end, start) };
                            for port in lo..=hi {
                                ports.push(port);
                                if ports.len() >= 10000 {
                                    break;
                                }
                            }
                        }
                    } else if let Ok(single) = p.parse::<u16>() {
                        ports.push(single);
                    }
                }
            }
            ports.sort_unstable();
            ports.dedup();
            if ports.is_empty() {
                parse_ports_spec("quick", None)
            } else {
                ports
            }
        }
        _ => parse_ports_spec("quick", None),
    }
}

async fn probe_tcp_port(ip: IpAddr, port: u16, timeout_ms: u64, grab_banner: bool) -> Option<PortInfo> {
    let addr = SocketAddr::new(ip, port);
    let start = Instant::now();
    let stream = tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let latency_ms = start.elapsed().as_millis() as u64;

    let svc_name = service_name(port).to_string();
    let mut banner = None;
    let mut title = None;
    let mut launch_url = None;

    if is_http_port(port) {
        let scheme = if matches!(port, 443 | 4443 | 8443 | 9443 | 5001) {
            "https"
        } else {
            "http"
        };
        launch_url = Some(if port == 80 {
            format!("http://{}", ip)
        } else if port == 443 {
            format!("https://{}", ip)
        } else {
            format!("{}://{}:{}", scheme, ip, port)
        });
    } else if port == 22 {
        launch_url = Some(format!("ssh://{}", ip));
    } else if port == 554 {
        launch_url = Some(format!("rtsp://{}:554/", ip));
    }

    if grab_banner {
        let (b, t) = probe_service_details(stream, ip, port).await;
        banner = b;
        title = t;
    }

    Some(PortInfo {
        port,
        protocol: "TCP".to_string(),
        service: svc_name,
        latency_ms,
        banner,
        title,
        launch_url,
    })
}

fn is_http_port(port: u16) -> bool {
    matches!(
        port,
        80 | 81 | 443 | 3000 | 3001 | 4000 | 4200 | 4443 | 5000 | 5001 | 5173 | 7070 | 8000 | 8008 | 8080 | 8081 | 8088 | 8443 | 8888 | 9000 | 9090 | 9443 | 10000
    )
}

async fn probe_service_details(mut stream: TcpStream, ip: IpAddr, port: u16) -> (Option<String>, Option<String>) {
    if is_http_port(port) && !matches!(port, 443 | 4443 | 8443 | 9443 | 5001) {
        let req = format!("GET / HTTP/1.0\r\nHost: {}\r\n\r\n", ip);
        let _ = stream.write_all(req.as_bytes()).await;
    } else if port == 554 {
        let req = format!("OPTIONS rtsp://{}:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n", ip);
        let _ = stream.write_all(req.as_bytes()).await;
    } else if port == 1883 {
        let connect_pkt: [u8; 14] = [
            0x10, 0x0C, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x05, 0x00, 0x00,
        ];
        let _ = stream.write_all(&connect_pkt).await;
    }

    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_millis(800), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return (None, None),
    };

    if port == 1883 && n >= 4 && buf[0] == 0x20 {
        return (Some("MQTT Broker (CONNACK)".to_string()), Some("MQTT Broker".to_string()));
    }

    let text = String::from_utf8_lossy(&buf[..n]);
    let first_line = text
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(80)
        .collect::<String>();

    let lower = text.to_ascii_lowercase();
    let mut title = None;
    if let (Some(s), Some(e)) = (lower.find("<title>"), lower.find("</title>")) {
        if e > s + 7 {
            let t = text[s + 7..e].trim().chars().take(64).collect::<String>();
            if !t.is_empty() {
                title = Some(t);
            }
        }
    }

    let banner = if first_line.is_empty() { None } else { Some(first_line) };
    (banner, title)
}

fn to_port_services(ports: &[PortInfo]) -> Vec<PortService> {
    ports
        .iter()
        .map(|p| PortService {
            port: p.port,
            proto: p.protocol.clone(),
            service: p.service.clone(),
            title: p.title.clone(),
            banner: p.banner.clone(),
            launch_url: p.launch_url.clone(),
        })
        .collect()
}

pub fn expand_port_spec(spec: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let (lo, hi) = if s <= e { (s, e) } else { (e, s) };
                for port in lo..=hi {
                    out.push(port);
                    if out.len() >= 10000 {
                        break;
                    }
                }
            }
        } else if let Ok(single) = p.parse::<u16>() {
            out.push(single);
        }
    }
    out
}

pub fn match_custom_profile<'a>(
    port: u16,
    profiles: &'a [CustomPortProfile],
) -> Option<&'a CustomPortProfile> {
    profiles
        .iter()
        .find(|prof| expand_port_spec(&prof.port_spec).contains(&port))
}

pub fn apply_custom_profiles(ip: &str, ports: &mut [PortInfo], profiles: &[CustomPortProfile]) {
    for p in ports.iter_mut() {
        if let Some(prof) = match_custom_profile(p.port, profiles) {
            p.service = prof.nickname.clone();
            if let Some(tmpl) = &prof.launch_template {
                if !tmpl.trim().is_empty() {
                    p.launch_url = Some(
                        tmpl.replace("{ip}", ip)
                            .replace("{port}", &p.port.to_string()),
                    );
                }
            }
        }
    }
}

pub async fn run_subnet_scan(
    cidr: String,
    store: Store,
    status: Arc<RwLock<ScanStatus>>,
) {
    let ips = match parse_cidr(&cidr) {
        Ok(list) => list,
        Err(err) => {
            store.add_log("scan", "error", format!("Invalid subnet {}: {}", cidr, err), Some(cidr)).await;
            return;
        }
    };

    {
        let mut guard = store.data.write().await;
        guard.last_subnet = Some(cidr.clone());
    }
    store.save().await;

    let total = ips.len() as u32;
    {
        let mut st = status.write().await;
        st.running = true;
        st.mode = "subnet".to_string();
        st.target = cidr.clone();
        st.progress = 0;
        st.total = total;
        st.message = format!("Sweeping {} hosts on {}", total, cidr);
    }

    store
        .add_log("scan", "info", format!("Started network sweep on {}", cidr), Some(cidr.clone()))
        .await;

    let arp_before = read_arp_table();
    let sem = Arc::new(Semaphore::new(192));
    let custom_profiles = { store.data.read().await.custom_ports.clone() };
    let mut discovery_ports: Vec<u16> = vec![80, 443, 22, 445, 135, 3389, 53, 8080, 5000, 9100, 554, 1883];
    for prof in &custom_profiles {
        if prof.include_in_quick {
            for p in expand_port_spec(&prof.port_spec) {
                if !discovery_ports.contains(&p) {
                    discovery_ports.push(p);
                }
            }
        }
    }

    let ssdp_fut = tokio::spawn(fingerprint::discover_ssdp_and_mdns());

    let mut handles = Vec::with_capacity(ips.len());
    for ip in ips {
        let Ok(permit) = sem.clone().acquire_owned().await else {
            continue;
        };
        let ports = discovery_ports.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let mut set = tokio::task::JoinSet::new();
            for p in ports {
                set.spawn(probe_tcp_port(IpAddr::V4(ip), p, 160, false));
            }
            let mut found_ports = Vec::new();
            let mut best_latency: Option<u64> = None;
            while let Some(res) = set.join_next().await {
                if let Ok(Some(info)) = res {
                    best_latency = Some(best_latency.map_or(info.latency_ms, |b| b.min(info.latency_ms)));
                    found_ports.push(info);
                }
            }
            (ip, found_ports, best_latency)
        }));
    }

    let mut raw_results = Vec::with_capacity(total as usize);
    for (idx, h) in handles.into_iter().enumerate() {
        if let Ok((ip, found_ports, best_latency)) = h.await {
            raw_results.push((ip, found_ports, best_latency));
        }
        if idx % 16 == 0 || idx + 1 == total as usize {
            let mut st = status.write().await;
            st.progress = (idx + 1) as u32;
            st.message = format!("Probed {}/{} IPs", idx + 1, total);
        }
    }

    let arp_after = read_arp_table();
    let ssdp_map = ssdp_fut.await.unwrap_or_default();

    let mut discovered = Vec::new();
    for (ip, found_ports, best_latency) in raw_results {
        let ip_s = ip.to_string();
        if !found_ports.is_empty() || arp_after.contains_key(&ip_s) || arp_before.contains_key(&ip_s) {
            discovered.push((ip, found_ports, best_latency));
        }
    }

    let discovered_count = discovered.len() as u32;
    let now = Utc::now().to_rfc3339();

    let mut fingerprinted = Vec::with_capacity(discovered.len());
    let mut enrich_targets = Vec::with_capacity(discovered.len());
    for (ip, mut found_ports, best_latency) in discovered {
        let ip_str = ip.to_string();
        apply_custom_profiles(&ip_str, &mut found_ports, &custom_profiles);
        let mac = arp_after.get(&ip_str).cloned().or_else(|| arp_before.get(&ip_str).cloned());
        let ssdp_hint = ssdp_map.get(&ip_str);
        let fp = fingerprint::identify_device(&ip_str, mac.as_deref(), &found_ports, ssdp_hint, false).await;
        enrich_targets.push((ip_str.clone(), mac.clone(), found_ports.clone()));
        fingerprinted.push((ip_str, mac, found_ports, best_latency, fp));
    }

    {
        let mut guard = store.data.write().await;
        for (ip_str, mac, found_ports, best_latency, fp) in fingerprinted {
            if let Some(existing) = guard.hosts.iter_mut().find(|h| h.ip == ip_str) {
                existing.online = true;
                existing.last_seen = now.clone();
                existing.is_new = false;
                if best_latency.is_some() {
                    existing.latency_ms = best_latency;
                    if let Some(ms) = best_latency {
                        existing.latency_history.push(ms);
                        if existing.latency_history.len() > 24 {
                            existing.latency_history.remove(0);
                        }
                    }
                }
                if mac.is_some() { existing.mac = mac; }
                if fp.vendor.is_some() { existing.vendor = fp.vendor; }
                if fp.hostname.is_some() { existing.hostname = fp.hostname; }
                if !found_ports.is_empty() {
                    existing.services = to_port_services(&found_ports);
                    existing.ports = found_ports;
                }
                if !existing.manual_override {
                    if fp.device_type != DeviceType::Unknown {
                        existing.device_type = fp.device_type;
                    }
                    if fp.os_guess.is_some() { existing.os_guess = fp.os_guess; }
                    if fp.friendly_name.is_some() { existing.friendly_name = fp.friendly_name; }
                    if fp.model.is_some() { existing.model = fp.model; }
                    existing.confidence = fp.confidence;
                    existing.identity_clues = fp.clues;
                }
            } else {
                let mut hist = Vec::new();
                if let Some(ms) = best_latency { hist.push(ms); }
                let services = to_port_services(&found_ports);
                let is_trusted = mac
                    .as_deref()
                    .map(|m| guard.trusted_macs.iter().any(|tm| tm.eq_ignore_ascii_case(m)))
                    .unwrap_or(false);
                guard.hosts.push(HostRecord {
                    ip: ip_str,
                    mac,
                    vendor: fp.vendor,
                    hostname: fp.hostname,
                    device_type: fp.device_type,
                    os_guess: fp.os_guess,
                    friendly_name: fp.friendly_name,
                    model: fp.model,
                    confidence: fp.confidence,
                    identity_clues: fp.clues,
                    manual_override: false,
                    trusted: is_trusted,
                    intruder: false,
                    online: true,
                    latency_ms: best_latency,
                    ports: found_ports,
                    services,
                    switch_port: None,
                    notes: String::new(),
                    first_seen: now.clone(),
                    last_seen: now.clone(),
                    is_new: !is_trusted,
                    watched: false,
                    uptime_checks: 1,
                    uptime_ok: 1,
                    latency_history: hist,
                });
            }
        }
        guard.hosts.sort_by(|a, b| {
            let pa: Vec<u8> = a.ip.split('.').filter_map(|s| s.parse::<u8>().ok()).collect();
            let pb: Vec<u8> = b.ip.split('.').filter_map(|s| s.parse::<u8>().ok()).collect();
            pa.cmp(&pb)
        });
    }
    store.save().await;
    store.record_snapshot().await;

    let enrich_store = store.clone();
    tokio::spawn(async move {
        let bg_sem = Arc::new(Semaphore::new(12));
        let mut tasks = Vec::with_capacity(enrich_targets.len());
        for (ip_str, mac, ports) in enrich_targets {
            let Ok(permit) = bg_sem.clone().acquire_owned().await else { continue; };
            tasks.push(tokio::spawn(async move {
                let _permit = permit;
                let fp = fingerprint::identify_device(&ip_str, mac.as_deref(), &ports, None, true).await;
                (ip_str, fp)
            }));
        }
        let mut updates = Vec::new();
        for t in tasks {
            if let Ok(u) = t.await {
                updates.push(u);
            }
        }
        if !updates.is_empty() {
            let mut guard = enrich_store.data.write().await;
            for (ip_str, fp) in updates {
                if let Some(h) = guard.hosts.iter_mut().find(|x| x.ip == ip_str) {
                    if fp.hostname.is_some() { h.hostname = fp.hostname; }
                    if !h.manual_override {
                        if fp.device_type != crate::models::DeviceType::Unknown {
                            h.device_type = fp.device_type;
                        }
                        if fp.vendor.is_some() { h.vendor = fp.vendor; }
                        if fp.model.is_some() { h.model = fp.model; }
                        if fp.os_guess.is_some() { h.os_guess = fp.os_guess; }
                        if fp.friendly_name.is_some() { h.friendly_name = fp.friendly_name; }
                        h.confidence = fp.confidence.max(h.confidence);
                        h.identity_clues = fp.clues;
                    }
                }
            }
        }
        enrich_store.save().await;
    });

    {
        let mut st = status.write().await;
        st.running = false;
        st.message = format!("Sweep complete: {} live hosts found on {}", discovered_count, cidr);
    }

    store
        .add_log(
            "scan",
            "success",
            format!("Subnet sweep {} finished: {} live hosts", cidr, discovered_count),
            Some(cidr),
        )
        .await;
}

pub async fn run_port_scan(
    ip_str: String,
    preset: String,
    custom_spec: Option<String>,
    store: Store,
    status: Arc<RwLock<ScanStatus>>,
) {
    let ip: IpAddr = match ip_str.parse() {
        Ok(addr) => addr,
        Err(_) => {
            store
                .add_log("port", "error", format!("Invalid target IP: {}", ip_str), Some(ip_str))
                .await;
            return;
        }
    };

    let custom_profiles = { store.data.read().await.custom_ports.clone() };
    let mut ports = parse_ports_spec(&preset, custom_spec.as_deref());
    if preset == "quick" || preset == "standard" {
        for prof in &custom_profiles {
            if prof.include_in_quick {
                for p in expand_port_spec(&prof.port_spec) {
                    if !ports.contains(&p) {
                        ports.push(p);
                    }
                }
            }
        }
        ports.sort_unstable();
    }
    let total = ports.len() as u32;

    {
        let mut st = status.write().await;
        st.running = true;
        st.mode = "ports".to_string();
        st.target = ip_str.clone();
        st.progress = 0;
        st.total = total;
        st.message = format!("Scanning {} ports on {}", total, ip_str);
    }

    store
        .add_log(
            "port",
            "info",
            format!("Started {} port scan ({} ports) on {}", preset, total, ip_str),
            Some(ip_str.clone()),
        )
        .await;

    let sem = Arc::new(Semaphore::new(128));
    let mut handles = Vec::with_capacity(ports.len());
    for port in ports {
        let Ok(permit) = sem.clone().acquire_owned().await else {
            continue;
        };
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            probe_tcp_port(ip, port, 400, true).await
        }));
    }

    let mut open_ports = Vec::new();
    let mut best_latency: Option<u64> = None;
    for (idx, h) in handles.into_iter().enumerate() {
        if let Ok(Some(info)) = h.await {
            best_latency = Some(best_latency.map_or(info.latency_ms, |b| b.min(info.latency_ms)));
            open_ports.push(info);
        }
        if idx % 10 == 0 || idx + 1 == total as usize {
            let mut st = status.write().await;
            st.progress = (idx + 1) as u32;
            st.message = format!("Scanned {}/{} ports on {} ({} open)", idx + 1, total, ip_str, open_ports.len());
        }
    }

    open_ports.sort_by_key(|p| p.port);
    apply_custom_profiles(&ip_str, &mut open_ports, &custom_profiles);

    let arp = read_arp_table();
    let mac = arp.get(&ip_str).cloned();
    let fp = fingerprint::identify_device(&ip_str, mac.as_deref(), &open_ports, None, true).await;
    let now = Utc::now().to_rfc3339();

    let services = to_port_services(&open_ports);
    let record = HostRecord {
        ip: ip_str.clone(),
        mac,
        vendor: fp.vendor,
        hostname: fp.hostname,
        device_type: fp.device_type,
        os_guess: fp.os_guess,
        friendly_name: fp.friendly_name,
        model: fp.model,
        confidence: fp.confidence,
        identity_clues: fp.clues,
        manual_override: false,
        trusted: false,
        intruder: false,
        online: !open_ports.is_empty() || arp.contains_key(&ip_str),
        latency_ms: best_latency,
        ports: open_ports.clone(),
        services,
        switch_port: None,
        notes: String::new(),
        first_seen: now.clone(),
        last_seen: now,
        is_new: false,
        watched: false,
        uptime_checks: 1,
        uptime_ok: 1,
        latency_history: Vec::new(),
    };
    store.upsert_host(record).await;
    store.record_snapshot().await;

    {
        let mut st = status.write().await;
        st.running = false;
        st.message = format!("Port scan complete: {} open ports on {}", open_ports.len(), ip_str);
    }

    store
        .add_log(
            "port",
            "success",
            format!("Found {} open ports on {}", open_ports.len(), ip_str),
            Some(ip_str),
        )
        .await;
}

pub async fn pulse_target_port(ip_str: String, count: u32) -> Result<u32, String> {
    let ip: Ipv4Addr = ip_str.parse().map_err(|_| "Invalid IPv4 address".to_string())?;
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("UDP bind failed: {}", e))?;
    let target = SocketAddr::new(IpAddr::V4(ip), 9);
    let payload = [0xAAu8; 256];
    let pulses = count.clamp(1, 50);
    for _ in 0..pulses {
        let _ = sock.send_to(&payload, target).await;
        tokio::time::sleep(Duration::from_millis(45)).await;
    }
    Ok(pulses)
}

pub async fn send_wol(mac_str: &str) -> Result<String, String> {
    let cleaned: Vec<u8> = mac_str
        .split(|c| c == ':' || c == '-' || c == '.')
        .filter(|s| !s.is_empty())
        .map(|b| u8::from_str_radix(b, 16).map_err(|_| "Invalid MAC address".to_string()))
        .collect::<Result<Vec<u8>, String>>()?;

    if cleaned.len() != 6 {
        return Err("MAC address must have 6 bytes (e.g. AA:BB:CC:DD:EE:FF)".to_string());
    }

    let mut packet = Vec::with_capacity(102);
    packet.extend_from_slice(&[0xFFu8; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(&cleaned);
    }

    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("UDP bind failed: {}", e))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("Broadcast enable failed: {}", e))?;
    sock.send_to(&packet, "255.255.255.255:9")
        .await
        .map_err(|e| format!("Send failed: {}", e))?;

    Ok(mac_str.to_uppercase())
}

pub async fn ping_once(ip_str: &str, port: Option<u16>) -> Result<(bool, Option<u64>, u16), String> {
    let ip: IpAddr = ip_str.parse().map_err(|_| "Invalid IP address".to_string())?;
    let probe_ports = match port {
        Some(p) => vec![p],
        None => vec![80, 443, 445, 22, 135, 3389, 8080],
    };

    for p in probe_ports {
        if let Some(info) = probe_tcp_port(ip, p, 450, false).await {
            return Ok((true, Some(info.latency_ms), p));
        }
    }
    Ok((false, None, port.unwrap_or(80)))
}

pub async fn inspect_host_http(ip_str: &str) -> serde_json::Value {
    let parsed_ip: Option<IpAddr> = ip_str.parse().ok();
    let mut hostname: Option<String> = None;
    if let Some(valid_ip) = parsed_ip {
        if let Ok(out) = std::process::Command::new("nslookup").arg(valid_ip.to_string()).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("Name:") {
                    let h = rest.trim().to_string();
                    if !h.is_empty() && h != ip_str {
                        hostname = Some(h);
                        break;
                    }
                }
            }
        }
    }

    let mut http_server: Option<String> = None;
    let mut http_title: Option<String> = None;
    if let Ok(ip) = ip_str.parse::<IpAddr>() {
        for p in [80u16, 8080, 3000, 5000] {
            let addr = SocketAddr::new(ip, p);
            if let Ok(Ok(mut stream)) =
                tokio::time::timeout(Duration::from_millis(450), TcpStream::connect(addr)).await
            {
                let req = format!("GET / HTTP/1.0\r\nHost: {}\r\n\r\n", ip_str);
                if stream.write_all(req.as_bytes()).await.is_ok() {
                    let mut buf = vec![0u8; 2048];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await
                    {
                        let body = String::from_utf8_lossy(&buf[..n]);
                        for line in body.lines() {
                            if line.to_ascii_lowercase().starts_with("server:") {
                                http_server = Some(line[7..].trim().to_string());
                            }
                        }
                        if let (Some(s), Some(e)) = (
                            body.to_ascii_lowercase().find("<title>"),
                            body.to_ascii_lowercase().find("</title>"),
                        ) {
                            if e > s + 7 {
                                http_title = Some(body[s + 7..e].trim().chars().take(60).collect());
                            }
                        }
                    }
                }
                break;
            }
        }
    }

    serde_json::json!({
        "ip": ip_str,
        "hostname": hostname,
        "http_server": http_server,
        "http_title": http_title,
    })
}

pub async fn start_monitor_loop(store: Store, monitor: Arc<RwLock<MonitorStatus>>) {
    loop {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let active = { monitor.read().await.active };
        if !active {
            continue;
        }

        let targets: Vec<(String, Option<u16>, bool)> = {
            let guard = store.data.read().await;
            guard
                .hosts
                .iter()
                .filter(|h| h.watched)
                .map(|h| (h.ip.clone(), h.ports.first().map(|p| p.port), h.online))
                .collect()
        };

        for (ip, port, was_online) in targets {
            if let Ok((is_online, lat, _)) = ping_once(&ip, port).await {
                {
                    let mut guard = store.data.write().await;
                    if let Some(h) = guard.hosts.iter_mut().find(|x| x.ip == ip) {
                        h.uptime_checks = h.uptime_checks.saturating_add(1);
                        if is_online {
                            h.uptime_ok = h.uptime_ok.saturating_add(1);
                            h.last_seen = Utc::now().to_rfc3339();
                        }
                        h.online = is_online;
                        if let Some(ms) = lat {
                            h.latency_ms = Some(ms);
                            h.latency_history.push(ms);
                            if h.latency_history.len() > 24 {
                                h.latency_history.remove(0);
                            }
                        }
                    }
                }
                if was_online && !is_online {
                    store
                        .add_log("scan", "warn", format!("Watched host {} went OFFLINE", ip), Some(ip))
                        .await;
                } else if !was_online && is_online {
                    store
                        .add_log("scan", "success", format!("Watched host {} came back ONLINE", ip), Some(ip))
                        .await;
                }
            }
        }
        {
            let mut m = monitor.write().await;
            m.last_run = Some(Utc::now().to_rfc3339());
        }
        store.save().await;
    }
}
