use crate::models::{DeviceType, PortInfo};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

pub struct FingerprintResult {
    pub device_type: DeviceType,
    pub vendor: Option<String>,
    pub os_guess: Option<String>,
    pub friendly_name: Option<String>,
    pub model: Option<String>,
    pub hostname: Option<String>,
    pub confidence: u8,
    pub clues: Vec<String>,
}

pub fn lookup_oui_vendor(mac: &str) -> Option<&'static str> {
    let prefix = mac.get(0..8)?.to_ascii_uppercase();
    match prefix.as_str() {
        "FC:EC:DA" | "78:8A:20" | "24:5A:4C" | "74:AC:B9" | "F0:9F:C2" | "18:E8:29" | "E0:63:DA" => Some("Ubiquiti"),
        "D4:CA:6D" | "4C:5E:0C" | "6C:3B:6B" | "B8:69:F4" | "C4:AD:34" => Some("MikroTik"),
        "00:1A:2B" | "00:0C:29" | "00:50:56" => Some("VMware"),
        "08:00:27" => Some("VirtualBox"),
        "00:15:5D" => Some("Microsoft Hyper-V"),
        "B8:27:EB" | "DC:A6:32" | "E4:5F:01" | "2C:CF:67" | "D8:3A:DD" => Some("Raspberry Pi"),
        "50:C7:BF" | "C0:25:E9" | "EC:08:6B" | "18:D6:C7" | "B0:BE:76" | "98:DA:C4" => Some("TP-Link"),
        "A0:40:A0" | "28:C6:8E" | "C4:04:15" | "E4:F4:C6" => Some("Netgear"),
        "00:1E:58" | "1C:7E:E5" | "B0:C5:54" => Some("D-Link"),
        "04:D4:C4" | "18:31:BF" | "2C:FD:A1" | "AC:22:0B" | "F0:2F:74" => Some("ASUS"),
        "00:11:32" | "00:11:33" | "90:09:D0" => Some("Synology"),
        "00:08:9B" | "24:5E:BE" => Some("QNAP"),
        "24:0A:C4" | "30:AE:A4" | "7C:9E:BD" | "A4:CF:12" | "EC:FA:BC" | "48:E7:29" => Some("Espressif IoT"),
        "00:1B:44" | "3C:D9:2B" | "94:57:A5" | "EC:B1:D7" => Some("HP"),
        "00:14:22" | "18:03:73" | "D4:BE:D9" | "F8:B1:56" => Some("Dell"),
        "54:EE:75" | "98:FA:9B" | "28:D2:44" => Some("Lenovo"),
        "00:03:93" | "3C:15:C2" | "A4:83:E7" | "F0:18:98" | "AC:BC:32" | "DC:A9:04" => Some("Apple"),
        "00:E0:4C" | "00:13:3B" => Some("Realtek"),
        "00:1B:21" | "A0:36:9F" | "E4:B3:18" | "8C:EC:4B" => Some("Intel"),
        "44:19:B6" | "C0:56:E3" | "54:C4:15" | "BC:AD:28" => Some("Hikvision"),
        "14:A7:8B" | "3C:EF:8C" | "90:02:A9" => Some("Dahua"),
        "00:1A:11" | "F4:F5:D8" | "54:60:09" | "A4:77:33" => Some("Google"),
        "40:B4:CD" | "68:54:FD" | "FC:65:DE" => Some("Amazon"),
        "00:16:32" | "38:01:95" | "84:25:19" | "CC:07:AB" => Some("Samsung"),
        "00:1D:BA" | "D8:D4:3C" => Some("Sony"),
        "00:1E:75" | "A8:23:FE" => Some("LG"),
        "00:00:0C" | "00:1B:54" | "F4:CF:E2" => Some("Cisco"),
        _ => None,
    }
}

pub async fn discover_ssdp_and_mdns() -> HashMap<String, (Option<String>, Option<String>)> {
    let mut map: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
        let ssdp_req = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        let _ = sock.send_to(ssdp_req, "239.255.255.250:1900").await;

        let mdns_ptr_http: [u8; 33] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x09, b'_', b's', b'e', b'r', b'v', b'i', b'c', b'e', b's',
            0x07, b'_', b'd', b'n', b's', b'-', b's', b'd',
            0x04, b'_', b'u',
        ];
        let _ = sock.send_to(&mdns_ptr_http, "224.0.0.251:5353").await;

        let deadline = tokio::time::Instant::now() + Duration::from_millis(450);
        let mut buf = [0u8; 1500];
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(120), sock.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) => {
                    let ip = src.ip().to_string();
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let mut server_val = None;
                    for line in text.lines() {
                        if let Some(rest) = line.strip_prefix("SERVER:").or_else(|| line.strip_prefix("Server:")) {
                            let s = rest.trim().chars().take(60).collect::<String>();
                            if !s.is_empty() {
                                server_val = Some(s);
                            }
                        }
                    }
                    map.entry(ip).or_insert((None, server_val));
                }
                _ => break,
            }
        }
    }
    map
}

pub async fn query_netbios_name(ip: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let nbstat: [u8; 50] = [
        0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, b'C', b'K', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', 0x00, 0x00, 0x21,
        0x00, 0x01,
    ];
    let target = SocketAddr::new(IpAddr::V4(ip), 137);
    sock.send_to(&nbstat, target).await.ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_millis(220), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n < 75 {
        return None;
    }
    let count = buf[56] as usize;
    if count == 0 || n < 57 + 18 {
        return None;
    }
    let raw_name = &buf[57..72];
    let name = String::from_utf8_lossy(raw_name).trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

pub fn reverse_dns(ip: &str) -> Option<String> {
    let valid: IpAddr = ip.parse().ok()?;
    let out = crate::cmd_util::silent_command("nslookup")
        .arg(valid.to_string())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Name:") {
            let h = rest.trim().to_string();
            if !h.is_empty() && h != ip {
                return Some(h);
            }
        }
    }
    None
}

pub fn ping_ttl(ip: &str) -> Option<u8> {
    let valid: IpAddr = ip.parse().ok()?;
    let out = crate::cmd_util::silent_command("ping")
        .args(["-n", "1", "-w", "220", &valid.to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let lower = text.to_ascii_lowercase();
    let idx = lower.find("ttl=")?;
    let num: String = lower[idx + 4..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    num.parse::<u8>().ok()
}

pub async fn identify_device(
    ip: &str,
    mac: Option<&str>,
    ports: &[PortInfo],
    ssdp_hint: Option<&(Option<String>, Option<String>)>,
    deep_probe: bool,
) -> FingerprintResult {
    let mut clues = Vec::new();
    let mut score: i32 = 20;
    let mut device_type = DeviceType::Unknown;
    let mut os_guess: Option<String> = None;
    let mut model: Option<String> = None;
    let mut friendly_name: Option<String> = None;
    let mut hostname: Option<String> = None;

    let vendor = mac.and_then(lookup_oui_vendor).map(|s| s.to_string());
    if let Some(v) = &vendor {
        clues.push(format!("OUI: {}", v));
        score += 20;
        match v.as_str() {
            "Ubiquiti" | "MikroTik" | "Cisco" | "TP-Link" | "Netgear" | "D-Link" | "ASUS" => {
                device_type = DeviceType::Router;
            }
            "Synology" | "QNAP" => {
                device_type = DeviceType::NAS;
                os_guess = Some(if v == "Synology" { "Synology DSM".into() } else { "QTS Linux".into() });
            }
            "Hikvision" | "Dahua" => {
                device_type = DeviceType::Camera;
                os_guess = Some("Embedded Linux".into());
            }
            "Espressif IoT" => {
                device_type = DeviceType::SmartHome;
                os_guess = Some("FreeRTOS / ESP".into());
            }
            "Apple" => {
                device_type = DeviceType::Phone;
                os_guess = Some("iOS / macOS".into());
            }
            "Google" | "Amazon" => {
                device_type = DeviceType::SmartHome;
            }
            "LG" | "Sony" => {
                device_type = DeviceType::TV;
            }
            "HP" | "Dell" | "Lenovo" | "Intel" | "Realtek" | "VMware" | "Microsoft Hyper-V" => {
                device_type = DeviceType::PC;
            }
            "Raspberry Pi" => {
                device_type = DeviceType::Server;
                os_guess = Some("Raspberry Pi OS".into());
            }
            _ => {}
        }
    }

    if let Some((fname, srv)) = ssdp_hint {
        if let Some(f) = fname {
            friendly_name = Some(f.clone());
            clues.push(format!("mDNS/SSDP: {}", f));
            score += 15;
        }
        if let Some(s) = srv {
            model = Some(s.clone());
            clues.push(format!("SSDP Server: {}", s));
            score += 10;
        }
    }

    let port_nums: Vec<u16> = ports.iter().map(|p| p.port).collect();
    if ip.ends_with(".1") || ip.ends_with(".254") {
        device_type = DeviceType::Router;
        clues.push("Gateway IP (.1/.254)".into());
        score += 20;
    }
    if port_nums.contains(&9100) || port_nums.contains(&631) {
        device_type = DeviceType::Printer;
        clues.push("Port 631/9100 Print".into());
        score += 25;
    } else if port_nums.contains(&554) {
        device_type = DeviceType::Camera;
        clues.push("Port 554 RTSP".into());
        score += 25;
    } else if port_nums.contains(&8123) || port_nums.contains(&1883) {
        device_type = DeviceType::SmartHome;
        clues.push("Port 1883/8123 IoT".into());
        score += 22;
    } else if port_nums.contains(&5000) || port_nums.contains(&5001) || port_nums.contains(&2049) {
        device_type = DeviceType::NAS;
        clues.push("Port 2049/5000 NAS".into());
        score += 22;
    } else if port_nums.contains(&3389) || (port_nums.contains(&445) && port_nums.contains(&135)) {
        device_type = DeviceType::PC;
        os_guess = Some("Windows 10/11".into());
        clues.push("Port 135/445/3389 Windows".into());
        score += 25;
    } else if port_nums.contains(&22) && (port_nums.contains(&80) || port_nums.contains(&443)) && device_type == DeviceType::Unknown {
        device_type = DeviceType::Server;
        clues.push("Port 22 + HTTP(S) Server".into());
        score += 18;
    }

    for p in ports {
        if let Some(b) = &p.banner {
            let bl = b.to_ascii_lowercase();
            if bl.contains("ubuntu") {
                os_guess = Some("Ubuntu Linux".into());
                clues.push("Banner: Ubuntu".into());
                score += 12;
            } else if bl.contains("debian") {
                os_guess = Some("Debian Linux".into());
                clues.push("Banner: Debian".into());
                score += 12;
            } else if bl.contains("openssh") && os_guess.is_none() {
                os_guess = Some("Linux / Unix".into());
                clues.push(format!("SSH: {}", b.chars().take(28).collect::<String>()));
                score += 8;
            }
        }
        if let Some(t) = &p.title {
            if friendly_name.is_none() {
                friendly_name = Some(t.clone());
                clues.push(format!("HTTP Title: {}", t));
                score += 10;
            }
        }
    }

    if deep_probe {
        if let Ok(Ipv4Addr { .. }) = ip.parse::<Ipv4Addr>() {
            if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                if let Some(nb) = query_netbios_name(v4).await {
                    hostname = Some(nb.clone());
                    if friendly_name.is_none() {
                        friendly_name = Some(nb.clone());
                    }
                    clues.push(format!("NetBIOS: {}", nb));
                    score += 15;
                }
            }
        }
        if hostname.is_none() {
            let ip_c = ip.to_string();
            if let Ok(Some(ptr)) = tokio::task::spawn_blocking(move || reverse_dns(&ip_c)).await {
                hostname = Some(ptr.clone());
                clues.push(format!("PTR: {}", ptr));
                score += 10;
            }
        }
        let ip_t = ip.to_string();
        if let Ok(Some(ttl)) = tokio::task::spawn_blocking(move || ping_ttl(&ip_t)).await {
            clues.push(format!("TTL: {}", ttl));
            if os_guess.is_none() {
                if ttl <= 64 {
                    os_guess = Some("Linux / Mobile / IoT".into());
                } else if ttl <= 128 {
                    os_guess = Some("Windows".into());
                } else {
                    os_guess = Some("Network OS".into());
                }
            }
            score += 8;
        }
    }

    if device_type == DeviceType::Unknown && !ports.is_empty() {
        device_type = DeviceType::Server;
    }

    FingerprintResult {
        device_type,
        vendor,
        os_guess,
        friendly_name,
        model,
        hostname,
        confidence: score.clamp(15, 99) as u8,
        clues,
    }
}
