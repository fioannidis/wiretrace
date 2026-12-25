use crate::cmd_util::silent_command;
use crate::models::{DeviceType, PortInfo};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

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

pub fn is_randomized_mac(mac: &str) -> bool {
    let Some(first_byte) = mac.get(0..2) else {
        return false;
    };
    if let Ok(b) = u8::from_str_radix(first_byte, 16) {
        return (b & 0x02) != 0 && (b & 0x01) == 0;
    }
    false
}

pub fn lookup_oui_vendor(mac: &str) -> Option<&'static str> {
    let prefix = mac.get(0..8)?.to_ascii_uppercase();
    match prefix.as_str() {
        "FC:EC:DA" | "78:8A:20" | "24:5A:4C" | "74:AC:B9" | "F0:9F:C2" | "18:E8:29" | "E0:63:DA" | "68:D7:9A" => Some("Ubiquiti"),
        "D4:CA:6D" | "4C:5E:0C" | "6C:3B:6B" | "B8:69:F4" | "C4:AD:34" | "08:55:31" => Some("MikroTik"),
        "00:1A:2B" | "00:0C:29" | "00:50:56" => Some("VMware"),
        "08:00:27" | "0A:00:27" => Some("VirtualBox"),
        "00:15:5D" => Some("Microsoft Hyper-V"),
        "B8:27:EB" | "DC:A6:32" | "E4:5F:01" | "2C:CF:67" | "D8:3A:DD" => Some("Raspberry Pi"),
        "50:C7:BF" | "C0:25:E9" | "EC:08:6B" | "18:D6:C7" | "B0:BE:76" | "98:DA:C4" | "3C:52:A1" | "54:AF:97" | "60:A4:B7" | "A8:42:A1" | "E4:FA:C4" | "F0:09:0D" | "6C:5A:B0" | "40:ED:00" | "20:23:51" | "24:2F:D0" => Some("TP-Link"),
        "00:EB:D8" => Some("Mercusys / TP-Link"),
        "4C:22:F3" => Some("Sercomm / Telekom"),
        "A0:40:A0" | "28:C6:8E" | "C4:04:15" | "E4:F4:C6" | "9C:3D:CF" => Some("Netgear"),
        "00:1E:58" | "1C:7E:E5" | "B0:C5:54" | "C8:BE:19" => Some("D-Link"),
        "04:D4:C4" | "18:31:BF" | "2C:FD:A1" | "AC:22:0B" | "F0:2F:74" | "50:46:5D" | "38:D5:47" => Some("ASUS"),
        "00:11:32" | "00:11:33" | "90:09:D0" => Some("Synology"),
        "00:08:9B" | "24:5E:BE" => Some("QNAP"),
        "24:0A:C4" | "30:AE:A4" | "7C:9E:BD" | "A4:CF:12" | "EC:FA:BC" | "48:E7:29" | "C8:C9:A3" | "84:CC:A8" | "CC:50:E3" | "08:3A:F2" | "E8:DB:84" | "AC:67:84" | "34:98:7A" => Some("Espressif IoT"),
        "D8:F1:5B" | "60:01:94" | "80:7D:3A" | "50:02:91" => Some("Tuya / Shelly IoT"),
        "00:1B:44" | "3C:D9:2B" | "94:57:A5" | "EC:B1:D7" | "10:1F:74" | "D4:C9:EF" | "04:0E:3C" => Some("HP"),
        "00:14:22" | "18:03:73" | "D4:BE:D9" | "F8:B1:56" | "54:BF:64" | "A4:BB:6D" => Some("Dell"),
        "54:EE:75" | "98:FA:9B" | "28:D2:44" | "48:2A:E3" | "8C:16:45" => Some("Lenovo"),
        "00:03:93" | "3C:15:C2" | "A4:83:E7" | "F0:18:98" | "AC:BC:32" | "DC:A9:04" | "88:66:5A" | "F4:5C:89" | "38:F9:D3" | "5C:96:56" => Some("Apple"),
        "00:E0:4C" | "00:13:3B" | "48:5B:39" | "1C:69:7A" => Some("Realtek"),
        "00:1B:21" | "A0:36:9F" | "E4:B3:18" | "8C:EC:4B" | "34:13:E8" | "98:AF:65" | "00:D8:61" => Some("Intel"),
        "44:19:B6" | "C0:56:E3" | "54:C4:15" | "BC:AD:28" | "28:57:BE" | "E0:CA:3C" => Some("Hikvision"),
        "14:A7:8B" | "3C:EF:8C" | "90:02:A9" | "A0:BD:1D" | "4C:11:BF" => Some("Dahua"),
        "EC:71:DB" | "9C:8E:CD" => Some("Reolink"),
        "00:1A:11" | "F4:F5:D8" | "54:60:09" | "A4:77:33" | "30:FD:38" | "D8:6C:63" => Some("Google"),
        "40:B4:CD" | "68:54:FD" | "FC:65:DE" | "74:C2:46" | "F0:F0:A4" => Some("Amazon"),
        "00:16:32" | "38:01:95" | "84:25:19" | "CC:07:AB" | "50:32:75" | "94:63:72" => Some("Samsung"),
        "00:1D:BA" | "D8:D4:3C" | "AC:9B:0A" => Some("Sony"),
        "00:1E:75" | "A8:23:FE" | "78:5D:C8" | "34:4D:F7" | "F4:14:BF" => Some("LG"),
        "00:80:77" | "30:05:5C" | "B4:22:00" | "F4:28:9D" => Some("Brother"),
        "00:1E:8F" | "18:0C:AC" | "F4:81:39" => Some("Canon"),
        "00:26:AB" | "64:EB:8C" | "38:9D:92" => Some("Epson"),
        "00:00:0C" | "00:1B:54" | "F4:CF:E2" => Some("Cisco"),
        "00:24:01" | "00:1F:33" | "78:32:1B" | "90:8D:78" | "D8:47:32" => Some("ZTE / ISP Router"),
        "00:E0:FC" | "48:46:FB" | "70:72:3C" | "88:28:B3" => Some("Huawei"),
        "C8:3A:35" | "00:90:4C" => Some("Tenda / Broadcom"),
        "00:17:88" | "EC:B5:FA" => Some("Philips Hue"),
        "04:CF:8C" | "64:09:80" | "78:11:DC" | "50:EC:50" | "54:48:E6" => Some("Xiaomi"),
        "00:0E:58" | "54:2A:1B" | "94:9F:3E" => Some("Sonos"),
        "B8:3E:59" | "AC:3A:7A" => Some("Roku"),
        "E0:D5:5E" | "B4:2E:99" | "D8:BB:C1" => Some("Gigabyte / MSI"),
        _ => None,
    }
}

pub async fn discover_ssdp_and_mdns() -> HashMap<String, (Option<String>, Option<String>)> {
    let mut map: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
        let ssdp_req = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        let _ = sock.send_to(ssdp_req, "239.255.255.250:1900").await;

        let deadline = tokio::time::Instant::now() + Duration::from_millis(320);
        let mut buf = [0u8; 1500];
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(100), sock.recv_from(&mut buf)).await {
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
    let (n, _) = tokio::time::timeout(Duration::from_millis(180), sock.recv_from(&mut buf))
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
    let name = String::from_utf8_lossy(&buf[57..72]).trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

pub fn ping_resolve_and_ttl(ip: &str) -> (Option<String>, Option<u8>) {
    let Ok(valid) = ip.parse::<IpAddr>() else {
        return (None, None);
    };
    let Ok(out) = silent_command("ping")
        .args(["-a", "-n", "1", "-w", "200", &valid.to_string()])
        .output()
    else {
        return (None, None);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut resolved = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Pinging ") {
            if let Some((host_part, _)) = rest.split_once(" [") {
                let h = host_part.trim().to_string();
                if !h.is_empty() && h != ip {
                    resolved = Some(h);
                }
            }
            break;
        }
    }
    let lower = text.to_ascii_lowercase();
    let ttl = lower.find("ttl=").and_then(|idx| {
        let num: String = lower[idx + 4..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        num.parse::<u8>().ok()
    });
    (resolved, ttl)
}

async fn probe_http_title_and_server(ip_str: &str, ports: &[PortInfo]) -> (Option<String>, Option<String>) {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return (None, None);
    };
    let http_port = ports
        .iter()
        .map(|p| p.port)
        .find(|p| matches!(p, 80 | 8080 | 8123 | 5000 | 3000 | 8000 | 8081));
    let Some(port) = http_port else {
        return (None, None);
    };
    let addr = SocketAddr::new(ip, port);
    let Ok(Ok(mut stream)) = tokio::time::timeout(Duration::from_millis(350), TcpStream::connect(addr)).await else {
        return (None, None);
    };
    let req = format!("GET / HTTP/1.0\r\nHost: {}\r\n\r\n", ip_str);
    if stream.write_all(req.as_bytes()).await.is_err() {
        return (None, None);
    }
    let mut buf = [0u8; 2048];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(400), stream.read(&mut buf)).await else {
        return (None, None);
    };
    if n == 0 {
        return (None, None);
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let mut server = None;
    for line in text.lines() {
        if line.to_ascii_lowercase().starts_with("server:") {
            let s = line[7..].trim().chars().take(48).collect::<String>();
            if !s.is_empty() {
                server = Some(s);
            }
        }
    }
    let lower = text.to_ascii_lowercase();
    let title = if let (Some(s), Some(e)) = (lower.find("<title>"), lower.find("</title>")) {
        if e > s + 7 {
            let t = text[s + 7..e].trim().chars().take(60).collect::<String>();
            if t.is_empty() { None } else { Some(t) }
        } else {
            None
        }
    } else {
        None
    };
    (title, server)
}

fn classify_by_keywords(text: &str) -> Option<DeviceType> {
    let l = text.to_ascii_lowercase();
    if l.contains("brw") || l.contains("brother") || l.contains("epson") || l.contains("laserjet") || l.contains("printer") || l.contains("canon") {
        Some(DeviceType::Printer)
    } else if l.contains("hikvision") || l.contains("dahua") || l.contains("reolink") || l.contains("ezviz") || l.contains("imou") || l.contains("ipcam") || l.contains("camera") || l.contains("nvr") {
        Some(DeviceType::Camera)
    } else if l.contains("home assistant") || l.contains("shelly") || l.contains("tasmota") || l.contains("esphome") || l.contains("tapo") || l.contains("tuya") || l.contains("hue") || l.contains("sonoff") || l.contains("p110") || l.contains("p100") || l.contains("p115") || l.contains("l530") || l.contains("l510") || l.contains("smartplug") || l.contains("zhimi") || l.contains("airpurifier") || l.contains("google-nest") || l.contains("nest-mini") || l.starts_with("esp_") {
        Some(DeviceType::SmartHome)
    } else if l.contains("synology") || l.contains("diskstation") || l.contains("qnap") || l.contains("truenas") {
        Some(DeviceType::NAS)
    } else if l.contains("fritz") || l.contains("openwrt") || l.contains("speedport") || l.contains("cosmote") || l.contains("unifi") || l.contains("mikrotik") || l.contains("router") || l.contains("halo-") || l.contains("deco") || l.contains("orbi") || l.contains("eero") || l.contains("telekom") {
        Some(DeviceType::Router)
    } else if l.contains("iphone") || l.contains("ipad") || l.contains("galaxy") || l.contains("pixel") || l.contains("xiaomi") || l.contains("oneplus") || l.contains("android") {
        Some(DeviceType::Phone)
    } else if l.contains("bravia") || l.contains("webos") || l.contains("tizen") || l.contains("roku") || l.contains("chromecast") || l.contains("smarttv") {
        Some(DeviceType::TV)
    } else if l.contains("desktop-") || l.contains("laptop-") || l.contains("macbook") || l.contains("imac") {
        Some(DeviceType::PC)
    } else {
        None
    }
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

    let mut vendor = mac.and_then(lookup_oui_vendor).map(|s| s.to_string());
    if vendor.is_none() {
        if let Some(m) = mac {
            if is_randomized_mac(m) {
                vendor = Some("Private Wi-Fi MAC".to_string());
                device_type = DeviceType::Phone;
                clues.push("Randomized Wi-Fi MAC".into());
                score += 15;
            }
        }
    }

    if let Some(v) = &vendor {
        if v != "Private Wi-Fi MAC" {
            clues.push(format!("OUI: {}", v));
            score += 20;
            match v.as_str() {
                "Ubiquiti" | "MikroTik" | "Cisco" | "TP-Link" | "Mercusys / TP-Link" | "Netgear" | "D-Link" | "ASUS" | "ZTE / ISP Router" | "Sercomm / Telekom" | "Huawei" => {
                    device_type = DeviceType::Router;
                }
                "Synology" | "QNAP" => {
                    device_type = DeviceType::NAS;
                    os_guess = Some(if v == "Synology" { "Synology DSM".into() } else { "QTS Linux".into() });
                }
                "Hikvision" | "Dahua" | "Reolink" => {
                    device_type = DeviceType::Camera;
                    os_guess = Some("Embedded Linux".into());
                }
                "Espressif IoT" | "Tuya / Shelly IoT" | "Philips Hue" => {
                    device_type = DeviceType::SmartHome;
                    os_guess = Some("Embedded IoT".into());
                }
                "Brother" | "Canon" | "Epson" => {
                    device_type = DeviceType::Printer;
                }
                "Apple" | "Xiaomi" => {
                    device_type = DeviceType::Phone;
                    os_guess = Some(if v == "Apple" { "iOS / macOS".into() } else { "Android / HyperOS".into() });
                }
                "Google" | "Amazon" | "Sonos" => {
                    device_type = DeviceType::SmartHome;
                }
                "LG" | "Sony" | "Roku" => {
                    device_type = DeviceType::TV;
                }
                "HP" | "Dell" | "Lenovo" | "Intel" | "Realtek" | "VMware" | "Microsoft Hyper-V" | "Gigabyte / MSI" => {
                    device_type = DeviceType::PC;
                }
                "Raspberry Pi" => {
                    device_type = DeviceType::Server;
                    os_guess = Some("Raspberry Pi OS".into());
                }
                _ => {}
            }
        }
    }

    if let Some((fname, srv)) = ssdp_hint {
        if let Some(f) = fname {
            friendly_name = Some(f.clone());
            clues.push(format!("SSDP: {}", f));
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
        if friendly_name.is_none() {
            friendly_name = Some("Gateway Router".to_string());
        }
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
        clues.push("Port 22 + HTTP(S)".into());
        score += 18;
    }

    if deep_probe {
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

        let ip_t = ip.to_string();
        if let Ok((resolved, ttl)) = tokio::task::spawn_blocking(move || ping_resolve_and_ttl(&ip_t)).await {
            if let Some(rname) = resolved {
                if hostname.is_none() {
                    hostname = Some(rname.clone());
                }
                if friendly_name.is_none() {
                    friendly_name = Some(rname.clone());
                }
                clues.push(format!("Name: {}", rname));
                score += 15;
                if let Some(dt) = classify_by_keywords(&rname) {
                    device_type = dt;
                }
            }
            if let Some(t) = ttl {
                clues.push(format!("TTL: {}", t));
                if os_guess.is_none() {
                    os_guess = Some(if t <= 64 {
                        "Linux / Mobile / IoT".into()
                    } else if t <= 128 {
                        "Windows".into()
                    } else {
                        "Network OS".into()
                    });
                }
                score += 8;
            }
        }

        let (http_title, http_server) = probe_http_title_and_server(ip, ports).await;
        if let Some(t) = http_title {
            if friendly_name.is_none() {
                friendly_name = Some(t.clone());
            }
            clues.push(format!("HTTP: {}", t));
            score += 12;
            if let Some(dt) = classify_by_keywords(&t) {
                device_type = dt;
            }
        }
        if let Some(s) = http_server {
            if model.is_none() {
                model = Some(s.clone());
            }
            clues.push(format!("Web: {}", s));
            if let Some(dt) = classify_by_keywords(&s) {
                device_type = dt;
            }
        }
    }

    if device_type == DeviceType::Unknown && !ports.is_empty() {
        device_type = DeviceType::Server;
    }
    if friendly_name.is_none() {
        if let Some(h) = &hostname {
            friendly_name = Some(h.clone());
        } else if let Some(v) = &vendor {
            if v != "Private Wi-Fi MAC" {
                friendly_name = Some(format!("{} {}", v, device_type.as_label()));
            }
        }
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
