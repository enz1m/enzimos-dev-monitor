use crate::engines::EngineReport;
use crate::monitor::Port;
use crate::sockets::Protocol;
use serde::Serialize;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContainerRef {
    pub engine: String,
    pub socket: String,
    pub id: String,
    pub name: String,
}

pub fn exposure(address: &IpAddr) -> &'static str {
    if address.is_loopback() {
        "loopback"
    } else if address.is_unspecified() {
        "all"
    } else {
        "address"
    }
}

pub fn url(protocol: Protocol, address: &IpAddr, port: u16) -> Option<String> {
    if protocol != Protocol::Tcp {
        return None;
    }
    let address = match address {
        IpAddr::V4(ip) if ip.is_unspecified() => "127.0.0.1".to_owned(),
        IpAddr::V6(ip) if ip.is_unspecified() => "[::1]".to_owned(),
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    Some(format!("http://{address}:{port}"))
}

pub fn merge(ports: &mut Vec<Port>, reports: &[EngineReport], udp: bool) {
    for report in reports.iter().filter(|r| !r.stale) {
        for container in report.containers.iter().filter(|c| c.holds_ports() && c.detail_error.is_none()) {
            for binding in &container.ports {
                let protocol = match binding.protocol.as_str() {
                    "tcp" => Protocol::Tcp,
                    "udp" if udp => Protocol::Udp,
                    _ => continue,
                };
                let Ok(address) = binding.host_address.parse::<IpAddr>() else { continue };
                let reference = ContainerRef {
                    engine: report.endpoint.engine.clone(),
                    socket: report.endpoint.socket.to_string_lossy().into_owned(),
                    id: container.id.clone(),
                    name: container.name.clone(),
                };
                let existing = ports.iter_mut().find(|p| {
                    p.protocol == protocol.name() && p.address == address.to_string() && p.port == binding.host_port
                });
                if let Some(port) = existing {
                    if !port.published_by.contains(&reference) {
                        port.published_by.push(reference);
                    }
                    if port.source == "published" {
                        port.container = (port.published_by.len() == 1).then(|| port.published_by[0].clone());
                    }
                } else {
                    // Engine-forwarded ports may have no host listening socket (kernel forwarding).
                    ports.push(Port {
                        protocol: protocol.name(),
                        address: address.to_string(),
                        port: binding.host_port,
                        exposure: exposure(&address),
                        uid: None,
                        own: false,
                        pid: None,
                        start_time: None,
                        source: "published",
                        container: Some(reference.clone()),
                        published_by: vec![reference],
                        url: url(protocol, &address, binding.host_port),
                    });
                }
            }
        }
    }
    ports.sort_by(|a, b| (a.port, a.protocol, &a.address).cmp(&(b.port, b.protocol, &b.address)));
}
