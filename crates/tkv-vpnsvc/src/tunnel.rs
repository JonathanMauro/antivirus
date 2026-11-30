//! Adaptador WireGuard NT: criação, configuração, rotas, DNS e estatísticas.
//!
//! Um único adaptador ("TKV") é criado na primeira conexão e reutilizado:
//! o identificador (LUID) fica estável, e os filtros do Kill Switch que
//! apontam para ele continuam válidos durante trocas de servidor.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Instant, SystemTime};

use ipnet::IpNet;
use tkv_vpn::ipc::TunnelStatus;
use tkv_vpn::model::TunnelConfig;
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use wireguard_nt::{Adapter, SetInterface, SetPeer, Wireguard};

use crate::keys::{decode_key, DeviceKey};
use crate::winsec::{wide, win32_result};

const ADAPTER_NAME: &str = "TKV";
const POOL_NAME: &str = "TKV";
/// GUID fixo: o Windows reconhece o mesmo adaptador entre execuções
/// (evita acumular "Rede 2", "Rede 3"... no perfil de redes).
const ADAPTER_GUID: u128 = 0x2d4f_8c61_3a7e_4b19_9f05_c3e1_7b2a_6d80;

pub struct Active {
    pub config: TunnelConfig,
    pub endpoint: SocketAddr,
    pub since: Instant,
}

pub struct Tunnel {
    wireguard: Wireguard,
    adapter: Option<Adapter>,
    active: Option<Active>,
}

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Rotas efetivas: `0.0.0.0/0` vira `0.0.0.0/1` + `128.0.0.0/1` (e o mesmo no
/// IPv6). Rotas mais específicas vencem a rota padrão da rede física sem
/// precisar apagá-la, e a original volta a valer quando o túnel cai.
pub fn split_default_routes(nets: &[IpNet]) -> Vec<IpNet> {
    let mut out = Vec::new();
    for n in nets {
        if n.prefix_len() == 0 {
            match n {
                IpNet::V4(_) => {
                    out.push("0.0.0.0/1".parse().unwrap());
                    out.push("128.0.0.0/1".parse().unwrap());
                }
                IpNet::V6(_) => {
                    out.push("::/1".parse().unwrap());
                    out.push("8000::/1".parse().unwrap());
                }
            }
        } else {
            out.push(*n);
        }
    }
    out
}

fn parse_nets(list: &[String], what: &str) -> io::Result<Vec<IpNet>> {
    list.iter()
        .map(|s| s.parse::<IpNet>().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("{what} inválido: {s}"))))
        .collect()
}

pub fn parse_endpoint(s: &str) -> io::Result<SocketAddr> {
    s.parse::<SocketAddr>().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("endpoint precisa ser IP:porta, recebido {s}"))
    })
}

impl Tunnel {
    /// Carrega `wireguard.dll` da pasta do executável (caminho absoluto, para
    /// não carregar uma DLL plantada em outro lugar).
    pub fn load(dll: &Path) -> io::Result<Self> {
        let wireguard = unsafe { wireguard_nt::load_from_path(dll) }
            .map_err(|e| io_err(format!("não foi possível carregar {}: {e}", dll.display())))?;
        Ok(Self { wireguard, adapter: None, active: None })
    }

    fn adapter(&mut self) -> io::Result<&Adapter> {
        if self.adapter.is_none() {
            let adapter = match Adapter::open(&self.wireguard, ADAPTER_NAME) {
                Ok(a) => a,
                Err(_) => Adapter::create(&self.wireguard, POOL_NAME, ADAPTER_NAME, Some(ADAPTER_GUID))
                    .map_err(|e| io_err(format!("falha ao criar o adaptador WireGuard: {e}")))?,
            };
            self.adapter = Some(adapter);
        }
        Ok(self.adapter.as_ref().unwrap())
    }

    pub fn luid(&mut self) -> io::Result<u64> {
        Ok(self.adapter()?.get_luid())
    }

    pub fn up(&mut self, cfg: &TunnelConfig, key: &DeviceKey) -> io::Result<()> {
        let endpoint = parse_endpoint(&cfg.endpoint)?;
        let peer_key = decode_key(&cfg.server_public_key)?;
        let allowed = parse_nets(&cfg.allowed_ips, "allowed_ips")?;
        let addresses = parse_nets(&cfg.addresses, "endereço")?;
        let dns: Vec<IpAddr> = cfg
            .dns
            .iter()
            .map(|s| s.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("DNS inválido: {s}"))))
            .collect::<io::Result<_>>()?;

        let peer = SetPeer {
            public_key: Some(peer_key),
            preshared_key: None,
            keep_alive: Some(cfg.persistent_keepalive).filter(|k| *k > 0),
            endpoint,
            allowed_ips: allowed.clone(),
        };
        let iface = SetInterface {
            listen_port: None,
            public_key: Some(key.public_bytes()),
            private_key: Some(key.private_bytes()),
            peers: vec![peer.clone()],
        };
        // Só para criar rotas: mesma configuração, com as rotas divididas.
        let routing = SetInterface {
            listen_port: None,
            public_key: None,
            private_key: None,
            peers: vec![SetPeer { allowed_ips: split_default_routes(&allowed), ..peer }],
        };

        let adapter = self.adapter()?;
        adapter.set_config(&iface).map_err(|e| io_err(format!("configuração do WireGuard: {e}")))?;
        adapter
            .set_default_route(&addresses, &routing)
            .map_err(|e| io_err(format!("endereços/rotas do túnel: {e}")))?;
        let luid = adapter.get_luid();
        set_dns(luid, &dns)?;
        self.adapter()?.up().map_err(|e| io_err(format!("ativar adaptador: {e}")))?;

        self.active = Some(Active { config: cfg.clone(), endpoint, since: Instant::now() });
        Ok(())
    }

    /// Derruba o túnel (o adaptador continua existindo, sem peers e desligado).
    pub fn down(&mut self) -> io::Result<()> {
        self.active = None;
        if let Some(adapter) = &self.adapter {
            adapter.down().map_err(|e| io_err(format!("desativar adaptador: {e}")))?;
            let empty = SetInterface { listen_port: None, public_key: None, private_key: None, peers: vec![] };
            adapter.set_config(&empty).map_err(|e| io_err(format!("limpar peers: {e}")))?;
        }
        Ok(())
    }

    /// Remove o adaptador do sistema (ao parar o serviço).
    pub fn close(&mut self) {
        let _ = self.down();
        self.adapter = None;
    }

    pub fn status(&self) -> Option<TunnelStatus> {
        let active = self.active.as_ref()?;
        let adapter = self.adapter.as_ref()?;
        let cfg = adapter.get_config();
        let peer = cfg.peers.first();
        let now = SystemTime::now();
        Some(TunnelStatus {
            server_id: active.config.server_id,
            endpoint: active.endpoint.to_string(),
            rx_bytes: peer.map_or(0, |p| p.rx_bytes),
            tx_bytes: peer.map_or(0, |p| p.tx_bytes),
            last_handshake_secs: peer
                .and_then(|p| p.last_handshake)
                .map(|t| now.duration_since(t).map(|d| d.as_secs()).unwrap_or(0)),
            up_secs: active.since.elapsed().as_secs(),
        })
    }
}

/// Define os servidores DNS do adaptador (IPv4 e IPv6 separadamente).
fn set_dns(luid: u64, dns: &[IpAddr]) -> io::Result<()> {
    let mut guid: GUID = unsafe { std::mem::zeroed() };
    let luid_lh: NET_LUID_LH = unsafe { std::mem::transmute::<u64, NET_LUID_LH>(luid) };
    win32_result(unsafe { ConvertInterfaceLuidToGuid(&luid_lh, &mut guid) } as u32, "ConvertInterfaceLuidToGuid")?;

    for v6 in [false, true] {
        let list: Vec<String> = dns.iter().filter(|ip| ip.is_ipv6() == v6).map(|ip| ip.to_string()).collect();
        let servers = wide(list.join(","));
        let mut settings: DNS_INTERFACE_SETTINGS = unsafe { std::mem::zeroed() };
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = DNS_SETTING_NAMESERVER as u64 | if v6 { DNS_SETTING_IPV6 as u64 } else { 0 };
        settings.NameServer = servers.as_ptr() as *mut u16;
        win32_result(unsafe { SetInterfaceDnsSettings(guid, &settings) }, "SetInterfaceDnsSettings")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_routes_are_split_in_halves() {
        let nets: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap(), "10.0.0.0/8".parse().unwrap()];
        let out: Vec<String> = split_default_routes(&nets).iter().map(|n| n.to_string()).collect();
        assert_eq!(out, ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "10.0.0.0/8"]);
    }

    #[test]
    fn endpoint_must_be_ip() {
        assert!(parse_endpoint("203.0.113.1:51820").is_ok());
        assert!(parse_endpoint("[2001:db8::1]:51820").is_ok());
        assert!(parse_endpoint("vpn.exemplo.com:51820").is_err());
    }
}
