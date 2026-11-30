//! Tipos trocados com a API de gerenciamento (espelham `vpn/backend/tkv_vpn_api/schemas.py`).

use serde::{Deserialize, Serialize};

pub type ServerId = i64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ServerInfo {
    pub id: ServerId,
    pub code: String,
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub probe_port: u16,
    pub public_key: Option<String>,
    pub online: bool,
    /// Carga combinada 0..1 (maior entre CPU, memória e uso da banda).
    pub load: f64,
    pub cpu: f64,
    pub mem: f64,
    pub capacity_mbps: u32,
    pub free_mbps: f64,
    pub peers: u32,
    /// Média móvel de disponibilidade 0..1.
    pub stability: f64,
    pub last_seen: Option<String>,
}

/// Configuração do túnel devolvida pela API. A chave privada não faz parte dela:
/// fica com o serviço local.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TunnelConfig {
    pub server_id: ServerId,
    pub server_public_key: String,
    /// `ip:porta` ou `[ipv6]:porta`.
    pub endpoint: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DeviceInfo {
    pub id: i64,
    pub name: String,
    pub public_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginToken {
    pub token: String,
    pub expires_at: String,
}
