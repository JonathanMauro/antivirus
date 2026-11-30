//! Protocolo entre o aplicativo (usuário comum) e o serviço `tkv-vpnsvc` (SYSTEM).
//!
//! Transporte: named pipe local, uma mensagem JSON por linha, uma resposta por
//! pedido. O serviço guarda a chave privada do dispositivo e nunca a devolve:
//! o aplicativo só recebe a chave pública.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::model::{ServerId, TunnelConfig};

pub const PIPE_NAME: &str = r"\\.\pipe\tkv-vpn";
/// Tamanho máximo de uma mensagem (protege o serviço de entradas abusivas).
pub const MAX_MESSAGE: usize = 64 * 1024;
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Protection {
    /// Bloqueia todo tráfego fora do túnel enquanto a VPN estiver ligada
    /// (inclusive durante reconexões e trocas de servidor).
    pub kill_switch: bool,
    /// Bloqueia consultas DNS que não sejam para os servidores DNS do túnel.
    pub block_dns_leak: bool,
    /// Bloqueia IPv6 fora do túnel.
    pub block_ipv6_leak: bool,
    /// Com o Kill Switch ligado, ainda permite a rede local (impressoras, NAS...).
    pub allow_lan: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

/// Destino liberado mesmo com o Kill Switch ativo: a infraestrutura da VPN
/// (API e portas de latência/WireGuard dos servidores), necessária para
/// reconectar ou trocar de servidor sem desligar a proteção.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowedRemote {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ConnectRequest {
    pub tunnel: TunnelConfig,
    pub protection: Protection,
    pub infrastructure: Vec<AllowedRemote>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// Devolve a chave pública do dispositivo (gerada no primeiro uso).
    PublicKey,
    Connect(ConnectRequest),
    /// Derruba o túnel e remove o Kill Switch.
    Disconnect,
    /// Derruba só o túnel, mantendo o Kill Switch (troca de servidor/reconexão).
    Suspend,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TunnelStatus {
    pub server_id: ServerId,
    pub endpoint: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Segundos desde o último handshake; `None` se ainda não houve.
    pub last_handshake_secs: Option<u64>,
    pub up_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ServiceStatus {
    pub protocol: u32,
    pub version: String,
    pub tunnel: Option<TunnelStatus>,
    /// Filtros de bloqueio ativos agora (Kill Switch e/ou vazamentos).
    pub firewall_active: bool,
    pub protection: Protection,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Status(ServiceStatus),
    PublicKey { key: String },
    Error { message: String },
}

pub fn encode<T: Serialize>(msg: &T) -> Vec<u8> {
    let mut v = serde_json::to_vec(msg).expect("mensagem serializável");
    v.push(b'\n');
    v
}

#[cfg(windows)]
pub mod client {
    //! Cliente do named pipe, usado pelo aplicativo.

    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;

    use super::*;
    use crate::error::{Result, VpnError};

    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    pub async fn call(req: &Request) -> Result<Response> {
        let mut tries = 0;
        let pipe = loop {
            match ClientOptions::new().open(PIPE_NAME) {
                Ok(p) => break p,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                    return Err(VpnError::ServiceUnavailable);
                }
                Err(e) => return Err(VpnError::Service(e.to_string())),
            }
        };
        let (read, mut write) = tokio::io::split(pipe);
        write.write_all(&encode(req)).await.map_err(|e| VpnError::Service(e.to_string()))?;
        let mut line = String::new();
        let mut reader = BufReader::new(read).take(MAX_MESSAGE as u64);
        let fut = reader.read_line(&mut line);
        tokio::time::timeout(Duration::from_secs(30), fut)
            .await
            .map_err(|_| VpnError::Service("o serviço não respondeu".into()))?
            .map_err(|e| VpnError::Service(e.to_string()))?;
        let resp: Response = serde_json::from_str(line.trim()).map_err(|e| VpnError::Service(e.to_string()))?;
        if let Response::Error { message } = resp {
            return Err(VpnError::Service(message));
        }
        Ok(resp)
    }

    use tokio::io::AsyncReadExt as _;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format() {
        let json = String::from_utf8(encode(&Request::Status)).unwrap();
        assert_eq!(json, "{\"cmd\":\"status\"}\n");
        let back: Request = serde_json::from_str(json.trim()).unwrap();
        assert_eq!(back, Request::Status);
    }

    #[test]
    fn response_roundtrip() {
        let r = Response::PublicKey { key: "abc".into() };
        let json = String::from_utf8(encode(&r)).unwrap();
        assert_eq!(json.trim(), r#"{"type":"public_key","key":"abc"}"#);
        assert_eq!(serde_json::from_str::<Response>(json.trim()).unwrap(), r);
    }
}
