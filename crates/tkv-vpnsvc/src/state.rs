//! Estado do serviço: chave, túnel e firewall. Todas as operações são
//! síncronas e serializadas por um Mutex (chamadas ao driver e ao WFP bloqueiam).

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

use tkv_vpn::ipc::{ConnectRequest, Protection, Request, Response, ServiceStatus, PROTOCOL_VERSION};

use crate::firewall::{self, Firewall, FirewallConfig};
use crate::keys::DeviceKey;
use crate::tunnel::Tunnel;

/// Limites para entradas vindas do aplicativo.
const MAX_INFRA: usize = 512;
const MAX_LIST: usize = 16;

pub struct State {
    data_dir: PathBuf,
    dll: PathBuf,
    key: Option<DeviceKey>,
    tunnel: Option<Tunnel>,
    firewall: Option<Firewall>,
    protection: Protection,
}

impl State {
    pub fn new(data_dir: PathBuf, dll: PathBuf) -> Self {
        Self { data_dir, dll, key: None, tunnel: None, firewall: None, protection: Protection::default() }
    }

    fn key(&mut self) -> io::Result<&DeviceKey> {
        if self.key.is_none() {
            self.key = Some(DeviceKey::load_or_create(&self.data_dir)?);
        }
        Ok(self.key.as_ref().unwrap())
    }

    fn tunnel(&mut self) -> io::Result<&mut Tunnel> {
        if self.tunnel.is_none() {
            self.tunnel = Some(Tunnel::load(&self.dll)?);
        }
        Ok(self.tunnel.as_mut().unwrap())
    }

    pub fn handle(&mut self, req: Request) -> Response {
        let result = match req {
            Request::Status => Ok(Response::Status(self.status())),
            Request::PublicKey => self.key().map(|k| Response::PublicKey { key: k.public_base64() }),
            Request::Connect(c) => self.connect(c).map(|_| Response::Ok),
            Request::Suspend => self.suspend().map(|_| Response::Ok),
            Request::Disconnect => self.disconnect().map(|_| Response::Ok),
        };
        result.unwrap_or_else(|e| {
            log::warn!("pedido falhou: {e}");
            Response::Error { message: e.to_string() }
        })
    }

    fn status(&self) -> ServiceStatus {
        ServiceStatus {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
            tunnel: self.tunnel.as_ref().and_then(|t| t.status()),
            firewall_active: self.firewall.as_ref().is_some_and(|f| f.active()),
            protection: self.protection,
        }
    }

    fn validate(req: &ConnectRequest) -> io::Result<()> {
        let t = &req.tunnel;
        let bad = |m: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, m.to_string()));
        if req.infrastructure.len() > MAX_INFRA {
            return bad("lista de infraestrutura grande demais");
        }
        if t.addresses.is_empty() || t.addresses.len() > MAX_LIST || t.dns.len() > MAX_LIST || t.allowed_ips.len() > MAX_LIST {
            return bad("configuração de túnel inválida");
        }
        Ok(())
    }

    fn connect(&mut self, req: ConnectRequest) -> io::Result<()> {
        Self::validate(&req)?;
        self.key()?;
        let luid = self.tunnel()?.luid()?;
        let dns: Vec<IpAddr> = req.tunnel.dns.iter().filter_map(|s| s.parse().ok()).collect();
        let fw_cfg = FirewallConfig {
            tunnel_luid: luid,
            protection: req.protection,
            dns,
            infrastructure: req.infrastructure.clone(),
        };

        // Filtros antes do túnel: não existe janela em que o tráfego escape.
        if fw_cfg.needs_filters() {
            if self.firewall.is_none() {
                self.firewall = Some(Firewall::open()?);
            }
            self.firewall.as_mut().unwrap().apply(&firewall::plan(&fw_cfg))?;
        } else if let Some(mut fw) = self.firewall.take() {
            fw.clear()?;
        }
        self.protection = req.protection;

        let key = self.key.take().expect("chave carregada acima");
        let result = self.tunnel()?.down().and_then(|_| self.tunnel.as_mut().unwrap().up(&req.tunnel, &key));
        self.key = Some(key);
        match result {
            Ok(()) => {
                log::info!("túnel ativo (servidor {})", req.tunnel.server_id);
                Ok(())
            }
            Err(e) => {
                // O Kill Switch, se ligado, continua bloqueando.
                let _ = self.tunnel.as_mut().map(|t| t.down());
                Err(e)
            }
        }
    }

    fn suspend(&mut self) -> io::Result<()> {
        if let Some(t) = self.tunnel.as_mut() {
            t.down()?;
        }
        log::info!("túnel suspenso (proteções mantidas)");
        Ok(())
    }

    pub fn disconnect(&mut self) -> io::Result<()> {
        let tunnel_res = self.tunnel.as_mut().map_or(Ok(()), |t| t.down());
        // Remover o firewall mesmo que derrubar o túnel falhe.
        if let Some(mut fw) = self.firewall.take() {
            fw.clear()?;
        }
        self.protection = Protection::default();
        log::info!("desconectado");
        tunnel_res
    }

    /// Ao parar o serviço: desconecta e remove o adaptador.
    pub fn shutdown(&mut self) {
        let _ = self.disconnect();
        if let Some(t) = self.tunnel.as_mut() {
            t.close();
        }
        self.tunnel = None;
    }
}
