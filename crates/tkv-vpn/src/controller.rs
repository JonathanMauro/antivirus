//! Máquina de estados da conexão VPN.
//!
//! Fluxo do modo automático:
//!  1. busca a lista de servidores na API;
//!  2. mede a latência de cada um;
//!  3. descarta offline e os que não atendem aos requisitos;
//!  4. pontua e ordena os candidatos;
//!  5. conecta ao melhor e verifica o túnel (handshake + IP de saída);
//!  6. monitora; em falha tenta outro candidato, com espera crescente.
//!
//! No modo manual conecta só ao servidor escolhido; a reconexão automática
//! insiste no mesmo servidor.
//!
//! O controlador não conhece HTTP nem o serviço do Windows: recebe essas peças
//! pelos traits [`Backend`], [`Driver`] e [`Prober`], o que permite testá-lo.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VpnError};
use crate::ipc::{AllowedRemote, ConnectRequest, Proto, Protection, ServiceStatus};
use crate::model::{ServerId, ServerInfo, TunnelConfig};
use crate::scoring::{
    self, best_candidate, rank, retry_delay, should_switch, FailureTracker, Requirements, Scored, SwitchPolicy,
    Weights,
};

/// Sem handshake por mais que isso, o túnel é considerado caído
/// (com keepalive de 25 s, o WireGuard renova o handshake a cada ~2 min).
pub const HANDSHAKE_TIMEOUT_SECS: u64 = 180;
/// Tempo máximo para o primeiro handshake após conectar.
pub const FIRST_HANDSHAKE_WAIT: Duration = Duration::from_secs(10);
/// Intervalo de reavaliação dos servidores no modo automático.
pub const REEVALUATE_EVERY: Duration = Duration::from_secs(5 * 60);
/// Candidatos tentados por rodada de conexão automática.
pub const MAX_CANDIDATES_PER_ROUND: usize = 3;

// ------------------------------------------------------------------ dependências

pub trait Backend: Send + Sync {
    fn servers(&self) -> impl Future<Output = Result<Vec<ServerInfo>>> + Send;
    fn tunnel(&self, server: ServerId) -> impl Future<Output = Result<TunnelConfig>> + Send;
    /// IP visto pela API (com o túnel ativo, é o IP de saída da VPN).
    fn exit_ip(&self) -> impl Future<Output = Result<String>> + Send;
    /// Endereço da própria API, liberado no Kill Switch.
    fn api_remote(&self) -> Option<AllowedRemote>;
}

pub trait Driver: Send + Sync {
    fn connect(&self, req: ConnectRequest) -> impl Future<Output = Result<()>> + Send;
    fn suspend(&self) -> impl Future<Output = Result<()>> + Send;
    fn disconnect(&self) -> impl Future<Output = Result<()>> + Send;
    fn status(&self) -> impl Future<Output = Result<ServiceStatus>> + Send;
}

pub trait Prober: Send + Sync {
    fn measure(&self, servers: &[ServerInfo]) -> impl Future<Output = HashMap<ServerId, Option<f64>>> + Send;
}

// ------------------------------------------------------------------ configuração e estado

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Automatic,
    Manual,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ControllerSettings {
    pub mode: Mode,
    /// Servidor escolhido no modo manual.
    pub manual_server: Option<ServerId>,
    /// Reconecta sozinho quando o túnel cai.
    pub auto_reconnect: bool,
    /// Modo automático: em falha, tenta outro servidor (senão insiste no mesmo).
    pub failover: bool,
    /// Modo automático: troca para um servidor bem melhor (respeitando a política).
    pub auto_switch: bool,
    pub protection: Protection,
    pub weights: Weights,
    pub requirements: Requirements,
    pub policy: SwitchPolicy,
}

impl Default for ControllerSettings {
    fn default() -> Self {
        Self {
            mode: Mode::Automatic,
            manual_server: None,
            auto_reconnect: true,
            failover: true,
            auto_switch: false,
            protection: Protection { kill_switch: false, block_dns_leak: true, block_ipv6_leak: true, allow_lan: false },
            weights: Weights::default(),
            requirements: Requirements::default(),
            policy: SwitchPolicy::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    /// Túnel caiu; nova tentativa agendada. O Kill Switch continua ativo.
    Reconnecting,
    /// Falhou e não vai tentar de novo sozinho. O Kill Switch continua ativo
    /// até o usuário desconectar.
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SwitchNotice {
    pub from: Option<String>,
    pub to: String,
    pub reason: String,
    pub at_unix: u64,
}

/// Fotografia do estado, lida pela interface sem esperar operações em curso.
#[derive(Clone, Debug, Serialize, Default, PartialEq)]
pub struct Snapshot {
    pub phase: Phase,
    pub mode: Mode,
    pub server: Option<ServerInfo>,
    pub connected_since_unix: Option<u64>,
    pub public_ip: Option<String>,
    pub exit_ip: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Bits por segundo (média desde a última leitura).
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub last_handshake_secs: Option<u64>,
    pub firewall_active: bool,
    pub reconnect_attempt: u32,
    pub last_error: Option<String>,
    pub last_switch: Option<SwitchNotice>,
    /// Última pontuação calculada (modo automático), para exibir na lista.
    pub ranking: Vec<Scored>,
    pub latencies: HashMap<ServerId, Option<f64>>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Phase(Phase),
    Switched(SwitchNotice),
    Error(String),
}

pub type EventSink = Arc<dyn Fn(Event) + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Auto,
    Server(ServerId),
}

/// Relógio do tokio (avança junto com `tokio::time::advance` nos testes).
fn clock() -> Instant {
    tokio::time::Instant::now().into_std()
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn label(s: &ServerInfo) -> String {
    format!("{} — {}, {}", s.code, s.city, s.country)
}

/// Destinos que precisam continuar acessíveis com o Kill Switch ligado.
pub fn infrastructure(servers: &[ServerInfo], api: Option<AllowedRemote>) -> Vec<AllowedRemote> {
    let mut out: Vec<AllowedRemote> = api.into_iter().collect();
    for s in servers {
        if let Ok(ip) = s.endpoint_host.parse::<IpAddr>() {
            out.push(AllowedRemote { ip, port: s.endpoint_port, proto: Proto::Udp });
            out.push(AllowedRemote { ip, port: s.probe_port, proto: Proto::Tcp });
        }
    }
    out.sort_by_key(|r| (r.ip, r.port, r.proto as u8));
    out.dedup();
    out
}

// ------------------------------------------------------------------ controlador

pub struct Controller<B, D, P> {
    backend: B,
    driver: D,
    prober: P,
    pub settings: ControllerSettings,
    shared: Arc<Mutex<Snapshot>>,
    events: EventSink,

    servers: Vec<ServerInfo>,
    current: Option<ServerInfo>,
    target: Option<Target>,
    connected_at: Option<Instant>,
    last_switch_at: Option<Instant>,
    last_eval_at: Option<Instant>,
    failures: FailureTracker,
    next_attempt_at: Option<Instant>,
    attempt: u32,
    prev_counters: Option<(Instant, u64, u64)>,
}

impl<B: Backend, D: Driver, P: Prober> Controller<B, D, P> {
    pub fn new(backend: B, driver: D, prober: P, settings: ControllerSettings, events: EventSink) -> Self {
        let snapshot = Snapshot { mode: settings.mode, ..Default::default() };
        Self {
            backend,
            driver,
            prober,
            settings,
            shared: Arc::new(Mutex::new(snapshot)),
            events,
            servers: Vec::new(),
            current: None,
            target: None,
            connected_at: None,
            last_switch_at: None,
            last_eval_at: None,
            failures: FailureTracker::default(),
            next_attempt_at: None,
            attempt: 0,
            prev_counters: None,
        }
    }

    pub fn shared(&self) -> Arc<Mutex<Snapshot>> {
        self.shared.clone()
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn phase(&self) -> Phase {
        self.shared.lock().map(|s| s.phase).unwrap_or_default()
    }

    fn update(&self, f: impl FnOnce(&mut Snapshot)) {
        if let Ok(mut s) = self.shared.lock() {
            f(&mut s);
        }
    }

    fn set_phase(&self, phase: Phase) {
        let changed = {
            let mut s = match self.shared.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            let changed = s.phase != phase;
            s.phase = phase;
            changed
        };
        if changed {
            (self.events)(Event::Phase(phase));
        }
    }

    fn report_error(&self, e: &VpnError) {
        let msg = e.to_string();
        self.update(|s| s.last_error = Some(msg.clone()));
        (self.events)(Event::Error(msg));
    }

    /// Atualiza a lista de servidores e (opcionalmente) as latências.
    pub async fn refresh(&mut self, measure: bool) -> Result<Vec<ServerInfo>> {
        let servers = self.backend.servers().await?;
        let latencies = if measure {
            Some(self.prober.measure(&servers).await)
        } else {
            None
        };
        let ranking = {
            let cached = latencies
                .clone()
                .unwrap_or_else(|| self.shared.lock().map(|s| s.latencies.clone()).unwrap_or_default());
            rank(
                &servers,
                &cached,
                &self.settings.weights,
                &self.settings.requirements,
                &self.failures,
                clock(),
            )
        };
        self.servers = servers.clone();
        self.update(|s| {
            if let Some(l) = latencies {
                s.latencies = l;
            }
            s.ranking = ranking;
        });
        Ok(servers)
    }

    /// Mede o IP público (sem túnel). Ignora falhas.
    pub async fn refresh_public_ip(&mut self) {
        if self.current.is_none() {
            if let Ok(ip) = self.backend.exit_ip().await {
                self.update(|s| s.public_ip = Some(ip));
            }
        }
    }

    pub async fn connect(&mut self, target: Target) -> Result<()> {
        self.target = Some(target);
        self.attempt = 0;
        self.next_attempt_at = None;
        self.update(|s| {
            s.last_error = None;
            s.reconnect_attempt = 0;
            s.mode = match target {
                Target::Auto => Mode::Automatic,
                Target::Server(_) => Mode::Manual,
            };
        });
        if self.current.is_none() {
            self.refresh_public_ip().await;
        }
        self.set_phase(Phase::Connecting);
        let result = self.establish(target, None).await;
        match &result {
            Ok(()) => {}
            Err(e) => {
                self.report_error(e);
                // Conexão inicial: não fica tentando sozinho. Se o Kill Switch
                // estiver ativo, ele permanece até o usuário desconectar.
                let fw = self.driver.status().await.map(|s| s.firewall_active).unwrap_or(false);
                if fw {
                    self.set_phase(Phase::Failed);
                } else {
                    self.target = None;
                    self.set_phase(Phase::Disconnected);
                }
            }
        }
        result
    }

    pub async fn disconnect(&mut self) -> Result<()> {
        self.target = None;
        self.next_attempt_at = None;
        let res = self.driver.disconnect().await;
        self.current = None;
        self.connected_at = None;
        self.prev_counters = None;
        self.update(|s| {
            s.server = None;
            s.connected_since_unix = None;
            s.exit_ip = None;
            s.rx_bps = 0.0;
            s.tx_bps = 0.0;
            s.rx_bytes = 0;
            s.tx_bytes = 0;
            s.last_handshake_secs = None;
            s.firewall_active = false;
            s.reconnect_attempt = 0;
        });
        self.set_phase(Phase::Disconnected);
        self.refresh_public_ip().await;
        res
    }

    /// Escolhe e conecta. `previous` é o servidor anterior, para o aviso de troca.
    async fn establish(&mut self, target: Target, previous: Option<ServerInfo>) -> Result<()> {
        let servers = self.refresh(matches!(target, Target::Auto)).await?;
        let candidates: Vec<ServerInfo> = match target {
            Target::Server(id) => {
                let s = servers
                    .iter()
                    .find(|s| s.id == id)
                    .cloned()
                    .ok_or_else(|| VpnError::ServerUnavailable("servidor não encontrado".into()))?;
                scoring::availability(&s).map_err(|why| VpnError::ServerUnavailable(why.describe().into()))?;
                vec![s]
            }
            Target::Auto => {
                let ranking = self.shared.lock().map(|s| s.ranking.clone()).unwrap_or_default();
                let mut picked = Vec::new();
                let mut exclude = Vec::new();
                while picked.len() < MAX_CANDIDATES_PER_ROUND {
                    let Some(best) = best_candidate(&ranking, &exclude) else { break };
                    exclude.push(best.id);
                    if let Some(s) = servers.iter().find(|s| s.id == best.id) {
                        picked.push(s.clone());
                    }
                }
                if picked.is_empty() {
                    return Err(VpnError::NoServer);
                }
                picked
            }
        };

        let infra = infrastructure(&servers, self.backend.api_remote());
        let mut last_err = VpnError::NoServer;
        for server in candidates {
            match self.connect_to(&server, &infra).await {
                Ok(()) => {
                    self.failures.clear(server.id);
                    let switched = previous.as_ref().is_some_and(|p| p.id != server.id);
                    if switched {
                        let notice = SwitchNotice {
                            from: previous.as_ref().map(label),
                            to: label(&server),
                            reason: "falha no servidor anterior".into(),
                            at_unix: unix_now(),
                        };
                        self.update(|s| s.last_switch = Some(notice.clone()));
                        (self.events)(Event::Switched(notice));
                    }
                    return Ok(());
                }
                Err(e) => {
                    self.failures.record(server.id, clock());
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    async fn connect_to(&mut self, server: &ServerInfo, infra: &[AllowedRemote]) -> Result<()> {
        let tunnel = self.backend.tunnel(server.id).await?;
        let req = ConnectRequest {
            tunnel,
            protection: self.settings.protection,
            infrastructure: infra.to_vec(),
        };
        self.driver.connect(req).await?;

        // Verificação 1: o servidor respondeu ao handshake.
        let deadline = clock() + FIRST_HANDSHAKE_WAIT;
        loop {
            let st = self.driver.status().await?;
            if st.tunnel.as_ref().is_some_and(|t| t.last_handshake_secs.is_some()) {
                break;
            }
            if clock() >= deadline {
                let _ = self.driver.suspend().await;
                return Err(VpnError::TunnelCheck(format!("{} não completou o handshake", server.code)));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        // Verificação 2: o tráfego sai pelo túnel (a API vê outro IP).
        let exit_ip = match self.backend.exit_ip().await {
            Ok(ip) => ip,
            Err(e) => {
                let _ = self.driver.suspend().await;
                return Err(VpnError::TunnelCheck(format!("sem tráfego pelo túnel: {e}")));
            }
        };

        let now = clock();
        self.current = Some(server.clone());
        self.connected_at = Some(now);
        self.last_eval_at = Some(now);
        self.prev_counters = None;
        self.attempt = 0;
        self.next_attempt_at = None;
        let since = unix_now();
        self.update(|s| {
            s.server = Some(server.clone());
            s.connected_since_unix = Some(since);
            s.exit_ip = Some(exit_ip);
            s.last_error = None;
            s.reconnect_attempt = 0;
        });
        self.set_phase(Phase::Connected);
        Ok(())
    }

    /// Chamado periodicamente (a cada poucos segundos) pela aplicação.
    pub async fn tick(&mut self) {
        match self.phase() {
            Phase::Connected => self.monitor().await,
            Phase::Reconnecting => {
                if self.next_attempt_at.is_some_and(|t| clock() >= t) {
                    self.reconnect().await;
                }
            }
            Phase::Disconnected | Phase::Failed | Phase::Connecting => {
                if let Ok(st) = self.driver.status().await {
                    self.update(|s| s.firewall_active = st.firewall_active);
                }
            }
        }
    }

    async fn monitor(&mut self) {
        let status = match self.driver.status().await {
            Ok(s) => s,
            Err(e) => {
                self.on_failure(e).await;
                return;
            }
        };
        let now = clock();
        let Some(t) = status.tunnel.clone() else {
            self.on_failure(VpnError::TunnelCheck("o túnel foi encerrado".into())).await;
            return;
        };
        let (rx_bps, tx_bps) = match self.prev_counters {
            Some((at, rx, tx)) => {
                let dt = now.duration_since(at).as_secs_f64().max(0.001);
                (
                    t.rx_bytes.saturating_sub(rx) as f64 * 8.0 / dt,
                    t.tx_bytes.saturating_sub(tx) as f64 * 8.0 / dt,
                )
            }
            None => (0.0, 0.0),
        };
        self.prev_counters = Some((now, t.rx_bytes, t.tx_bytes));
        self.update(|s| {
            s.rx_bytes = t.rx_bytes;
            s.tx_bytes = t.tx_bytes;
            s.rx_bps = rx_bps;
            s.tx_bps = tx_bps;
            s.last_handshake_secs = t.last_handshake_secs;
            s.firewall_active = status.firewall_active;
        });

        let stale = t.last_handshake_secs.map_or(true, |s| s > HANDSHAKE_TIMEOUT_SECS);
        if stale {
            self.on_failure(VpnError::TunnelCheck("sem resposta do servidor".into())).await;
            return;
        }

        // Reavaliação periódica no modo automático.
        if self.target == Some(Target::Auto)
            && self.last_eval_at.is_none_or(|t| now.duration_since(t) >= REEVALUATE_EVERY)
        {
            self.last_eval_at = Some(now);
            self.reevaluate().await;
        }
    }

    /// Modo automático: servidor atual sumiu/caiu na API ou existe outro bem melhor.
    async fn reevaluate(&mut self) {
        // Latências medidas com o túnel ativo passariam pelo servidor atual;
        // por isso usa as medidas diretas feitas antes de conectar.
        if self.refresh(false).await.is_err() {
            return;
        }
        let Some(current) = self.current.clone() else { return };
        let ranking = self.shared.lock().map(|s| s.ranking.clone()).unwrap_or_default();
        let fresh = self.servers.iter().find(|s| s.id == current.id);
        if fresh.is_none_or(|s| scoring::availability(s).is_err()) {
            if self.settings.failover {
                self.on_failure(VpnError::ServerUnavailable(format!("{} ficou offline", current.code))).await;
            }
            return;
        }
        if !self.settings.auto_switch {
            return;
        }
        let (Some(cur), Some(best)) = (
            ranking.iter().find(|s| s.id == current.id).cloned(),
            best_candidate(&ranking, &[current.id]),
        ) else {
            return;
        };
        let now = clock();
        let connected_for = self.connected_at.map_or(Duration::ZERO, |t| now.duration_since(t));
        let since_switch = self.last_switch_at.map(|t| now.duration_since(t));
        if !should_switch(&cur, &best, connected_for, since_switch, &self.settings.policy) {
            return;
        }
        let Some(target) = self.servers.iter().find(|s| s.id == best.id).cloned() else { return };

        // Troca planejada: o Kill Switch continua ativo durante a transição.
        let infra = infrastructure(&self.servers, self.backend.api_remote());
        let _ = self.driver.suspend().await;
        self.set_phase(Phase::Connecting);
        match self.connect_to(&target, &infra).await {
            Ok(()) => {
                self.last_switch_at = Some(clock());
                let notice = SwitchNotice {
                    from: Some(label(&current)),
                    to: label(&target),
                    reason: format!("desempenho melhor (nota {:.2} → {:.2})", cur.score, best.score),
                    at_unix: unix_now(),
                };
                self.update(|s| s.last_switch = Some(notice.clone()));
                (self.events)(Event::Switched(notice));
            }
            Err(e) => {
                self.failures.record(target.id, clock());
                // Volta para o servidor anterior.
                self.report_error(&e);
                if self.connect_to(&current, &infra).await.is_err() {
                    self.on_failure(e).await;
                }
            }
        }
    }

    async fn on_failure(&mut self, e: VpnError) {
        self.report_error(&e);
        if let Some(cur) = &self.current {
            self.failures.record(cur.id, clock());
        }
        // Mantém o Kill Switch: só o túnel é derrubado.
        let _ = self.driver.suspend().await;
        self.connected_at = None;
        self.prev_counters = None;
        self.update(|s| {
            s.exit_ip = None;
            s.rx_bps = 0.0;
            s.tx_bps = 0.0;
        });
        if self.settings.auto_reconnect && self.target.is_some() {
            self.attempt = 0;
            self.next_attempt_at = Some(clock() + retry_delay(0));
            self.update(|s| s.reconnect_attempt = 0);
            self.set_phase(Phase::Reconnecting);
        } else {
            self.set_phase(Phase::Failed);
        }
    }

    async fn reconnect(&mut self) {
        let Some(target) = self.target else { return };
        let previous = self.current.clone();
        // Sem failover, insiste no mesmo servidor mesmo no modo automático.
        let effective = match (target, &previous) {
            (Target::Auto, Some(p)) if !self.settings.failover => Target::Server(p.id),
            (t, _) => t,
        };
        // No reconectar, o servidor que acabou de falhar não deve bloquear a si
        // mesmo no modo manual.
        if let Target::Server(id) = effective {
            self.failures.clear(id);
        }
        self.set_phase(Phase::Connecting);
        match self.establish(effective, previous).await {
            Ok(()) => {}
            Err(e) => {
                self.report_error(&e);
                self.attempt += 1;
                self.next_attempt_at = Some(clock() + retry_delay(self.attempt));
                let attempt = self.attempt;
                self.update(|s| s.reconnect_attempt = attempt);
                self.set_phase(Phase::Reconnecting);
            }
        }
    }
}

// ------------------------------------------------------------------ testes

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::ipc::TunnelStatus;

    fn server(id: ServerId, online: bool) -> ServerInfo {
        ServerInfo {
            id,
            code: format!("s{id}"),
            country_code: "BR".into(),
            country: "Brasil".into(),
            city: "Cidade".into(),
            endpoint_host: format!("203.0.113.{id}"),
            endpoint_port: 51820,
            probe_port: 51821,
            public_key: Some("k".into()),
            online,
            load: 0.1,
            cpu: 0.1,
            mem: 0.1,
            capacity_mbps: 1000,
            free_mbps: 800.0,
            peers: 0,
            stability: 1.0,
            last_seen: None,
        }
    }

    #[derive(Clone, Default)]
    struct World {
        servers: Arc<Mutex<Vec<ServerInfo>>>,
        latency: Arc<Mutex<HashMap<ServerId, Option<f64>>>>,
        /// Servidores cujo túnel não completa handshake.
        broken: Arc<Mutex<Vec<ServerId>>>,
        connected: Arc<Mutex<Option<ServerId>>>,
        firewall: Arc<AtomicBool>,
        handshake_age: Arc<Mutex<u64>>,
        connects: Arc<Mutex<Vec<ServerId>>>,
    }

    struct FakeBackend(World);
    struct FakeDriver(World);
    struct FakeProber(World);

    impl Backend for FakeBackend {
        async fn servers(&self) -> Result<Vec<ServerInfo>> {
            Ok(self.0.servers.lock().unwrap().clone())
        }
        async fn tunnel(&self, id: ServerId) -> Result<TunnelConfig> {
            let s = self.0.servers.lock().unwrap().iter().find(|s| s.id == id).cloned().unwrap();
            if !s.online {
                return Err(VpnError::ServerUnavailable("servidor indisponível".into()));
            }
            Ok(TunnelConfig {
                server_id: id,
                server_public_key: "k".into(),
                endpoint: format!("{}:51820", s.endpoint_host),
                addresses: vec!["10.66.0.2/32".into()],
                dns: vec!["10.66.0.1".into()],
                allowed_ips: vec!["0.0.0.0/0".into()],
                persistent_keepalive: 25,
            })
        }
        async fn exit_ip(&self) -> Result<String> {
            Ok(match *self.0.connected.lock().unwrap() {
                Some(id) => format!("203.0.113.{id}"),
                None => "198.51.100.1".into(),
            })
        }
        fn api_remote(&self) -> Option<AllowedRemote> {
            Some(AllowedRemote { ip: "192.0.2.1".parse().unwrap(), port: 8443, proto: Proto::Tcp })
        }
    }

    impl Driver for FakeDriver {
        async fn connect(&self, req: ConnectRequest) -> Result<()> {
            let id = req.tunnel.server_id;
            self.0.connects.lock().unwrap().push(id);
            *self.0.connected.lock().unwrap() = Some(id);
            *self.0.handshake_age.lock().unwrap() = 1;
            self.0.firewall.store(req.protection.kill_switch, Ordering::SeqCst);
            Ok(())
        }
        async fn suspend(&self) -> Result<()> {
            *self.0.connected.lock().unwrap() = None;
            Ok(())
        }
        async fn disconnect(&self) -> Result<()> {
            *self.0.connected.lock().unwrap() = None;
            self.0.firewall.store(false, Ordering::SeqCst);
            Ok(())
        }
        async fn status(&self) -> Result<ServiceStatus> {
            let connected = *self.0.connected.lock().unwrap();
            let tunnel = connected.map(|id| {
                let broken = self.0.broken.lock().unwrap().contains(&id);
                TunnelStatus {
                    server_id: id,
                    endpoint: String::new(),
                    rx_bytes: 1000,
                    tx_bytes: 500,
                    last_handshake_secs: if broken { None } else { Some(*self.0.handshake_age.lock().unwrap()) },
                    up_secs: 1,
                }
            });
            Ok(ServiceStatus {
                protocol: 1,
                version: "t".into(),
                tunnel,
                firewall_active: self.0.firewall.load(Ordering::SeqCst),
                protection: Protection::default(),
            })
        }
    }

    impl Prober for FakeProber {
        async fn measure(&self, servers: &[ServerInfo]) -> HashMap<ServerId, Option<f64>> {
            let lat = self.0.latency.lock().unwrap();
            servers.iter().map(|s| (s.id, lat.get(&s.id).copied().flatten())).collect()
        }
    }

    type Ctl = Controller<FakeBackend, FakeDriver, FakeProber>;

    fn setup(servers: Vec<ServerInfo>, lat: &[(ServerId, f64)], settings: ControllerSettings) -> (Ctl, World, Arc<Mutex<Vec<Event>>>) {
        let w = World::default();
        *w.servers.lock().unwrap() = servers;
        *w.latency.lock().unwrap() = lat.iter().map(|(i, l)| (*i, Some(*l))).collect();
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        let sink: EventSink = Arc::new(move |e| ev.lock().unwrap().push(e));
        let c = Controller::new(FakeBackend(w.clone()), FakeDriver(w.clone()), FakeProber(w.clone()), settings, sink);
        (c, w, events)
    }

    #[tokio::test(start_paused = true)]
    async fn manual_connects_to_selected_server() {
        let (mut c, w, _) = setup(vec![server(1, true), server(2, true)], &[(1, 10.0), (2, 50.0)], Default::default());
        c.connect(Target::Server(2)).await.unwrap();
        assert_eq!(c.phase(), Phase::Connected);
        assert_eq!(*w.connected.lock().unwrap(), Some(2));
        let snap = c.shared().lock().unwrap().clone();
        assert_eq!(snap.exit_ip.as_deref(), Some("203.0.113.2"));
        assert_eq!(snap.public_ip.as_deref(), Some("198.51.100.1"));
        c.disconnect().await.unwrap();
        assert_eq!(c.phase(), Phase::Disconnected);
        assert_eq!(*w.connected.lock().unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn manual_unavailable_server_is_reported_and_not_attempted() {
        let (mut c, w, _) = setup(vec![server(1, false)], &[(1, 10.0)], Default::default());
        let err = c.connect(Target::Server(1)).await.unwrap_err();
        assert!(matches!(err, VpnError::ServerUnavailable(_)), "{err:?}");
        assert!(w.connects.lock().unwrap().is_empty());
        assert_eq!(c.phase(), Phase::Disconnected);
    }

    #[tokio::test(start_paused = true)]
    async fn auto_picks_best_and_skips_offline() {
        let (mut c, w, _) = setup(
            vec![server(1, false), server(2, true), server(3, true)],
            &[(1, 5.0), (2, 120.0), (3, 30.0)],
            Default::default(),
        );
        c.connect(Target::Auto).await.unwrap();
        assert_eq!(*w.connected.lock().unwrap(), Some(3));
        assert!(!w.connects.lock().unwrap().contains(&1));
    }

    #[tokio::test(start_paused = true)]
    async fn auto_falls_back_when_best_fails_handshake() {
        let (mut c, w, _) = setup(vec![server(1, true), server(2, true)], &[(1, 5.0), (2, 80.0)], Default::default());
        w.broken.lock().unwrap().push(1);
        c.connect(Target::Auto).await.unwrap();
        assert_eq!(*w.connects.lock().unwrap(), vec![1, 2]);
        assert_eq!(*w.connected.lock().unwrap(), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn failure_triggers_controlled_failover_with_notice() {
        let (mut c, w, events) = setup(vec![server(1, true), server(2, true)], &[(1, 5.0), (2, 80.0)], Default::default());
        c.connect(Target::Auto).await.unwrap();
        assert_eq!(*w.connected.lock().unwrap(), Some(1));

        // Servidor 1 para de responder.
        w.broken.lock().unwrap().push(1);
        *w.handshake_age.lock().unwrap() = 999;
        c.tick().await;
        assert_eq!(c.phase(), Phase::Reconnecting);
        c.tick().await; // tentativa imediata (espera 0)
        assert_eq!(c.phase(), Phase::Connected);
        assert_eq!(*w.connected.lock().unwrap(), Some(2));
        let ev = events.lock().unwrap();
        assert!(ev.iter().any(|e| matches!(e, Event::Switched(n) if n.to.starts_with("s2"))));
    }

    #[tokio::test(start_paused = true)]
    async fn kill_switch_stays_while_reconnecting_and_after_giving_up() {
        let mut settings = ControllerSettings::default();
        settings.protection.kill_switch = true;
        settings.auto_reconnect = false;
        let (mut c, w, _) = setup(vec![server(1, true)], &[(1, 5.0)], settings);
        c.connect(Target::Server(1)).await.unwrap();
        assert!(w.firewall.load(Ordering::SeqCst));
        *w.handshake_age.lock().unwrap() = 999;
        c.tick().await;
        assert_eq!(c.phase(), Phase::Failed);
        assert!(w.firewall.load(Ordering::SeqCst), "Kill Switch deve continuar ativo");
        c.disconnect().await.unwrap();
        assert!(!w.firewall.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn manual_reconnect_insists_on_same_server_with_backoff() {
        let (mut c, w, _) = setup(vec![server(1, true), server(2, true)], &[(1, 5.0), (2, 6.0)], Default::default());
        c.connect(Target::Server(1)).await.unwrap();
        w.broken.lock().unwrap().push(1);
        *w.handshake_age.lock().unwrap() = 999;
        c.tick().await; // detecta a queda
        c.tick().await; // tentativa 1 falha (handshake)
        assert_eq!(c.phase(), Phase::Reconnecting);
        assert_eq!(c.shared().lock().unwrap().reconnect_attempt, 1);
        // Antes do prazo de espera, não tenta de novo.
        let before = w.connects.lock().unwrap().len();
        c.tick().await;
        assert_eq!(w.connects.lock().unwrap().len(), before);
        assert!(!w.connects.lock().unwrap().contains(&2));
        // Servidor volta; após a espera, reconecta ao mesmo.
        w.broken.lock().unwrap().clear();
        *w.handshake_age.lock().unwrap() = 1;
        tokio::time::advance(retry_delay(1) + Duration::from_millis(1)).await;
        c.tick().await;
        assert_eq!(c.phase(), Phase::Connected);
        assert_eq!(*w.connected.lock().unwrap(), Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn no_switch_for_small_gain_but_switch_for_large_gain() {
        let mut settings = ControllerSettings::default();
        settings.auto_switch = true;
        let (mut c, w, events) = setup(vec![server(1, true), server(2, true)], &[(1, 20.0), (2, 25.0)], settings);
        c.connect(Target::Auto).await.unwrap();
        assert_eq!(*w.connected.lock().unwrap(), Some(1));

        // Depois do tempo mínimo, servidor 1 fica bem carregado.
        tokio::time::advance(Duration::from_secs(11 * 60)).await;
        w.servers.lock().unwrap()[0].load = 0.25; // diferença pequena
        c.tick().await;
        assert_eq!(*w.connected.lock().unwrap(), Some(1));

        tokio::time::advance(REEVALUATE_EVERY).await;
        w.servers.lock().unwrap()[0].load = 0.9; // diferença grande
        c.tick().await;
        assert_eq!(*w.connected.lock().unwrap(), Some(2));
        assert!(events.lock().unwrap().iter().any(|e| matches!(e, Event::Switched(n) if n.reason.contains("desempenho"))));
    }

    #[test]
    fn infrastructure_lists_api_and_server_ports() {
        let infra = infrastructure(
            &[server(1, true)],
            Some(AllowedRemote { ip: "192.0.2.1".parse().unwrap(), port: 8443, proto: Proto::Tcp }),
        );
        assert_eq!(infra.len(), 3);
        assert!(infra.iter().any(|r| r.port == 51820 && r.proto == Proto::Udp));
    }
}
