//! VPN no aplicativo: configuração, sessão com a API e comandos da interface.
//!
//! O app roda com as permissões do usuário. O túnel, o Kill Switch e a chave
//! privada ficam no serviço `tkv-vpnsvc` (SYSTEM), acessado por named pipe.
//! O token de sessão da API é guardado cifrado com DPAPI do usuário.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;
use tkv_vpn::api::ApiClient;
use tkv_vpn::controller::{Backend, Driver, EventSink, Prober};
use tkv_vpn::ipc::{self, AllowedRemote, ConnectRequest, Proto, Request, Response, ServiceStatus};
use tkv_vpn::model::{ServerId, ServerInfo, TunnelConfig};
use tkv_vpn::scoring::Scored;
use tkv_vpn::{Controller, ControllerSettings, Event, Mode, Phase, Snapshot, Target, VpnError};
use tokio::sync::Mutex as AsyncMutex;

const CONFIG_FILE: &str = "vpn.json";
const TICK: Duration = Duration::from_secs(3);

// ------------------------------------------------------------------ configuração persistida

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct VpnConfig {
    pub api_url: String,
    pub ca_pem: String,
    pub email: String,
    /// Token cifrado com DPAPI (base64).
    pub token_protected: String,
    pub device_id: Option<i64>,
    pub device_ipv4: String,
    pub device_ipv6: String,
    pub settings: ControllerSettings,
    /// Lembrar o servidor escolhido no modo manual.
    pub remember_server: bool,
    pub favorites: BTreeSet<ServerId>,
}

fn config_path(dir: &Path) -> PathBuf {
    dir.join(CONFIG_FILE)
}

fn load_config(dir: &Path) -> VpnConfig {
    std::fs::read(config_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_else(|| VpnConfig { remember_server: true, ..Default::default() })
}

fn save_config(dir: &Path, cfg: &VpnConfig) -> Result<(), String> {
    let tmp = dir.join(format!("{CONFIG_FILE}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, config_path(dir)).map_err(|e| e.to_string())
}

mod dpapi {
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn call(data: &[u8], protect: bool) -> Option<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: ptr::null_mut() };
        let ok = unsafe {
            if protect {
                CryptProtectData(&input, ptr::null(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            } else {
                CryptUnprotectData(&input, ptr::null_mut(), ptr::null(), ptr::null(), ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            }
        };
        if ok == 0 {
            return None;
        }
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe { LocalFree(out.pbData as _) };
        Some(v)
    }

    pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
        call(data, true)
    }

    pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
        call(data, false)
    }
}

fn store_token(cfg: &mut VpnConfig, token: Option<&str>) {
    cfg.token_protected = token
        .and_then(|t| dpapi::protect(t.as_bytes()))
        .map(|b| B64.encode(b))
        .unwrap_or_default();
}

fn read_token(cfg: &VpnConfig) -> Option<String> {
    let raw = B64.decode(&cfg.token_protected).ok()?;
    String::from_utf8(dpapi::unprotect(&raw)?).ok()
}

// ------------------------------------------------------------------ peças do controlador

pub struct ApiBackend {
    api: ApiClient,
    device_id: i64,
}

impl Backend for ApiBackend {
    async fn servers(&self) -> tkv_vpn::Result<Vec<ServerInfo>> {
        self.api.servers().await
    }
    async fn tunnel(&self, server: ServerId) -> tkv_vpn::Result<TunnelConfig> {
        self.api.tunnel(server, self.device_id).await
    }
    async fn exit_ip(&self) -> tkv_vpn::Result<String> {
        self.api.my_ip().await
    }
    fn api_remote(&self) -> Option<AllowedRemote> {
        let (host, port) = self.api.host_port()?;
        Some(AllowedRemote { ip: host.parse().ok()?, port, proto: Proto::Tcp })
    }
}

pub struct ServiceDriver;

impl Driver for ServiceDriver {
    async fn connect(&self, req: ConnectRequest) -> tkv_vpn::Result<()> {
        ipc::client::call(&Request::Connect(req)).await.map(|_| ())
    }
    async fn suspend(&self) -> tkv_vpn::Result<()> {
        ipc::client::call(&Request::Suspend).await.map(|_| ())
    }
    async fn disconnect(&self) -> tkv_vpn::Result<()> {
        ipc::client::call(&Request::Disconnect).await.map(|_| ())
    }
    async fn status(&self) -> tkv_vpn::Result<ServiceStatus> {
        match ipc::client::call(&Request::Status).await? {
            Response::Status(s) => Ok(s),
            other => Err(VpnError::Service(format!("resposta inesperada: {other:?}"))),
        }
    }
}

pub struct LatencyProber;

impl Prober for LatencyProber {
    async fn measure(&self, servers: &[ServerInfo]) -> HashMap<ServerId, Option<f64>> {
        tkv_vpn::latency::measure_all(servers).await
    }
}

type Ctl = Controller<ApiBackend, ServiceDriver, LatencyProber>;

// ------------------------------------------------------------------ estado do app

pub struct VpnState {
    data_dir: PathBuf,
    config: Mutex<VpnConfig>,
    controller: AsyncMutex<Option<Ctl>>,
    /// Fotografia compartilhada com o controlador (lida sem esperar operações).
    snapshot: Mutex<Option<Arc<Mutex<Snapshot>>>>,
    servers: Mutex<Vec<ServerInfo>>,
}

impl VpnState {
    pub fn new(data_dir: PathBuf) -> Self {
        let config = load_config(&data_dir);
        Self {
            data_dir,
            config: Mutex::new(config),
            controller: AsyncMutex::new(None),
            snapshot: Mutex::new(None),
            servers: Mutex::new(Vec::new()),
        }
    }

    fn cfg(&self) -> VpnConfig {
        self.config.lock().map(|c| c.clone()).unwrap_or_default()
    }

    fn update_cfg(&self, f: impl FnOnce(&mut VpnConfig)) -> Result<(), String> {
        let mut c = self.config.lock().map_err(|_| "configuração indisponível".to_string())?;
        f(&mut c);
        save_config(&self.data_dir, &c)
    }

    fn snapshot(&self) -> Snapshot {
        self.snapshot
            .lock()
            .ok()
            .and_then(|s| s.as_ref().and_then(|a| a.lock().ok().map(|x| x.clone())))
            .unwrap_or_default()
    }

    /// VPN ligada ou tentando ligar (a janela não deve fechar o app).
    pub fn active(&self) -> bool {
        !matches!(self.snapshot().phase, Phase::Disconnected)
    }

    fn api(&self, with_token: bool) -> Result<ApiClient, String> {
        let cfg = self.cfg();
        if cfg.api_url.trim().is_empty() {
            return Err("configure o endereço da API da VPN".into());
        }
        let api = ApiClient::new(&cfg.api_url, Some(&cfg.ca_pem)).map_err(|e| e.to_string())?;
        Ok(if with_token { api.with_token(read_token(&cfg)) } else { api })
    }
}

fn event_sink(app: &AppHandle) -> EventSink {
    let app = app.clone();
    Arc::new(move |event: Event| {
        match &event {
            Event::Switched(n) => {
                let body = match &n.from {
                    Some(from) => format!("{from} → {}: {}", n.to, n.reason),
                    None => format!("Conectado a {}", n.to),
                };
                let _ = app.notification().builder().title("TKV VPN — servidor trocado").body(&body).show();
            }
            Event::Phase(Phase::Reconnecting) => {
                let _ = app
                    .notification()
                    .builder()
                    .title("TKV VPN")
                    .body("Conexão perdida. Reconectando… (o Kill Switch, se ativo, continua bloqueando)")
                    .show();
            }
            _ => {}
        }
        let payload = match event {
            Event::Phase(p) => serde_json::json!({ "kind": "phase", "phase": p }),
            Event::Switched(n) => serde_json::json!({ "kind": "switched", "notice": n }),
            Event::Error(e) => serde_json::json!({ "kind": "error", "message": e }),
        };
        let _ = app.emit("vpn-event", payload);
    })
}

/// (Re)cria o controlador a partir da configuração salva, se houver sessão.
async fn rebuild(app: &AppHandle, state: &VpnState) -> Result<(), String> {
    let cfg = state.cfg();
    let mut guard = state.controller.lock().await;
    if let Some(old) = guard.as_mut() {
        if old.phase() != Phase::Disconnected {
            return Err("desconecte a VPN antes de alterar a conta ou o servidor de gerenciamento".into());
        }
    }
    *guard = None;
    if let Ok(mut s) = state.snapshot.lock() {
        *s = None;
    }
    let (Some(device_id), true) = (cfg.device_id, read_token(&cfg).is_some()) else {
        return Ok(());
    };
    let backend = ApiBackend { api: state.api(true)?, device_id };
    let ctl = Controller::new(backend, ServiceDriver, LatencyProber, cfg.settings.clone(), event_sink(app));
    if let Ok(mut s) = state.snapshot.lock() {
        *s = Some(ctl.shared());
    }
    *guard = Some(ctl);
    Ok(())
}

/// Chamado na inicialização do app.
pub fn init(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<VpnState>();
        // Túnel deixado por uma execução anterior do app (ex.: travamento):
        // sem o controlador não há monitoramento nem failover, então desliga.
        if let Ok(Response::Status(st)) = ipc::client::call(&Request::Status).await {
            if st.tunnel.is_some() || st.firewall_active {
                let _ = ipc::client::call(&Request::Disconnect).await;
            }
        }
        let _ = rebuild(&app, &state).await;
        if let Some(ctl) = state.controller.lock().await.as_mut() {
            ctl.refresh_public_ip().await;
        }
        loop {
            tokio::time::sleep(TICK).await;
            let state = app.state::<VpnState>();
            if !state.active() {
                continue;
            }
            // try_lock: se uma conexão estiver em andamento, pula este ciclo.
            let guard = state.controller.try_lock();
            if let Ok(mut guard) = guard {
                if let Some(ctl) = guard.as_mut() {
                    ctl.tick().await;
                }
            }
        }
    });
}

/// Ao sair do app: desliga o túnel e remove o Kill Switch.
pub fn shutdown(app: &AppHandle) {
    let state = app.state::<VpnState>();
    if state.active() {
        tauri::async_runtime::block_on(async {
            let _ = ipc::client::call(&Request::Disconnect).await;
        });
    }
}

// ------------------------------------------------------------------ comandos

#[derive(Serialize)]
pub struct VpnInfo {
    api_url: String,
    has_ca: bool,
    email: String,
    logged_in: bool,
    device_name: String,
    device_ipv4: String,
    device_ipv6: String,
    public_key: Option<String>,
    service_ok: bool,
    service_error: Option<String>,
    service_version: Option<String>,
    settings: ControllerSettings,
    remember_server: bool,
    favorites: Vec<ServerId>,
}

fn device_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows".into())
}

#[tauri::command]
pub async fn vpn_info(state: State<'_, VpnState>) -> Result<VpnInfo, String> {
    let cfg = state.cfg();
    let (service_ok, service_error, service_version) = match ipc::client::call(&Request::Status).await {
        Ok(Response::Status(s)) => (true, None, Some(s.version)),
        Ok(_) => (false, Some("resposta inesperada do serviço".into()), None),
        Err(e) => (false, Some(e.to_string()), None),
    };
    let public_key = if service_ok {
        match ipc::client::call(&Request::PublicKey).await {
            Ok(Response::PublicKey { key }) => Some(key),
            _ => None,
        }
    } else {
        None
    };
    Ok(VpnInfo {
        logged_in: cfg.device_id.is_some() && read_token(&cfg).is_some(),
        api_url: cfg.api_url,
        has_ca: !cfg.ca_pem.trim().is_empty(),
        email: cfg.email,
        device_name: device_name(),
        device_ipv4: cfg.device_ipv4,
        device_ipv6: cfg.device_ipv6,
        public_key,
        service_ok,
        service_error,
        service_version,
        settings: cfg.settings,
        remember_server: cfg.remember_server,
        favorites: cfg.favorites.into_iter().collect(),
    })
}

/// Lê um certificado PEM escolhido pelo usuário (só para colar na configuração).
#[tauri::command]
pub fn vpn_read_ca(path: String) -> Result<String, String> {
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if meta.len() > 64 * 1024 {
        return Err("arquivo grande demais para um certificado".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    if !text.contains("-----BEGIN CERTIFICATE-----") {
        return Err("o arquivo não é um certificado PEM".into());
    }
    Ok(text)
}

#[tauri::command]
pub async fn vpn_login(
    app: AppHandle,
    state: State<'_, VpnState>,
    api_url: String,
    ca_pem: String,
    email: String,
    password: String,
) -> Result<(), String> {
    if state.active() {
        return Err("desconecte a VPN antes de trocar de conta".into());
    }
    let api = ApiClient::new(&api_url, Some(&ca_pem)).map_err(|e| e.to_string())?;
    let token = api.login(email.trim(), &password).await.map_err(|e| e.to_string())?;
    let api = api.with_token(Some(token.token.clone()));

    // A chave pública vem do serviço; a privada nunca sai dele.
    let public_key = match ipc::client::call(&Request::PublicKey).await.map_err(|e| e.to_string())? {
        Response::PublicKey { key } => key,
        _ => return Err("resposta inesperada do serviço".into()),
    };
    let device = api.register_device(&device_name(), &public_key).await.map_err(|e| e.to_string())?;

    state.update_cfg(|c| {
        c.api_url = api_url.trim().to_string();
        c.ca_pem = ca_pem.trim().to_string();
        c.email = email.trim().to_lowercase();
        store_token(c, Some(&token.token));
        c.device_id = Some(device.id);
        c.device_ipv4 = device.ipv4;
        c.device_ipv6 = device.ipv6;
    })?;
    rebuild(&app, &state).await?;
    if let Some(ctl) = state.controller.lock().await.as_mut() {
        ctl.refresh_public_ip().await;
    }
    Ok(())
}

#[tauri::command]
pub async fn vpn_logout(app: AppHandle, state: State<'_, VpnState>) -> Result<(), String> {
    if state.active() {
        return Err("desconecte a VPN antes de sair da conta".into());
    }
    if let Ok(api) = state.api(true) {
        let _ = api.logout().await;
    }
    state.update_cfg(|c| {
        store_token(c, None);
        c.device_id = None;
    })?;
    rebuild(&app, &state).await
}

#[derive(Serialize)]
pub struct ServerList {
    servers: Vec<ServerInfo>,
    latencies: HashMap<ServerId, Option<f64>>,
    ranking: Vec<Scored>,
}

#[tauri::command]
pub async fn vpn_servers(state: State<'_, VpnState>, measure: bool) -> Result<ServerList, String> {
    let mut guard = tokio::time::timeout(Duration::from_secs(3), state.controller.lock())
        .await
        .map_err(|_| "aguarde a conexão em andamento terminar".to_string())?;
    let ctl = guard.as_mut().ok_or("entre na sua conta da VPN")?;
    // Com a VPN ligada, a latência passaria pelo túnel; mantém as medidas diretas.
    let measure = measure && ctl.phase() == Phase::Disconnected;
    let servers = ctl.refresh(measure).await.map_err(|e| e.to_string())?;
    let snap = ctl.shared().lock().map(|s| s.clone()).unwrap_or_default();
    if let Ok(mut s) = state.servers.lock() {
        *s = servers.clone();
    }
    Ok(ServerList { servers, latencies: snap.latencies, ranking: snap.ranking })
}

#[tauri::command]
pub async fn vpn_connect(
    state: State<'_, VpnState>,
    server_id: Option<ServerId>,
    auto: Option<bool>,
) -> Result<(), String> {
    let cfg = state.cfg();
    let target = match (server_id, auto.unwrap_or(false)) {
        (Some(id), _) => Target::Server(id),
        (None, true) => Target::Auto,
        (None, false) => match (cfg.settings.mode, cfg.settings.manual_server) {
            (Mode::Manual, Some(id)) => Target::Server(id),
            (Mode::Manual, None) => return Err("escolha um servidor na lista".into()),
            (Mode::Automatic, _) => Target::Auto,
        },
    };
    if let (Target::Server(id), true) = (target, cfg.remember_server) {
        state.update_cfg(|c| c.settings.manual_server = Some(id))?;
    }
    let mut guard = state.controller.lock().await;
    let ctl = guard.as_mut().ok_or("entre na sua conta da VPN")?;
    ctl.settings = state.cfg().settings;
    ctl.connect(target).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn vpn_disconnect(state: State<'_, VpnState>) -> Result<(), String> {
    // Desconectar não espera uma conexão em andamento terminar: fala direto com o
    // serviço e depois atualiza o controlador.
    let direct = ipc::client::call(&Request::Disconnect).await;
    let mut guard = state.controller.lock().await;
    if let Some(ctl) = guard.as_mut() {
        ctl.disconnect().await.map_err(|e| e.to_string())?;
    }
    direct.map(|_| ()).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn vpn_status(state: State<'_, VpnState>) -> Snapshot {
    state.snapshot()
}

#[tauri::command]
pub async fn vpn_save_settings(
    state: State<'_, VpnState>,
    settings: ControllerSettings,
    remember_server: bool,
) -> Result<(), String> {
    let mut s = settings;
    // Limites de sanidade para valores vindos da interface.
    s.requirements.max_latency_ms = s.requirements.max_latency_ms.clamp(20.0, 2000.0);
    s.requirements.preferred_country = s
        .requirements
        .preferred_country
        .filter(|c| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()))
        .map(|c| c.to_uppercase());
    let protection_changed = state.cfg().settings.protection != s.protection;
    state.update_cfg(|c| {
        c.settings = s.clone();
        c.remember_server = remember_server;
    })?;
    if let Ok(mut guard) = state.controller.try_lock() {
        if let Some(ctl) = guard.as_mut() {
            ctl.settings = s;
        }
    }
    if protection_changed && state.active() {
        return Err("configurações salvas; as proteções mudam na próxima conexão".into());
    }
    Ok(())
}

#[tauri::command]
pub fn vpn_toggle_favorite(state: State<'_, VpnState>, server_id: ServerId) -> Result<bool, String> {
    let mut now_fav = false;
    state.update_cfg(|c| {
        now_fav = c.favorites.insert(server_id) || {
            c.favorites.remove(&server_id);
            false
        };
    })?;
    Ok(now_fav)
}
