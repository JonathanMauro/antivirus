//! Integração com o Gerenciador de Serviços do Windows.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::state::State;
use crate::winsec::{set_acl, SDDL_ADMIN_ONLY};
use crate::{logger, pipe};

pub const SERVICE_NAME: &str = "TKVVpn";
const DISPLAY_NAME: &str = "TKV VPN";
const DESCRIPTION: &str = "Túnel WireGuard, Kill Switch e proteção contra vazamento de DNS/IPv6 do TKV.";

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// `%ProgramData%\TKV\vpn`, acessível só a SYSTEM e Administradores.
fn data_dir() -> io::Result<PathBuf> {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let dir = base.join("TKV").join("vpn");
    std::fs::create_dir_all(&dir)?;
    set_acl(&dir, SDDL_ADMIN_ONLY)?;
    Ok(dir)
}

fn dll_path() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.parent().map(|p| p.join("wireguard.dll")).unwrap_or_else(|| PathBuf::from("wireguard.dll")))
}

fn run(stop: watch::Receiver<bool>, echo: bool) -> io::Result<()> {
    let dir = data_dir()?;
    logger::init(dir.join("service.log"), echo);
    log::info!("serviço iniciado (versão {})", env!("CARGO_PKG_VERSION"));
    let state = Arc::new(Mutex::new(State::new(dir, dll_path()?)));
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let result = rt.block_on(pipe::serve(state.clone(), stop));
    if let Ok(mut s) = state.lock() {
        s.shutdown();
    }
    log::info!("serviço encerrado");
    result
}

// ------------------------------------------------------------------ modo serviço

define_windows_service!(ffi_service_main, service_main);

pub fn run_as_service() -> io::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(io_err)
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = service_body() {
        log::error!("falha no serviço: {e}");
    }
}

fn status(state: ServiceState, exit: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn service_body() -> io::Result<()> {
    let (tx, rx) = watch::channel(false);
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = service_control_handler::register(SERVICE_NAME, handler).map_err(io_err)?;
    handle.set_service_status(status(ServiceState::Running, 0)).map_err(io_err)?;
    let result = run(rx, false);
    let code = if result.is_ok() { 0 } else { 1 };
    handle.set_service_status(status(ServiceState::Stopped, code)).map_err(io_err)?;
    result
}

// ------------------------------------------------------------------ console

pub fn run_console() -> io::Result<()> {
    let (tx, rx) = watch::channel(false);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        rt.block_on(async {
            let _ = tokio::signal::ctrl_c().await;
        });
        let _ = tx.send(true);
    });
    eprintln!("tkv-vpnsvc em primeiro plano; Ctrl+C para encerrar");
    run(rx, true)
}

// ------------------------------------------------------------------ instalação

pub fn install() -> io::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| io_err(format!("abra como administrador ({e})")))?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS;
    let service = match manager.open_service(SERVICE_NAME, access) {
        Ok(existing) => {
            stop_and_wait(&existing)?;
            existing.change_config(&info).map_err(io_err)?;
            existing
        }
        Err(_) => manager.create_service(&info, access).map_err(io_err)?,
    };
    service.set_description(DESCRIPTION).map_err(io_err)?;
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(2) },
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(10) },
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) },
            ]),
        })
        .map_err(io_err)?;
    service.start(&[] as &[&OsStr]).map_err(io_err)?;
    println!("serviço {SERVICE_NAME} instalado e iniciado");
    Ok(())
}

fn stop_and_wait(service: &windows_service::service::Service) -> io::Result<()> {
    if let Ok(st) = service.query_status() {
        if st.current_state != ServiceState::Stopped {
            let _ = service.stop();
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline {
                if service.query_status().map(|s| s.current_state == ServiceState::Stopped).unwrap_or(true) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    Ok(())
}

pub fn uninstall() -> io::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| io_err(format!("abra como administrador ({e})")))?;
    let service = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(s) => s,
        Err(_) => {
            println!("serviço {SERVICE_NAME} não está instalado");
            return Ok(());
        }
    };
    stop_and_wait(&service)?;
    service.delete().map_err(io_err)?;
    println!("serviço {SERVICE_NAME} removido");
    Ok(())
}
