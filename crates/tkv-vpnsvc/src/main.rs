//! Serviço privilegiado da VPN do TKV.
//!
//! Uso (como administrador):
//!   tkv-vpnsvc install     registra o serviço "TKVVpn" (início automático)
//!   tkv-vpnsvc uninstall   para e remove o serviço
//!   tkv-vpnsvc console     executa em primeiro plano (desenvolvimento)
//!
//! O Gerenciador de Serviços inicia o programa com o argumento `service`.

#[cfg(windows)]
mod firewall;
#[cfg(windows)]
mod keys;
#[cfg(windows)]
mod logger;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod state;
#[cfg(windows)]
mod tunnel;
#[cfg(windows)]
mod winsec;

#[cfg(not(windows))]
fn main() {
    eprintln!("tkv-vpnsvc funciona apenas no Windows");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let result = match arg.as_str() {
        "service" => service::run_as_service(),
        "console" => service::run_console(),
        "install" => service::install(),
        "uninstall" => service::uninstall(),
        _ => {
            eprintln!("uso: tkv-vpnsvc install | uninstall | console");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("erro: {e}");
        log::error!("{e}");
        std::process::exit(1);
    }
}
