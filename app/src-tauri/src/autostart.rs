//! "Iniciar com o Windows": entrada em HKCU\...\Run (só para o usuário atual,
//! sem exigir administrador). O app inicia minimizado na bandeja.

use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "TKV";
/// Argumento que faz o app abrir direto na bandeja, sem mostrar a janela.
pub const MINIMIZED_ARG: &str = "--minimized";

fn command_line() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(format!("\"{}\" {MINIMIZED_ARG}", exe.display()))
}

/// Verdadeiro se a entrada existe e aponta para este executável.
pub fn is_enabled() -> bool {
    let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, KEY_READ) else {
        return false;
    };
    let current: Result<String, _> = key.get_value(VALUE_NAME);
    matches!((current, command_line()), (Ok(v), Ok(expected)) if v.eq_ignore_ascii_case(&expected))
}

pub fn set(enabled: bool) -> Result<(), String> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(RUN_KEY, KEY_SET_VALUE)
        .map_err(|e| format!("não foi possível abrir a chave de inicialização: {e}"))?;
    if enabled {
        key.set_value(VALUE_NAME, &command_line()?)
            .map_err(|e| format!("não foi possível ativar a inicialização automática: {e}"))
    } else {
        match key.delete_value(VALUE_NAME) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("não foi possível desativar a inicialização automática: {e}")),
        }
    }
}
