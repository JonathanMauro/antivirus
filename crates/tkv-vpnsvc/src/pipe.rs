//! Servidor do named pipe `\\.\pipe\tkv-vpn`.
//!
//! Acesso: SYSTEM e Administradores (total) e usuários interativos (leitura e
//! escrita). Clientes remotos (rede) são recusados.

use std::ffi::c_void;
use std::io;
use std::sync::{Arc, Mutex};

use tkv_vpn::ipc::{encode, Request, Response, MAX_MESSAGE, PIPE_NAME};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::watch;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

use crate::state::State;
use crate::winsec::SecurityDescriptor;

const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

fn create(first: bool, sd: &SecurityDescriptor) -> io::Result<NamedPipeServer> {
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(8)
            .create_with_security_attributes_raw(PIPE_NAME, &mut sa as *mut _ as *mut c_void)
    }
}

pub async fn serve(state: Arc<Mutex<State>>, mut stop: watch::Receiver<bool>) -> io::Result<()> {
    let sd = SecurityDescriptor::from_sddl(PIPE_SDDL)?;
    // `first_pipe_instance` falha se outro processo já criou o pipe com este nome.
    let mut server = create(true, &sd)?;
    log::info!("aguardando o aplicativo em {PIPE_NAME}");
    loop {
        tokio::select! {
            res = server.connect() => {
                res?;
                let client = std::mem::replace(&mut server, create(false, &sd)?);
                let st = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = session(client, st).await {
                        log::debug!("sessão encerrada: {e}");
                    }
                });
            }
            _ = stop.changed() => return Ok(()),
        }
    }
}

async fn session(pipe: NamedPipeServer, state: Arc<Mutex<State>>) -> io::Result<()> {
    let (read, mut write) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read);
    loop {
        let mut line = String::new();
        let n = (&mut reader).take(MAX_MESSAGE as u64).read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        if !line.ends_with('\n') {
            let resp = Response::Error { message: "mensagem grande demais".into() };
            write.write_all(&encode(&resp)).await?;
            return Ok(());
        }
        let resp = match serde_json::from_str::<Request>(line.trim()) {
            Ok(req) => {
                let st = state.clone();
                tokio::task::spawn_blocking(move || match st.lock() {
                    Ok(mut s) => s.handle(req),
                    Err(_) => Response::Error { message: "estado interno inválido".into() },
                })
                .await
                .map_err(|e| io::Error::other(e.to_string()))?
            }
            Err(e) => Response::Error { message: format!("pedido inválido: {e}") },
        };
        write.write_all(&encode(&resp)).await?;
    }
}
