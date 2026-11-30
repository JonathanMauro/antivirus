//! Medição de latência: tempo de abertura de conexão TCP com a porta de probe
//! do nó (o agente aceita e fecha a conexão, sem trocar dados).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use crate::model::{ServerId, ServerInfo};

const ATTEMPTS: usize = 3;
const TIMEOUT: Duration = Duration::from_secs(2);

/// Melhor de três tentativas, em milissegundos. `None` se nenhuma respondeu.
pub async fn tcp_rtt(addr: SocketAddr) -> Option<f64> {
    let mut best: Option<f64> = None;
    for _ in 0..ATTEMPTS {
        let start = Instant::now();
        if let Ok(Ok(stream)) = tokio::time::timeout(TIMEOUT, TcpStream::connect(addr)).await {
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            drop(stream);
            best = Some(best.map_or(ms, |b: f64| b.min(ms)));
        }
    }
    best
}

/// Mede todos os servidores em paralelo. Só aceita endpoints em forma de IP,
/// para não depender de DNS (que pode estar bloqueado pelo Kill Switch).
pub async fn measure_all(servers: &[ServerInfo]) -> HashMap<ServerId, Option<f64>> {
    let tasks: Vec<_> = servers
        .iter()
        .map(|s| {
            let id = s.id;
            let addr = s.endpoint_host.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, s.probe_port));
            tokio::spawn(async move {
                let ms = match addr {
                    Some(a) => tcp_rtt(a).await,
                    None => None,
                };
                (id, ms)
            })
        })
        .collect();
    let mut out = HashMap::new();
    for t in tasks {
        if let Ok((id, ms)) = t.await {
            out.insert(id, ms.map(|v| (v * 10.0).round() / 10.0));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn measures_local_listener_and_fails_closed_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        assert!(tcp_rtt(addr).await.is_some());

        // Porta recém-liberada: conexão recusada.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert!(tcp_rtt(closed).await.is_none());
    }
}
