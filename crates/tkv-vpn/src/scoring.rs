//! Pontuação e escolha de servidores (modo automático).
//!
//! Cada métrica é convertida para a faixa 0..1 (1 = melhor) com escalas
//! absolutas, não relativas ao conjunto de servidores. Assim, a nota de um
//! servidor não muda só porque outro entrou ou saiu da lista, e diferenças
//! pequenas entre dois servidores continuam pequenas na pontuação.
//!
//! | Métrica      | Normalização                                   |
//! |--------------|------------------------------------------------|
//! | Latência     | `1 - ms / max_latency_ms` (limitada a 0..1)    |
//! | Carga        | `1 - load`                                     |
//! | Velocidade   | `1 - e^(-livre / speed_ref_mbps)`              |
//! | Estabilidade | valor informado pela API (0..1)                |
//!
//! A pontuação final é a média ponderada, mais um bônus opcional para o país
//! preferido. Servidores offline, sem chave, com falha recente no próprio
//! dispositivo ou abaixo dos requisitos mínimos não são candidatos.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::model::{ServerId, ServerInfo};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub struct Weights {
    pub latency: f64,
    pub load: f64,
    pub speed: f64,
    pub stability: f64,
}

impl Default for Weights {
    fn default() -> Self {
        Self { latency: 0.35, load: 0.30, speed: 0.20, stability: 0.15 }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Requirements {
    /// Latência acima disso descarta o servidor (e zera a nota de latência).
    pub max_latency_ms: f64,
    pub max_load: f64,
    pub min_stability: f64,
    /// Banda livre que vale ~63% da nota de velocidade.
    pub speed_ref_mbps: f64,
    /// País preferido (código ISO de 2 letras) e bônus somado à nota.
    pub preferred_country: Option<String>,
    pub country_bonus: f64,
}

impl Default for Requirements {
    fn default() -> Self {
        Self {
            max_latency_ms: 400.0,
            max_load: 0.95,
            min_stability: 0.5,
            speed_ref_mbps: 200.0,
            preferred_country: None,
            country_bonus: 0.10,
        }
    }
}

/// Motivo de um servidor não ser candidato (exibido na interface).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Ineligible {
    Offline,
    NoKey,
    Unreachable,
    TooSlow,
    Overloaded,
    Unstable,
    RecentFailure,
}

impl Ineligible {
    pub fn describe(&self) -> &'static str {
        match self {
            Self::Offline => "servidor offline",
            Self::NoKey => "servidor ainda não configurado",
            Self::Unreachable => "sem resposta ao teste de latência",
            Self::TooSlow => "latência acima do limite",
            Self::Overloaded => "servidor sobrecarregado",
            Self::Unstable => "servidor instável",
            Self::RecentFailure => "falhou recentemente neste dispositivo",
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Scored {
    pub id: ServerId,
    pub score: f64,
    pub latency_ms: Option<f64>,
    pub eligible: Result<(), Ineligible>,
}

fn clamp01(v: f64) -> f64 {
    if v.is_nan() {
        0.0
    } else {
        v.clamp(0.0, 1.0)
    }
}

/// Verifica se o servidor pode receber conexões (vale também para o modo manual,
/// exceto pelos limites de desempenho).
pub fn availability(server: &ServerInfo) -> Result<(), Ineligible> {
    if !server.online {
        return Err(Ineligible::Offline);
    }
    if server.public_key.is_none() {
        return Err(Ineligible::NoKey);
    }
    Ok(())
}

pub fn score_server(
    server: &ServerInfo,
    latency_ms: Option<f64>,
    weights: &Weights,
    req: &Requirements,
    recently_failed: bool,
) -> Scored {
    let lat = latency_ms.map(|ms| clamp01(1.0 - ms / req.max_latency_ms)).unwrap_or(0.0);
    let load = clamp01(1.0 - server.load);
    let speed = clamp01(1.0 - (-server.free_mbps.max(0.0) / req.speed_ref_mbps).exp());
    let stability = clamp01(server.stability);

    let total = weights.latency + weights.load + weights.speed + weights.stability;
    let mut score = if total > 0.0 {
        (weights.latency * lat + weights.load * load + weights.speed * speed + weights.stability * stability)
            / total
    } else {
        0.0
    };
    if let Some(pref) = &req.preferred_country {
        if pref.eq_ignore_ascii_case(&server.country_code) {
            score += req.country_bonus;
        }
    }

    let eligible = availability(server).and_then(|_| {
        if recently_failed {
            Err(Ineligible::RecentFailure)
        } else {
            match latency_ms {
                None => Err(Ineligible::Unreachable),
                Some(ms) if ms > req.max_latency_ms => Err(Ineligible::TooSlow),
                _ if server.load > req.max_load => Err(Ineligible::Overloaded),
                _ if server.stability < req.min_stability => Err(Ineligible::Unstable),
                _ => Ok(()),
            }
        }
    });

    Scored { id: server.id, score, latency_ms, eligible }
}

/// Pontua todos os servidores, do melhor para o pior (candidatos primeiro).
pub fn rank(
    servers: &[ServerInfo],
    latencies: &HashMap<ServerId, Option<f64>>,
    weights: &Weights,
    req: &Requirements,
    failures: &FailureTracker,
    now: Instant,
) -> Vec<Scored> {
    let mut out: Vec<Scored> = servers
        .iter()
        .map(|s| {
            let lat = latencies.get(&s.id).copied().flatten();
            score_server(s, lat, weights, req, failures.blocked(s.id, now))
        })
        .collect();
    out.sort_by(|a, b| {
        b.eligible
            .is_ok()
            .cmp(&a.eligible.is_ok())
            .then(b.score.total_cmp(&a.score))
            .then(a.id.cmp(&b.id))
    });
    out
}

/// Melhor candidato elegível, ignorando os servidores em `exclude`.
pub fn best_candidate(ranked: &[Scored], exclude: &[ServerId]) -> Option<Scored> {
    ranked
        .iter()
        .find(|s| s.eligible.is_ok() && !exclude.contains(&s.id))
        .cloned()
}

// ------------------------------------------------------------------ troca automática

/// Regras para evitar trocas desnecessárias de servidor.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SwitchPolicy {
    /// Tempo mínimo no servidor atual antes de considerar uma troca por desempenho.
    pub min_dwell: Duration,
    /// Intervalo mínimo entre duas trocas automáticas por desempenho.
    pub cooldown: Duration,
    /// Diferença mínima de pontuação (0..1) para trocar.
    pub min_score_gain: f64,
}

impl Default for SwitchPolicy {
    fn default() -> Self {
        Self {
            min_dwell: Duration::from_secs(10 * 60),
            cooldown: Duration::from_secs(15 * 60),
            min_score_gain: 0.15,
        }
    }
}

/// Decide se vale trocar de um servidor saudável para outro melhor.
/// Falhas não passam por aqui: elas acionam o failover diretamente.
pub fn should_switch(
    current: &Scored,
    best: &Scored,
    connected_for: Duration,
    since_last_switch: Option<Duration>,
    policy: &SwitchPolicy,
) -> bool {
    if best.id == current.id || best.eligible.is_err() {
        return false;
    }
    if connected_for < policy.min_dwell {
        return false;
    }
    if since_last_switch.is_some_and(|d| d < policy.cooldown) {
        return false;
    }
    // Servidor atual deixou de atender os requisitos (ex.: sobrecarregado):
    // qualquer candidato elegível com nota maior serve.
    if current.eligible.is_err() {
        return best.score > current.score;
    }
    best.score - current.score >= policy.min_score_gain
}

// ------------------------------------------------------------------ falhas

/// Registra falhas de conexão por servidor e aplica espera crescente antes de
/// tentar o mesmo servidor de novo (30 s, 60 s, 120 s ... até 10 min).
#[derive(Debug, Default, Clone)]
pub struct FailureTracker {
    entries: HashMap<ServerId, (u32, Instant)>,
}

impl FailureTracker {
    const BASE: Duration = Duration::from_secs(30);
    const MAX: Duration = Duration::from_secs(10 * 60);

    pub fn record(&mut self, id: ServerId, now: Instant) {
        let entry = self.entries.entry(id).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now;
    }

    pub fn clear(&mut self, id: ServerId) {
        self.entries.remove(&id);
    }

    pub fn failures(&self, id: ServerId) -> u32 {
        self.entries.get(&id).map_or(0, |e| e.0)
    }

    pub fn penalty(failures: u32) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let shift = (failures - 1).min(10);
        (Self::BASE * (1u32 << shift)).min(Self::MAX)
    }

    pub fn blocked(&self, id: ServerId, now: Instant) -> bool {
        self.entries
            .get(&id)
            .is_some_and(|(n, at)| now.saturating_duration_since(*at) < Self::penalty(*n))
    }
}

/// Espera antes da tentativa de reconexão número `attempt` (0 = imediata).
pub fn retry_delay(attempt: u32) -> Duration {
    const STEPS: [u64; 6] = [0, 2, 5, 15, 30, 60];
    Duration::from_secs(STEPS[(attempt as usize).min(STEPS.len() - 1)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(id: ServerId, load: f64, free: f64, stability: f64) -> ServerInfo {
        ServerInfo {
            id,
            code: format!("s{id}"),
            country_code: "BR".into(),
            country: "Brasil".into(),
            city: "São Paulo".into(),
            endpoint_host: format!("203.0.113.{id}"),
            endpoint_port: 51820,
            probe_port: 51821,
            public_key: Some("k".into()),
            online: true,
            load,
            cpu: load,
            mem: 0.1,
            capacity_mbps: 1000,
            free_mbps: free,
            peers: 0,
            stability,
            last_seen: None,
        }
    }

    fn lat(pairs: &[(ServerId, Option<f64>)]) -> HashMap<ServerId, Option<f64>> {
        pairs.iter().copied().collect()
    }

    #[test]
    fn offline_server_is_never_chosen() {
        let mut off = server(1, 0.0, 1000.0, 1.0);
        off.online = false;
        let on = server(2, 0.8, 10.0, 0.6);
        let ranked = rank(
            &[off, on],
            &lat(&[(1, Some(5.0)), (2, Some(200.0))]),
            &Weights::default(),
            &Requirements::default(),
            &FailureTracker::default(),
            Instant::now(),
        );
        assert_eq!(best_candidate(&ranked, &[]).unwrap().id, 2);
        assert_eq!(ranked[1].eligible, Err(Ineligible::Offline));
    }

    #[test]
    fn no_candidate_when_all_unavailable() {
        let mut a = server(1, 0.1, 500.0, 1.0);
        a.online = false;
        let b = server(2, 0.1, 500.0, 1.0); // sem resposta de latência
        let ranked = rank(
            &[a, b],
            &lat(&[(2, None)]),
            &Weights::default(),
            &Requirements::default(),
            &FailureTracker::default(),
            Instant::now(),
        );
        assert!(best_candidate(&ranked, &[]).is_none());
        assert_eq!(ranked.iter().find(|s| s.id == 2).unwrap().eligible, Err(Ineligible::Unreachable));
    }

    #[test]
    fn lower_latency_and_load_wins() {
        let near = server(1, 0.2, 500.0, 0.99);
        let far = server(2, 0.2, 500.0, 0.99);
        let ranked = rank(
            &[far, near],
            &lat(&[(1, Some(20.0)), (2, Some(180.0))]),
            &Weights::default(),
            &Requirements::default(),
            &FailureTracker::default(),
            Instant::now(),
        );
        assert_eq!(ranked[0].id, 1);
        assert!(ranked[0].score > ranked[1].score);
    }

    #[test]
    fn overloaded_server_is_excluded() {
        let busy = server(1, 0.99, 5.0, 1.0);
        let s = score_server(&busy, Some(10.0), &Weights::default(), &Requirements::default(), false);
        assert_eq!(s.eligible, Err(Ineligible::Overloaded));
    }

    #[test]
    fn preferred_country_gets_bonus() {
        let mut us = server(2, 0.2, 500.0, 0.99);
        us.country_code = "US".into();
        let br = server(1, 0.2, 500.0, 0.99);
        let req = Requirements { preferred_country: Some("us".into()), ..Default::default() };
        let w = Weights::default();
        let a = score_server(&us, Some(50.0), &w, &req, false);
        let b = score_server(&br, Some(50.0), &w, &req, false);
        assert!((a.score - b.score - req.country_bonus).abs() < 1e-9);
    }

    #[test]
    fn scores_stay_in_unit_range() {
        let s = server(1, 0.0, 1e9, 1.0);
        let sc = score_server(&s, Some(0.0), &Weights::default(), &Requirements::default(), false);
        assert!(sc.score <= 1.0 + 1e-9 && sc.score > 0.99);
        let s = server(1, 1.0, 0.0, 0.0);
        let sc = score_server(&s, Some(10_000.0), &Weights::default(), &Requirements::default(), false);
        assert!(sc.score >= 0.0 && sc.score < 1e-9);
    }

    fn scored(id: ServerId, score: f64) -> Scored {
        Scored { id, score, latency_ms: Some(10.0), eligible: Ok(()) }
    }

    #[test]
    fn small_differences_do_not_trigger_switch() {
        let p = SwitchPolicy::default();
        let long = Duration::from_secs(3600);
        assert!(!should_switch(&scored(1, 0.70), &scored(2, 0.80), long, None, &p));
        assert!(should_switch(&scored(1, 0.60), &scored(2, 0.80), long, None, &p));
    }

    #[test]
    fn dwell_time_and_cooldown_block_switch() {
        let p = SwitchPolicy::default();
        let (cur, best) = (scored(1, 0.3), scored(2, 0.9));
        assert!(!should_switch(&cur, &best, Duration::from_secs(60), None, &p));
        let long = Duration::from_secs(3600);
        assert!(!should_switch(&cur, &best, long, Some(Duration::from_secs(60)), &p));
        assert!(should_switch(&cur, &best, long, Some(Duration::from_secs(3600)), &p));
    }

    #[test]
    fn failure_backoff_grows_and_expires() {
        let mut f = FailureTracker::default();
        let t0 = Instant::now();
        f.record(7, t0);
        assert!(f.blocked(7, t0 + Duration::from_secs(10)));
        assert!(!f.blocked(7, t0 + Duration::from_secs(31)));
        f.record(7, t0);
        assert!(f.blocked(7, t0 + Duration::from_secs(45)));
        assert_eq!(FailureTracker::penalty(20), Duration::from_secs(600));
        f.clear(7);
        assert!(!f.blocked(7, t0));
    }

    #[test]
    fn recently_failed_server_is_skipped() {
        let a = server(1, 0.1, 900.0, 1.0);
        let b = server(2, 0.3, 300.0, 0.9);
        let mut f = FailureTracker::default();
        let now = Instant::now();
        f.record(1, now);
        let ranked = rank(
            &[a, b],
            &lat(&[(1, Some(10.0)), (2, Some(40.0))]),
            &Weights::default(),
            &Requirements::default(),
            &f,
            now,
        );
        assert_eq!(best_candidate(&ranked, &[]).unwrap().id, 2);
    }
}
