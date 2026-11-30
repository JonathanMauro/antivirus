//! Núcleo do TKV.
//!
//! Módulos:
//! - [`analysis`]   — leitura em passagem única: SHA-256, entropia e cabeçalho.
//! - [`pe`]         — análise estrutural de executáveis Windows.
//! - [`signatures`] — base de assinaturas por hash (SHA-256).
//! - [`yara`]       — regras YARA (feature `yara`, via yara-x).
//! - [`heuristics`] — indicadores estáticos (extensão dupla, PE, imports...).
//! - [`classify`]   — categorias de ameaça.
//! - [`features`]   — vetor de atributos para Machine Learning (fonte única).
//! - [`ml`]         — execução do modelo Isolation Forest exportado do Python.
//! - [`scanner`]    — varredura de arquivos/pastas e cálculo de Risk Score.
//! - [`storage`]    — banco SQLite: histórico, detecções, quarentena, configurações.
//! - [`quarantine`] — isolamento reversível de arquivos.

pub mod analysis;
pub mod classify;
pub mod error;
pub mod features;
pub mod heuristics;
pub mod ml;
pub mod pe;
pub mod quarantine;
pub mod reader;
pub mod realtime;
pub mod scanner;
pub mod signatures;
pub mod storage;
pub mod yara;

pub use classify::ThreatCategory;
pub use error::{Error, Result};
pub use ml::AnomalyModel;
pub use quarantine::Quarantine;
pub use realtime::RealtimeMonitor;
pub use scanner::{Detection, ScanConfig, ScanReport, Scanner, Verdict};
pub use signatures::SignatureDb;
pub use storage::{Database, QuarantineItem, QuarantineStatus};
#[cfg(feature = "yara")]
pub use yara::YaraRules;

/// Diretório padrão de dados (banco e quarentena), compartilhado pela
/// interface e pela CLI: `%LOCALAPPDATA%\TKV`.
///
/// Instalações antigas usavam `%LOCALAPPDATA%\ThugasKillVirus`; se só a pasta
/// antiga existir, ela é renomeada para preservar histórico e quarentena.
pub fn default_data_dir() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let dir = base.join("TKV");
    let legacy = base.join("ThugasKillVirus");
    if !dir.exists() && legacy.is_dir() {
        let _ = std::fs::rename(&legacy, &dir);
    }
    dir
}
