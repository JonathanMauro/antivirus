//! Proteção em tempo real (Fase 3, modo usuário).
//!
//! Observa pastas com `ReadDirectoryChangesW` (via `notify`) e analisa cada
//! arquivo criado, alterado ou renomeado assim que ele "assenta", ou seja,
//! quando fica [`SETTLE`] sem receber novas escritas. Assim, um download
//! grande é analisado uma única vez, ao terminar, e não a cada bloco gravado.
//!
//! Só detecções (veredito diferente de `Clean`) chegam ao callback. O que
//! fazer com elas (registrar, isolar, notificar) fica a cargo de quem chama.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::analysis::is_offline_placeholder;
use crate::error::{Error, Result};
use crate::scanner::{Detection, Scanner, Verdict};

/// Tempo sem novas escritas para considerar um arquivo pronto para análise.
pub const SETTLE: Duration = Duration::from_millis(1200);
const TICK: Duration = Duration::from_millis(250);
/// Limite do cache de arquivos já analisados (evita reanalisar o mesmo
/// conteúdo a cada evento repetido do sistema de arquivos).
const SEEN_LIMIT: usize = 20_000;

/// Extensões de downloads incompletos: o arquivo final é analisado quando o
/// navegador o renomeia.
const PARTIAL_EXTENSIONS: &[&str] = &["crdownload", "part", "partial", "download", "opdownload"];

/// Contadores compartilhados com a interface.
#[derive(Debug, Default)]
pub struct MonitorStats {
    pub files_scanned: AtomicU64,
    pub detections: AtomicU64,
}

/// Monitor ativo. Ao ser descartado (`drop`), para de observar e encerra a
/// thread de análise.
pub struct RealtimeMonitor {
    watcher: Option<RecommendedWatcher>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    roots: Vec<PathBuf>,
    stats: Arc<MonitorStats>,
}

impl RealtimeMonitor {
    /// Começa a observar `roots` (recursivamente). Pastas inexistentes são
    /// ignoradas; caminhos dentro de `exclude` nunca são analisados.
    pub fn start<F>(
        roots: &[PathBuf],
        exclude: Vec<PathBuf>,
        scanner: Scanner,
        on_detection: F,
    ) -> Result<Self>
    where
        F: FnMut(Detection) + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<PathBuf>();
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            let Ok(event) = res else { return };
            if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                for path in event.paths {
                    let _ = tx.send(path);
                }
            }
        })
        .map_err(|e| Error::Realtime(e.to_string()))?;

        let mut watched = Vec::new();
        for root in roots.iter().filter(|p| p.is_dir()) {
            watcher
                .watch(root, RecursiveMode::Recursive)
                .map_err(|e| Error::Realtime(format!("{}: {e}", root.display())))?;
            watched.push(root.clone());
        }
        if watched.is_empty() {
            return Err(Error::Realtime("nenhuma pasta para monitorar".into()));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(MonitorStats::default());
        let worker = {
            let stop = stop.clone();
            let stats = stats.clone();
            std::thread::Builder::new()
                .name("tkv-realtime".into())
                .spawn(move || worker_loop(rx, stop, stats, exclude, scanner, on_detection))
                .map_err(|e| Error::Realtime(e.to_string()))?
        };

        Ok(Self {
            watcher: Some(watcher),
            stop,
            worker: Some(worker),
            roots: watched,
            stats,
        })
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    pub fn stats(&self) -> &MonitorStats {
        &self.stats
    }
}

impl Drop for RealtimeMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Descartar o watcher fecha o canal e acorda a thread.
        self.watcher.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Identidade de uma versão do arquivo: se nada mudou, não reanalisa.
type Fingerprint = (u64, Option<SystemTime>);

fn worker_loop<F>(
    rx: mpsc::Receiver<PathBuf>,
    stop: Arc<AtomicBool>,
    stats: Arc<MonitorStats>,
    exclude: Vec<PathBuf>,
    scanner: Scanner,
    mut on_detection: F,
) where
    F: FnMut(Detection),
{
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut seen: HashMap<PathBuf, Fingerprint> = HashMap::new();

    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match rx.recv_timeout(TICK) {
            Ok(path) => {
                if should_consider(&path, &exclude) {
                    pending.insert(path, Instant::now());
                }
                // Esvazia a rajada de eventos antes de analisar.
                while let Ok(path) = rx.try_recv() {
                    if should_consider(&path, &exclude) {
                        pending.insert(path, Instant::now());
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }

        let ready: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, t)| t.elapsed() >= SETTLE)
            .map(|(p, _)| p.clone())
            .collect();
        for path in ready {
            pending.remove(&path);
            if stop.load(Ordering::SeqCst) {
                return;
            }
            let Ok(meta) = std::fs::metadata(&path) else { continue };
            if !meta.is_file() || is_offline_placeholder(&meta) {
                continue;
            }
            let fingerprint = (meta.len(), meta.modified().ok());
            if seen.get(&path) == Some(&fingerprint) {
                continue;
            }
            if seen.len() >= SEEN_LIMIT {
                seen.clear();
            }
            seen.insert(path.clone(), fingerprint);

            if let Ok(det) = scanner.scan_file(&path) {
                stats.files_scanned.fetch_add(1, Ordering::Relaxed);
                if det.verdict != Verdict::Clean {
                    stats.detections.fetch_add(1, Ordering::Relaxed);
                    on_detection(det);
                }
            }
        }
    }
}

fn should_consider(path: &Path, exclude: &[PathBuf]) -> bool {
    if exclude.iter().any(|e| path.starts_with(e)) {
        return false;
    }
    let partial = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| PARTIAL_EXTENSIONS.iter().any(|p| e.eq_ignore_ascii_case(p)));
    !partial
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScanConfig, SignatureDb};
    use std::sync::Mutex;

    // Conteúdo inofensivo com assinatura própria: o EICAR real seria
    // apagado pelo Windows Defender antes de o monitor conseguir lê-lo.
    const PAYLOAD: &[u8] = b"TKV-REALTIME-TEST-PAYLOAD";

    #[test]
    fn ignores_partial_downloads_and_excluded_dirs() {
        let ex = vec![PathBuf::from(r"C:\dados\quarantine")];
        assert!(!should_consider(Path::new(r"C:\u\Downloads\setup.exe.crdownload"), &ex));
        assert!(!should_consider(Path::new(r"C:\dados\quarantine\x.bin"), &ex));
        assert!(should_consider(Path::new(r"C:\u\Downloads\setup.exe"), &ex));
    }

    #[test]
    fn detects_new_file_after_it_settles() {
        let dir = tempfile::tempdir().unwrap();
        let found: Arc<Mutex<Vec<Detection>>> = Arc::default();
        let sink = found.clone();
        let mut db = SignatureDb::new();
        db.insert(&crate::analysis::analyze_bytes(PAYLOAD).sha256, "Test.Realtime");
        let scanner = Scanner::new(db, ScanConfig::default());
        let monitor = RealtimeMonitor::start(&[dir.path().to_path_buf()], vec![], scanner, move |d| {
            sink.lock().unwrap().push(d)
        })
        .unwrap();
        // O ReadDirectoryChangesW é armado de forma assíncrona.
        std::thread::sleep(Duration::from_millis(300));

        std::fs::write(dir.path().join("limpo.txt"), b"apenas texto").unwrap();
        std::fs::write(dir.path().join("amostra.bin"), PAYLOAD).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        while found.lock().unwrap().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        drop(monitor);

        let found = found.lock().unwrap();
        assert_eq!(found.len(), 1, "apenas a amostra deve ser relatada");
        assert_eq!(found[0].verdict, Verdict::Malicious);
        assert!(found[0].path.ends_with("amostra.bin"));
    }
}
