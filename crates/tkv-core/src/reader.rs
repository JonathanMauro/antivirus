//! Leitura de arquivos com tempo limite.
//!
//! No Windows, abrir ou ler certos arquivos pode bloquear indefinidamente:
//! um *oplock* que o processo dono não libera, arquivos de sistema
//! especiais ou espaços reservados de nuvem. Uma varredura não pode parar
//! por causa de um único arquivo, então toda a E/S de conteúdo acontece numa
//! thread auxiliar. Se ela não responder a tempo, é abandonada (uma nova é
//! criada) e o arquivo entra no relatório como erro.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Mutex;
use std::time::Duration;

use crate::analysis::{analyze_file, FileFacts};
use crate::error::{Error, Result};

/// Tempo máximo para ler um arquivo (até 64 MB) ou calcular o hash de um maior.
pub const READ_TIMEOUT: Duration = Duration::from_secs(20);

/// Conteúdo obtido do disco.
pub enum Content {
    /// Arquivo pequeno o bastante para análise profunda: bytes completos.
    Bytes(Vec<u8>),
    /// Arquivo grande: apenas hash, entropia e cabeçalho (leitura em blocos).
    Facts(FileFacts),
}

struct Job {
    path: PathBuf,
    deep_max: u64,
    reply: Sender<Result<Content>>,
}

fn load(path: &Path, deep_max: u64) -> Result<Content> {
    let size = std::fs::metadata(path).map_err(|e| Error::io(path, e))?.len();
    if size <= deep_max {
        std::fs::read(path)
            .map(Content::Bytes)
            .map_err(|e| Error::io(path, e))
    } else {
        analyze_file(path).map(Content::Facts)
    }
}

fn spawn_worker() -> Option<Sender<Job>> {
    let (tx, rx): (Sender<Job>, Receiver<Job>) = mpsc::channel();
    std::thread::Builder::new()
        .name("tkv-reader".into())
        .spawn(move || {
            for job in rx {
                let _ = job.reply.send(load(&job.path, job.deep_max));
            }
        })
        .ok()?;
    Some(tx)
}

/// Leitor reutilizável (uma thread auxiliar por instância).
pub struct TimedReader {
    worker: Mutex<Option<Sender<Job>>>,
    timeout: Duration,
}

impl Default for TimedReader {
    fn default() -> Self {
        Self::new(READ_TIMEOUT)
    }
}

impl TimedReader {
    pub fn new(timeout: Duration) -> Self {
        Self {
            worker: Mutex::new(None),
            timeout,
        }
    }

    pub fn read(&self, path: &Path, deep_max: u64) -> Result<Content> {
        let mut guard = self
            .worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none() {
            *guard = spawn_worker();
        }
        let Some(worker) = guard.as_ref() else {
            // Sem como criar a thread: lê direto, sem proteção de tempo.
            return load(path, deep_max);
        };

        let (reply, answer) = mpsc::channel();
        let job = Job {
            path: path.to_path_buf(),
            deep_max,
            reply,
        };
        if worker.send(job).is_err() {
            *guard = None;
            return load(path, deep_max);
        }
        match answer.recv_timeout(self.timeout) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => {
                // A thread ficou presa neste arquivo: é abandonada e a
                // próxima leitura cria outra.
                *guard = None;
                Err(Error::io(
                    path,
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("o arquivo não respondeu em {} s", self.timeout.as_secs()),
                    ),
                ))
            }
            Err(RecvTimeoutError::Disconnected) => {
                *guard = None;
                load(path, deep_max)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_small_and_large_files() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("a.bin");
        std::fs::write(&small, vec![7u8; 100]).unwrap();
        let reader = TimedReader::default();
        assert!(matches!(reader.read(&small, 1000).unwrap(), Content::Bytes(b) if b.len() == 100));
        assert!(matches!(reader.read(&small, 10).unwrap(), Content::Facts(f) if f.size == 100));
        assert!(reader.read(&dir.path().join("nao-existe"), 10).is_err());
    }
}
