//! Vetor de atributos para Machine Learning.
//!
//! Esta é a ÚNICA implementação dos atributos: o treino em Python lê o CSV
//! gerado por `tkv features`, e o scanner usa a mesma função na hora de
//! aplicar o modelo. Assim, treino e uso nunca divergem.
//!
//! Ao mudar a lista, incremente [`FEATURE_VERSION`] e treine o modelo de novo.

use crate::analysis::FileFacts;
use crate::pe::PeInfo;

pub const FEATURE_VERSION: u32 = 1;

pub const FEATURE_NAMES: [&str; 20] = [
    "size_log",
    "entropy",
    "num_sections",
    "max_section_entropy",
    "min_section_entropy",
    "mean_section_entropy",
    "num_exec_sections",
    "num_wx_sections",
    "max_exec_virtual_raw_ratio",
    "num_imported_dlls",
    "num_imported_functions",
    "num_suspicious_imports",
    "is_dll",
    "is_64",
    "is_dotnet",
    "has_certificate",
    "entry_in_exec_section",
    "entry_in_last_section",
    "has_packer_section",
    "timestamp_zero",
];

/// Funções frequentemente usadas por malware (individualmente comuns também
/// em software legítimo; aqui entram apenas como contagem).
const SUSPICIOUS_IMPORTS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "SetThreadContext",
    "QueueUserAPC",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "CryptEncrypt",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "AdjustTokenPrivileges",
    "OpenProcessToken",
    "LoadLibraryA",
    "GetProcAddress",
];

const PACKER_PREFIXES: &[&str] = &[
    "upx", ".aspack", ".adata", ".mpress", ".themida", ".winlice", ".vmp", "pec2", ".petite",
    ".nsp", ".enigma",
];

fn b(v: bool) -> f64 {
    if v {
        1.0
    } else {
        0.0
    }
}

/// Extrai o vetor de atributos de um executável PE.
pub fn extract(facts: &FileFacts, pe: &PeInfo) -> [f64; FEATURE_NAMES.len()] {
    let entropies: Vec<f64> = pe
        .sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| s.entropy)
        .collect();
    let (max_e, min_e, mean_e) = if entropies.is_empty() {
        (0.0, 0.0, 0.0)
    } else {
        (
            entropies.iter().cloned().fold(f64::MIN, f64::max),
            entropies.iter().cloned().fold(f64::MAX, f64::min),
            entropies.iter().sum::<f64>() / entropies.len() as f64,
        )
    };

    // Seções executáveis muito maiores na memória do que no disco
    // indicam código descompactado em tempo de execução.
    let max_ratio = pe
        .sections
        .iter()
        .filter(|s| s.executable)
        .map(|s| s.virtual_size as f64 / (s.raw_size.max(1) as f64))
        .fold(0.0, f64::max)
        .min(1000.0);

    let dlls: std::collections::HashSet<&str> =
        pe.imports.iter().map(|i| i.dll.as_str()).collect();
    let suspicious = SUSPICIOUS_IMPORTS
        .iter()
        .filter(|f| pe.imports_function(f))
        .count();

    let has_packer = pe.sections.iter().any(|s| {
        let n = s.name.to_ascii_lowercase();
        PACKER_PREFIXES.iter().any(|p| n.starts_with(p))
    });

    let entry_exec = pe
        .entry_section
        .map(|i| pe.sections[i].executable)
        .unwrap_or(false);
    let entry_last = pe.entry_section.is_some()
        && pe.entry_section == pe.sections.len().checked_sub(1)
        && pe.sections.len() > 1;

    [
        ((facts.size + 1) as f64).ln(),
        facts.entropy,
        pe.sections.len() as f64,
        max_e,
        min_e,
        mean_e,
        pe.sections.iter().filter(|s| s.executable).count() as f64,
        pe.sections
            .iter()
            .filter(|s| s.executable && s.writable)
            .count() as f64,
        max_ratio,
        dlls.len() as f64,
        pe.imports.len() as f64,
        suspicious as f64,
        b(pe.is_dll),
        b(pe.is_64),
        b(pe.is_dotnet),
        b(pe.has_certificate),
        b(entry_exec),
        b(entry_last),
        b(has_packer),
        b(pe.timestamp == 0),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::analyze_bytes;
    use crate::pe::{ImportInfo, SectionInfo};

    #[test]
    fn extracts_expected_values() {
        let facts = analyze_bytes(&[0u8; 1023]);
        let pe = PeInfo {
            is_64: true,
            is_dll: false,
            timestamp: 0,
            entry_point: 0x1010,
            entry_section: Some(1),
            sections: vec![
                SectionInfo {
                    name: "UPX0".into(),
                    virtual_address: 0x1000,
                    virtual_size: 0x8000,
                    raw_size: 0,
                    entropy: 0.0,
                    executable: true,
                    writable: true,
                },
                SectionInfo {
                    name: "UPX1".into(),
                    virtual_address: 0x9000,
                    virtual_size: 0x1000,
                    raw_size: 0x1000,
                    entropy: 7.9,
                    executable: true,
                    writable: true,
                },
            ],
            imports: vec![
                ImportInfo { dll: "kernel32.dll".into(), function: "LoadLibraryA".into() },
                ImportInfo { dll: "kernel32.dll".into(), function: "GetProcAddress".into() },
            ],
            has_certificate: false,
            is_dotnet: false,
        };
        let f = extract(&facts, &pe);
        let get = |name: &str| f[FEATURE_NAMES.iter().position(|n| *n == name).unwrap()];

        assert!((get("size_log") - 1024f64.ln()).abs() < 1e-12);
        assert_eq!(get("num_sections"), 2.0);
        assert_eq!(get("max_section_entropy"), 7.9);
        assert_eq!(get("min_section_entropy"), 7.9, "seções vazias são ignoradas");
        assert_eq!(get("num_wx_sections"), 2.0);
        // 0x8000 / 1 seria 32768; o valor é limitado a 1000 para não distorcer o modelo.
        assert_eq!(get("max_exec_virtual_raw_ratio"), 1000.0);
        assert_eq!(get("num_imported_dlls"), 1.0);
        assert_eq!(get("num_suspicious_imports"), 2.0);
        assert_eq!(get("entry_in_last_section"), 1.0);
        assert_eq!(get("has_packer_section"), 1.0);
        assert_eq!(get("timestamp_zero"), 1.0);
    }
}
