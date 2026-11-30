//! Chave WireGuard do dispositivo.
//!
//! Gerada no primeiro uso e guardada em `%ProgramData%\TKV\vpn\device.key`,
//! cifrada com DPAPI da conta SYSTEM e numa pasta acessível só a SYSTEM e
//! Administradores. A chave privada nunca sai do serviço nem vai para logs.

use std::fs;
use std::io;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::winsec::{dpapi_protect, dpapi_unprotect};

const FILE: &str = "device.key";

pub struct DeviceKey {
    private: [u8; 32],
    public: [u8; 32],
}

impl DeviceKey {
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self::from_private(bytes))
    }

    fn from_private(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret).to_bytes();
        // `StaticSecret` aplica o "clamping" do X25519; guardamos a forma final.
        Self { private: secret.to_bytes(), public }
    }

    pub fn private_bytes(&self) -> [u8; 32] {
        self.private
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    pub fn public_base64(&self) -> String {
        B64.encode(self.public)
    }

    pub fn load_or_create(dir: &Path) -> io::Result<Self> {
        let path = dir.join(FILE);
        if path.is_file() {
            let plain = dpapi_unprotect(&fs::read(&path)?)?;
            let bytes: [u8; 32] = plain
                .as_slice()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "arquivo de chave corrompido"))?;
            return Ok(Self::from_private(bytes));
        }
        let key = Self::generate()?;
        let tmp = dir.join(format!("{FILE}.tmp"));
        fs::write(&tmp, dpapi_protect(&key.private)?)?;
        fs::rename(&tmp, &path)?;
        Ok(key)
    }
}

impl Drop for DeviceKey {
    fn drop(&mut self) {
        // Zera a chave privada da memória.
        for b in self.private.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

pub fn decode_key(b64: &str) -> io::Result<[u8; 32]> {
    let v = B64
        .decode(b64.trim())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "chave pública do servidor inválida"))?;
    v.as_slice()
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "chave pública do servidor inválida"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_matches_known_vector() {
        // RFC 7748, seção 6.1 (chave privada de Alice).
        let a = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let k = DeviceKey::from_private(a);
        assert_eq!(k.public_bytes(), hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    }

    #[test]
    fn persisted_key_roundtrips_with_dpapi() {
        let dir = std::env::temp_dir().join(format!("tkv-key-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let a = DeviceKey::load_or_create(&dir).unwrap();
        let b = DeviceKey::load_or_create(&dir).unwrap();
        assert_eq!(a.public_bytes(), b.public_bytes());
        // O arquivo não contém a chave em texto puro.
        let raw = fs::read(dir.join(FILE)).unwrap();
        assert!(!raw.windows(32).any(|w| w == a.private_bytes()));
        fs::remove_dir_all(&dir).unwrap();
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
}
