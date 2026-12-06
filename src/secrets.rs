use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Clone)]
pub struct SecretCipher {
    key: Arc<[u8; 32]>,
}

impl SecretCipher {
    pub fn from_env(api_token: &str) -> Result<Self> {
        let key = match std::env::var("SECRETS_KEY") {
            Ok(value) if !value.trim().is_empty() => {
                let bytes = hex_decode(value.trim())?;
                if bytes.len() != 32 {
                    bail!("SECRETS_KEY must be 32 bytes (64 hex characters)");
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                key
            }
            _ => {
                eprintln!("SECRETS_KEY not set; deriving the demo key from API_TOKEN");
                Sha256::digest(api_token.as_bytes()).into()
            }
        };
        Ok(Self { key: Arc::new(key) })
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<(String, String)> {
        let cipher =
            Aes256Gcm::new_from_slice(self.key.as_slice()).map_err(|err| anyhow::anyhow!(err))?;
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_bytes())
            .map_err(|_| anyhow::anyhow!("encrypt secret"))?;
        Ok((hex(&ciphertext), hex(&nonce)))
    }

    pub fn decrypt(&self, ciphertext: &str, nonce: &str) -> Result<String> {
        let ciphertext = hex_decode(ciphertext)?;
        let nonce = hex_decode(nonce)?;
        if nonce.len() != 12 {
            bail!("invalid secret nonce");
        }
        let cipher =
            Aes256Gcm::new_from_slice(self.key.as_slice()).map_err(|err| anyhow::anyhow!(err))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
            .map_err(|_| anyhow::anyhow!("decrypt secret"))?;
        String::from_utf8(plaintext).context("secret is not UTF-8")
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_decode(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 {
        bail!("invalid hex");
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for pair in bytes.chunks(2) {
        out.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let cipher = SecretCipher {
            key: Arc::new([7u8; 32]),
        };
        let (ct, nonce) = cipher.encrypt("usuario:clave").unwrap();
        assert_ne!(ct, "usuario:clave");
        assert_eq!(cipher.decrypt(&ct, &nonce).unwrap(), "usuario:clave");
    }
}
