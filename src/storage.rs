use anyhow::{bail, Context, Result};
use aws_sdk_s3::{
    config::{BehaviorVersion, Credentials, Region},
    presigning::PresigningConfig,
    primitives::ByteStream,
    Client,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

type HmacSha256 = Hmac<Sha256>;

const PRESIGN_SECONDS: u64 = 900;

#[derive(Clone)]
pub struct EvidenceStore {
    inner: Arc<Backend>,
}

enum Backend {
    Fs(FsStore),
    S3(S3Store),
}

struct FsStore {
    root: PathBuf,
    base_url: String,
    secret: Vec<u8>,
}

struct S3Store {
    client: Client,
    bucket: String,
}

impl EvidenceStore {
    pub fn from_env(default_root: &Path) -> Result<Self> {
        let endpoint = env_any(&["S3_ENDPOINT", "AWS_ENDPOINT_URL", "ENDPOINT"]);
        let bucket = env_any(&["S3_BUCKET", "AWS_BUCKET", "BUCKET"]);
        if let (Some(endpoint), Some(bucket)) = (endpoint, bucket) {
            let access = env_any(&["S3_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID", "ACCESS_KEY_ID"])
                .context("S3 access key is required")?;
            let secret = env_any(&[
                "S3_SECRET_ACCESS_KEY",
                "AWS_SECRET_ACCESS_KEY",
                "SECRET_ACCESS_KEY",
            ])
            .context("S3 secret key is required")?;
            let region =
                env_any(&["S3_REGION", "AWS_REGION", "REGION"]).unwrap_or_else(|| "auto".into());
            let config = aws_sdk_s3::Config::builder()
                .behavior_version(BehaviorVersion::latest())
                .region(Region::new(region))
                .endpoint_url(endpoint)
                .credentials_provider(Credentials::new(access, secret, None, None, "env"))
                .force_path_style(false)
                .build();
            return Ok(Self {
                inner: Arc::new(Backend::S3(S3Store {
                    client: Client::from_conf(config),
                    bucket,
                })),
            });
        }

        let root = std::env::var("HACKINFRA_EVIDENCE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| default_root.to_path_buf());
        std::fs::create_dir_all(&root)
            .with_context(|| format!("create evidence root {}", root.display()))?;
        let base_url = std::env::var("PUBLIC_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8080".into())
            .trim_end_matches('/')
            .to_string();
        let secret = std::env::var("EVIDENCE_SECRET")
            .or_else(|_| std::env::var("API_TOKEN"))
            .unwrap_or_else(|_| "dev-evidence-secret".into());
        Ok(Self {
            inner: Arc::new(Backend::Fs(FsStore {
                root,
                base_url,
                secret: secret.into_bytes(),
            })),
        })
    }

    pub fn key(tenant: &str, investigation: &str, name: &str) -> String {
        format!("evidence/{tenant}/{investigation}/{name}")
    }

    pub async fn presign_put(&self, key: &str) -> Result<String> {
        match &*self.inner {
            Backend::Fs(fs) => {
                let expires = crate::job::now_ms() + PRESIGN_SECONDS * 1000;
                let hex_key = hex(key.as_bytes());
                let payload = format!("{expires}.{hex_key}");
                let mut mac = HmacSha256::new_from_slice(&fs.secret)?;
                mac.update(payload.as_bytes());
                let sig = hex(&mac.finalize().into_bytes());
                Ok(format!(
                    "{}/internal/v1/uploads/{expires}.{hex_key}.{sig}",
                    fs.base_url
                ))
            }
            Backend::S3(s3) => {
                let request = s3
                    .client
                    .put_object()
                    .bucket(&s3.bucket)
                    .key(key)
                    .presigned(PresigningConfig::expires_in(Duration::from_secs(
                        PRESIGN_SECONDS,
                    ))?)
                    .await
                    .with_context(|| format!("presign upload {key}"))?;
                Ok(request.uri().to_string())
            }
        }
    }

    pub async fn presign_get(&self, key: &str) -> Result<Option<String>> {
        match &*self.inner {
            Backend::Fs(_) => Ok(None),
            Backend::S3(s3) => {
                let request = s3
                    .client
                    .get_object()
                    .bucket(&s3.bucket)
                    .key(key)
                    .presigned(PresigningConfig::expires_in(Duration::from_secs(
                        PRESIGN_SECONDS,
                    ))?)
                    .await
                    .with_context(|| format!("presign download {key}"))?;
                Ok(Some(request.uri().to_string()))
            }
        }
    }

    pub async fn get(&self, key: &str) -> Result<Vec<u8>> {
        match &*self.inner {
            Backend::Fs(fs) => {
                let path = safe_path(&fs.root, key)?;
                tokio::fs::read(&path)
                    .await
                    .with_context(|| format!("read {}", path.display()))
            }
            Backend::S3(s3) => {
                let object = s3
                    .client
                    .get_object()
                    .bucket(&s3.bucket)
                    .key(key)
                    .send()
                    .await
                    .with_context(|| format!("download {key}"))?;
                Ok(object.body.collect().await?.into_bytes().to_vec())
            }
        }
    }

    pub async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<()> {
        match &*self.inner {
            Backend::Fs(fs) => {
                let path = safe_path(&fs.root, key)?;
                if let Some(parent) = path.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::write(&path, bytes)
                    .await
                    .with_context(|| format!("write {}", path.display()))
            }
            Backend::S3(s3) => {
                s3.client
                    .put_object()
                    .bucket(&s3.bucket)
                    .key(key)
                    .body(ByteStream::from(bytes))
                    .send()
                    .await
                    .with_context(|| format!("upload {key}"))?;
                Ok(())
            }
        }
    }

    /// Store a filesystem upload token. Returns (key, bytes left until expiry).
    pub fn upload_token(&self, token: &str) -> Result<String> {
        let Backend::Fs(fs) = &*self.inner else {
            bail!("upload tokens are only used by the filesystem backend");
        };
        let mut parts = token.split('.');
        let expires: u64 = parts
            .next()
            .context("upload token without expiry")?
            .parse()
            .context("invalid upload token expiry")?;
        let hex_key = parts.next().context("upload token without key")?;
        let signature = parts.next().context("upload token without signature")?;
        if parts.next().is_some() || expires < crate::job::now_ms() {
            bail!("upload token expired");
        }
        let key = String::from_utf8(hex_decode(hex_key)?).context("upload key is not UTF-8")?;
        let mut mac = HmacSha256::new_from_slice(&fs.secret)?;
        mac.update(format!("{expires}.{hex_key}").as_bytes());
        let expected = hex(&mac.finalize().into_bytes());
        if !constant_time_eq(expected.as_bytes(), signature.as_bytes()) {
            bail!("upload token signature mismatch");
        }
        safe_path(&fs.root, &key)?;
        Ok(key)
    }

    pub async fn write_upload(&self, key: &str, bytes: Vec<u8>) -> Result<()> {
        self.put(key, bytes).await
    }
}

fn env_any(names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        std::env::var(name)
            .ok()
            .filter(|value| !value.trim().is_empty())
    })
}

fn safe_path(root: &Path, key: &str) -> Result<PathBuf> {
    if key.is_empty()
        || key.starts_with('/')
        || key.split('/').any(|part| part == ".." || part.is_empty())
    {
        bail!("unsafe evidence key {key:?}");
    }
    Ok(root.join(key))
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
        let text = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(text, 16)?);
    }
    Ok(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_tokens_round_trip() {
        let store = EvidenceStore {
            inner: Arc::new(Backend::Fs(FsStore {
                root: std::env::temp_dir(),
                base_url: "http://localhost".into(),
                secret: b"secret".to_vec(),
            })),
        };
        let key = "evidence/acme/inv-1/manifest.json";
        let url = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(store.presign_put(key))
            .unwrap();
        let token = url.rsplit('/').next().unwrap();
        assert_eq!(store.upload_token(token).unwrap(), key);
        assert!(store.upload_token(&format!("{token}0")).is_err());
    }
}
