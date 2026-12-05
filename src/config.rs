use crate::{
    inference::Provider,
    quota::{self, TenantQuota},
};
use anyhow::{bail, Context, Result};
use std::{collections::HashMap, net::SocketAddr, path::PathBuf, time::Duration};

#[derive(Clone)]
pub struct Config {
    pub fc_bin: PathBuf,
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub work: PathBuf,
    pub evidence: PathBuf,
    pub cgroup_root: PathBuf,
    pub reaper_interval: Duration,
    pub bind: SocketAddr,
    pub max_concurrent: usize,
    pub providers: Vec<Provider>,
    pub default_quota: TenantQuota,
    pub tenants: HashMap<String, TenantQuota>,
    pub callback_url: Option<String>,
}

impl Config {
    pub fn quota(&self, tenant: &str) -> &TenantQuota {
        self.tenants.get(tenant).unwrap_or(&self.default_quota)
    }
}

impl Config {
    pub fn load() -> Result<Self> {
        let root = std::env::current_dir().context("current dir")?;
        let art = root.join(".artifacts");
        let fc_bin = std::env::var("FC_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|_| art.join("release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64"));
        let kernel = std::env::var("FC_KERNEL")
            .map(PathBuf::from)
            .unwrap_or_else(|_| art.join("vmlinux-6.1.188"));
        let rootfs = std::env::var("FC_ROOTFS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| art.join("rootfs.ext4"));
        let work = std::env::var("HACKINFRA_WORK")
            .or_else(|_| std::env::var("FC_SPIKE_WORK"))
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp/opencode/hackinfra"));
        let evidence = std::env::var("HACKINFRA_EVIDENCE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| art.join("evidence"));
        let cgroup_root = std::env::var("HACKINFRA_CGROUP")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/sys/fs/cgroup"));
        let reaper_interval = Duration::from_millis(
            std::env::var("HACKINFRA_REAPER_MS")
                .unwrap_or_else(|_| "15000".into())
                .parse()
                .context("HACKINFRA_REAPER_MS must be a number")?,
        );
        let bind = std::env::var("BIND")
            .unwrap_or_else(|_| "127.0.0.1:8080".into())
            .parse()
            .context("BIND must be host:port")?;
        let max_concurrent = std::env::var("MAX_CONCURRENT")
            .unwrap_or_else(|_| "1".into())
            .parse()
            .context("MAX_CONCURRENT must be a number")?;

        for (name, path) in [
            ("Firecracker", &fc_bin),
            ("kernel", &kernel),
            ("rootfs", &rootfs),
        ] {
            if !path.exists() {
                bail!(
                    "{name} not found at {}. Run scripts/fetch-artifacts.sh and scripts/build-rootfs.sh",
                    path.display()
                );
            }
        }

        let api_key = std::env::var("INFERENCE_API_KEY").ok();
        let model = std::env::var("INFERENCE_MODEL").unwrap_or_else(|_| "mock".into());
        let providers = std::env::var("INFERENCE_PROVIDERS")
            .unwrap_or_default()
            .split(',')
            .filter(|url| !url.trim().is_empty())
            .enumerate()
            .map(|(index, url)| Provider {
                name: format!("provider-{}", index + 1),
                url: url.trim().to_string(),
                api_key: api_key.clone(),
                model: model.clone(),
            })
            .collect();

        let default_quota = TenantQuota {
            max_concurrent: env_u64("TENANT_MAX_CONCURRENT", 2)
                .try_into()
                .context("TENANT_MAX_CONCURRENT is too large")?,
            tokens_per_window: env_u64("TENANT_TOKENS_PER_WINDOW", 10_000_000),
            window_seconds: env_u64("TENANT_WINDOW_SECONDS", 86_400),
            evidence_bytes: env_u64("TENANT_EVIDENCE_BYTES", 512 * 1024 * 1024),
        };
        let tenants = quota::load_tenants(
            std::env::var("HACKINFRA_TENANTS")
                .ok()
                .map(PathBuf::from)
                .as_deref(),
        )?;
        let callback_url = std::env::var("HACKINFRA_EVENT_WEBHOOK")
            .ok()
            .filter(|url| !url.trim().is_empty())
            .map(|url| url.trim().to_string());
        if let Some(url) = &callback_url {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                bail!("HACKINFRA_EVENT_WEBHOOK must use http or https");
            }
        }

        Ok(Self {
            fc_bin,
            kernel,
            rootfs,
            work,
            evidence,
            cgroup_root,
            reaper_interval,
            bind,
            max_concurrent,
            providers,
            default_quota,
            tenants,
            callback_url,
        })
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}
