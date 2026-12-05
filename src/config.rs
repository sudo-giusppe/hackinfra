use anyhow::{bail, Context, Result};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Clone)]
pub struct Config {
    pub fc_bin: PathBuf,
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub work: PathBuf,
    pub tap: String,
    pub host_ip: String,
    pub guest_ip: String,
    pub bind: SocketAddr,
    pub max_concurrent: usize,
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

        Ok(Self {
            fc_bin,
            kernel,
            rootfs,
            work,
            tap: std::env::var("FC_TAP").unwrap_or_else(|_| "fc0".into()),
            host_ip: std::env::var("FC_HOST_IP").unwrap_or_else(|_| "172.16.0.1".into()),
            guest_ip: std::env::var("FC_GUEST_IP").unwrap_or_else(|_| "172.16.0.2".into()),
            bind,
            max_concurrent,
        })
    }

    pub fn host_prefix(&self) -> String {
        format!("{}/30", self.host_ip)
    }
}
