use crate::inference::Provider;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;

#[derive(Clone)]
pub struct Config {
    pub fc_bin: PathBuf,
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub work: PathBuf,
    pub evidence: PathBuf,
    pub cgroup_root: PathBuf,
    pub net_mode: String,
    pub corpus: Option<std::sync::Arc<crate::corpus::CorpusIndex>>,
    pub providers: Vec<Provider>,
    pub model_scan: String,
    pub model_investigation: String,
}

impl Config {
    pub fn providers_for(&self, kind: crate::job::JobKind) -> Vec<Provider> {
        let model = match kind {
            crate::job::JobKind::Scan => &self.model_scan,
            crate::job::JobKind::Investigation => &self.model_investigation,
        };
        self.providers
            .iter()
            .cloned()
            .map(|mut provider| {
                provider.model = model.clone();
                provider
            })
            .collect()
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

        // "isolated" (default) gives every VM its own network namespace.
        // "shared" uses the runner network namespace, for deployments that
        // already isolate the runner (container, dedicated netns).
        let net_mode = std::env::var("HACKINFRA_NET_MODE").unwrap_or_else(|_| "isolated".into());
        let api_key = std::env::var("INFERENCE_API_KEY").ok();
        let model = std::env::var("INFERENCE_MODEL").unwrap_or_else(|_| "mock".into());
        let model_scan = std::env::var("INFERENCE_MODEL_SCAN").unwrap_or_else(|_| model.clone());
        let model_investigation =
            std::env::var("INFERENCE_MODEL_INVESTIGATION").unwrap_or_else(|_| model.clone());
        eprintln!("inference models: scan={model_scan} investigation={model_investigation}");
        let corpus_path = std::env::var("HACKINFRA_CORPUS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| root.join("corpus.json"));
        let corpus = if corpus_path.exists() {
            match crate::corpus::CorpusIndex::load(&corpus_path) {
                Ok(index) => {
                    eprintln!(
                        "corpus loaded: {} entries from {}",
                        index.len(),
                        corpus_path.display()
                    );
                    Some(std::sync::Arc::new(index))
                }
                Err(err) => {
                    eprintln!("corpus disabled: {err:#}");
                    None
                }
            }
        } else {
            None
        };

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

        Ok(Self {
            fc_bin,
            kernel,
            rootfs,
            work,
            evidence,
            cgroup_root,
            net_mode,
            corpus,
            providers,
            model_scan,
            model_investigation,
        })
    }
}
