use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

/// Conservative storage reservation for one investigation: evidence image is
/// ephemeral, but the manifest, control log and artifacts must fit.
pub const EVIDENCE_JOB_ESTIMATE: u64 = 8 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TenantQuota {
    pub max_concurrent: usize,
    pub tokens_per_window: u64,
    pub window_seconds: u64,
    pub evidence_bytes: u64,
}

impl Default for TenantQuota {
    fn default() -> Self {
        Self {
            max_concurrent: 2,
            tokens_per_window: 10_000_000,
            window_seconds: 86_400,
            evidence_bytes: 512 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub active: usize,
    pub tokens: u64,
    pub evidence_bytes: u64,
}

pub fn check(
    tenant: &str,
    quota: &TenantQuota,
    usage: &Usage,
    requested_tokens: u64,
) -> Result<(), String> {
    if usage.active >= quota.max_concurrent {
        return Err(format!(
            "tenant {tenant} concurrency quota exceeded: {} active (max {})",
            usage.active, quota.max_concurrent
        ));
    }
    let tokens = usage.tokens.saturating_add(requested_tokens);
    if tokens > quota.tokens_per_window {
        return Err(format!(
            "tenant {tenant} token quota exceeded: {tokens} of {} in the current window",
            quota.tokens_per_window
        ));
    }
    let evidence = usage.evidence_bytes.saturating_add(EVIDENCE_JOB_ESTIMATE);
    if evidence > quota.evidence_bytes {
        return Err(format!(
            "tenant {tenant} evidence quota exceeded: {evidence} of {} bytes including the next job",
            quota.evidence_bytes
        ));
    }
    Ok(())
}

pub fn load_tenants(path: Option<&Path>) -> anyhow::Result<HashMap<String, TenantQuota>> {
    let Some(path) = path else {
        return Ok(HashMap::new());
    };
    let bytes = fs::read(path)
        .map_err(|err| anyhow::anyhow!("read tenant quotas {}: {err}", path.display()))?;
    let tenants: HashMap<String, TenantQuota> = serde_json::from_slice(&bytes)
        .map_err(|err| anyhow::anyhow!("parse tenant quotas {}: {err}", path.display()))?;
    for (tenant, quota) in &tenants {
        if tenant.is_empty()
            || tenant.len() > 64
            || !tenant
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            anyhow::bail!("invalid tenant id in quotas: {tenant:?}");
        }
        if quota.max_concurrent == 0
            || quota.tokens_per_window == 0
            || quota.window_seconds == 0
            || quota.evidence_bytes == 0
        {
            anyhow::bail!("tenant {tenant} has a zero quota");
        }
    }
    Ok(tenants)
}

pub fn dir_bytes(path: &Path) -> u64 {
    let mut total = 0;
    walk(path, &mut total);
    total
}

fn walk(path: &Path, total: &mut u64) {
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            walk(&entry.path(), total);
        } else if meta.is_file() {
            *total = total.saturating_add(meta.len());
        }
    }
}

pub fn tenant_dir(root: &Path, tenant: &str) -> PathBuf {
    root.join(tenant)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrency_is_rejected_first() {
        let quota = TenantQuota {
            max_concurrent: 1,
            ..TenantQuota::default()
        };
        let usage = Usage {
            active: 1,
            ..Usage::default()
        };
        let err = check("acme", &quota, &usage, 10).unwrap_err();
        assert!(err.contains("concurrency"));
    }

    #[test]
    fn token_and_evidence_limits_apply() {
        let mut quota = TenantQuota {
            max_concurrent: 4,
            tokens_per_window: 100,
            window_seconds: 60,
            evidence_bytes: 10 * 1024,
        };
        let usage = Usage {
            active: 0,
            tokens: 90,
            evidence_bytes: 0,
        };
        assert!(check("acme", &quota, &usage, 20)
            .unwrap_err()
            .contains("token"));
        quota.evidence_bytes = 4 * 1024;
        assert!(check("acme", &quota, &usage, 5)
            .unwrap_err()
            .contains("evidence"));
    }

    #[test]
    fn dir_bytes_sums_files() {
        let base = std::env::temp_dir().join(format!("hackinfra-quota-{}", std::process::id()));
        fs::create_dir_all(base.join("a")).unwrap();
        fs::write(base.join("a/one"), b"1234").unwrap();
        fs::write(base.join("two"), b"12").unwrap();
        assert_eq!(dir_bytes(&base), 6);
        let _ = fs::remove_dir_all(&base);
    }
}
