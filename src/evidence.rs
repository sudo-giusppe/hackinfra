use crate::job::Sandbox;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};

pub const EVIDENCE_IMAGE_MIB: u64 = 16;
const MAX_FILES: usize = 256;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 4;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Artifact {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ControlEvent {
    pub at_ms: u64,
    pub command: String,
    pub reply: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct NetworkPolicy {
    pub default_action: String,
    pub allowed: Vec<String>,
    pub blocked: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TokenSummary {
    pub used: u64,
    pub budget: u64,
    pub calls: u32,
    pub exhausted: bool,
    pub provider: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Manifest {
    pub investigation_id: String,
    pub tenant_id: String,
    pub target: serde_json::Value,
    pub finding: Option<serde_json::Value>,
    pub network_policy: NetworkPolicy,
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    pub boot_ms: u64,
    pub rootfs_sha256: Option<String>,
    pub init_sha256: Option<String>,
    pub evidence_image_sha256: String,
    pub control_log_sha256: String,
    pub tokens: TokenSummary,
    pub artifacts: Vec<Artifact>,
    pub report: Option<serde_json::Value>,
    pub sandbox: Sandbox,
}

pub fn create_image(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create evidence dir {}", parent.display()))?;
    }
    let _ = fs::remove_file(path);
    let file = fs::File::create(path)
        .with_context(|| format!("create evidence image {}", path.display()))?;
    file.set_len(EVIDENCE_IMAGE_MIB * 1024 * 1024)?;
    drop(file);

    let out = Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-L", "evidence", "-m", "0"])
        .arg("-O")
        .arg("^has_journal")
        .arg(path)
        .output()
        .context("run mke2fs for evidence image")?;
    if !out.status.success() {
        bail!(
            "mke2fs failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub fn extract(image: &Path, out_dir: &Path) -> Result<Vec<Artifact>> {
    let image = image
        .canonicalize()
        .with_context(|| format!("resolve evidence image {}", image.display()))?;
    fs::create_dir_all(out_dir)
        .with_context(|| format!("create artifact dir {}", out_dir.display()))?;
    let mut artifacts = Vec::new();
    let mut budget = MAX_BYTES;
    walk(&image, "/", out_dir, 0, &mut artifacts, &mut budget)?;
    artifacts.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(artifacts)
}

fn walk(
    image: &Path,
    dir: &str,
    out_dir: &Path,
    depth: usize,
    artifacts: &mut Vec<Artifact>,
    budget: &mut u64,
) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("evidence directory nesting is too deep at {dir}");
    }
    for entry in list(image, dir)? {
        let relative = if dir == "/" {
            entry.name.clone()
        } else {
            format!("{}/{}", dir.trim_start_matches('/'), entry.name)
        };
        let absolute = format!("/{relative}");
        match entry.kind {
            EntryKind::Dir => {
                fs::create_dir_all(out_dir.join(&relative))?;
                walk(image, &absolute, out_dir, depth + 1, artifacts, budget)?;
            }
            EntryKind::File => {
                if artifacts.len() >= MAX_FILES {
                    bail!("evidence contains more than {MAX_FILES} files");
                }
                let dest = out_dir.join(&relative);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                dump(image, &absolute, &dest)?;
                let bytes = fs::metadata(&dest)?.len();
                if bytes > *budget {
                    bail!("evidence exceeds the {MAX_BYTES} byte collection limit");
                }
                *budget -= bytes;
                artifacts.push(Artifact {
                    name: relative,
                    bytes,
                    sha256: sha256_file(&dest)?,
                });
            }
            EntryKind::Other => {}
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    Dir,
    File,
    Other,
}

struct Entry {
    name: String,
    kind: EntryKind,
}

fn list(image: &Path, dir: &str) -> Result<Vec<Entry>> {
    let request = format!("ls -l {dir}");
    let out = Command::new("debugfs")
        .args(["-R", &request])
        .arg(image)
        .output()
        .with_context(|| format!("list evidence dir {dir}"))?;
    if !out.status.success() {
        bail!(
            "debugfs {request} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let mut entries = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let Ok(mode) = u32::from_str_radix(fields[1], 8) else {
            continue;
        };
        let name = fields[fields.len() - 1].to_string();
        if name == "." || name == ".." || name == "lost+found" {
            continue;
        }
        if !safe_name(&name) {
            // The guest is untrusted; ignore names that could escape the
            // extraction directory or confuse the debugfs command parser.
            continue;
        }
        let kind = match mode & 0o170000 {
            0o040000 => EntryKind::Dir,
            0o100000 => EntryKind::File,
            _ => EntryKind::Other,
        };
        entries.push(Entry { name, kind });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

fn dump(image: &Path, source: &str, dest: &Path) -> Result<()> {
    let parent = dest
        .parent()
        .context("evidence destination without parent directory")?;
    let file_name = dest
        .file_name()
        .and_then(|name| name.to_str())
        .context("evidence destination without a UTF-8 file name")?;
    let request = format!("dump {source} {file_name}");
    let out = Command::new("debugfs")
        .args(["-R", &request])
        .arg(image)
        .current_dir(parent)
        .output()
        .with_context(|| format!("extract evidence file {source}"))?;
    if !out.status.success() || !dest.exists() {
        bail!(
            "debugfs {request} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

pub fn write_control_log(dir: &Path, events: &[ControlEvent]) -> Result<String> {
    fs::create_dir_all(dir)?;
    let mut data = String::new();
    for event in events {
        data.push_str(&serde_json::to_string(event)?);
        data.push('\n');
    }
    let path = dir.join("control.log");
    fs::write(&path, data.as_bytes())?;
    Ok(sha256_bytes(data.as_bytes()))
}

pub fn write_manifest(dir: &Path, manifest: &Manifest) -> Result<(PathBuf, String)> {
    let path = dir.join("manifest.json");
    let bytes = serde_json::to_vec_pretty(manifest)?;
    fs::write(&path, &bytes)?;
    let sha = sha256_bytes(&bytes);
    fs::write(
        dir.join("manifest.sha256"),
        format!("{sha}  manifest.json\n"),
    )?;
    Ok((path, sha))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        fs::File::open(path).with_context(|| format!("open {} for hashing", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex(hasher.finalize().as_slice()))
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes).as_slice())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_value() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn names_reject_traversal() {
        assert!(safe_name("report.json"));
        assert!(!safe_name("../report.json"));
        assert!(!safe_name("a/b"));
        assert!(!safe_name(""));
        assert!(!safe_name("a b"));
    }
}
