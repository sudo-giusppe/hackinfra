//! Generate a source patch from a local, temporary copy of the repository.
//! The real repository is never modified or tested; only the temp checkout is.

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tar::Archive;
use uuid::Uuid;

use crate::{
    inference,
    job::{Finding, Job, JobKind, ServiceRepo},
};

const MAX_FILES: usize = 6;
const MAX_BYTES: usize = 90 * 1024;

pub async fn generate(
    providers: &[inference::Provider],
    job: &Job,
    finding: &Finding,
    repo: &ServiceRepo,
    tarball: &[u8],
    evidence_dir: &Path,
) -> Result<Option<String>> {
    let Some(_) = repo.repo else { return Ok(None) };
    if providers.is_empty() {
        return Ok(None);
    }
    let work = std::env::temp_dir().join(format!("hackinfra-patch-{}", Uuid::new_v4()));
    fs::create_dir_all(&work)?;
    let result = generate_inner(providers, job, finding, tarball, evidence_dir, &work).await;
    let _ = fs::remove_dir_all(&work);
    result
}

async fn generate_inner(
    providers: &[inference::Provider],
    job: &Job,
    finding: &Finding,
    tarball: &[u8],
    evidence_dir: &Path,
    work: &Path,
) -> Result<Option<String>> {
    let mut archive = Archive::new(GzDecoder::new(tarball));
    archive.unpack(work).context("extract repo tarball")?;
    let root = first_dir(work).context("repo tarball root")?;
    let files = select_files(&root, finding);
    if files.is_empty() {
        return Ok(None);
    }
    let prompt = code_prompt(job, finding, &root, &files);
    let (content, _tokens, _provider) =
        inference::complete_provider(providers, &prompt, 2048).await?;
    let Some(diff) = extract_diff(&content) else {
        eprintln!("patch: model did not return a diff");
        return Ok(None);
    };
    let patch_path = work.join("candidate.patch");
    fs::write(&patch_path, &diff)?;
    let check = Command::new("git")
        .args([
            "apply",
            "--recount",
            "--check",
            patch_path.to_str().unwrap_or("candidate.patch"),
        ])
        .current_dir(&root)
        .output()?;
    if !check.status.success() {
        eprintln!(
            "patch: candidate does not apply: {}",
            String::from_utf8_lossy(&check.stderr).trim()
        );
        return Ok(None);
    }
    let artifacts = evidence_dir.join("artifacts");
    fs::create_dir_all(&artifacts)?;
    fs::write(artifacts.join("patch.diff"), &diff)?;
    Ok(Some(diff))
}

fn first_dir(root: &Path) -> Option<PathBuf> {
    let entry = fs::read_dir(root)
        .ok()?
        .flatten()
        .find(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))?;
    Some(entry.path())
}

fn select_files(root: &Path, finding: &Finding) -> Vec<PathBuf> {
    let mut tokens: HashSet<String> = HashSet::new();
    for value in [
        finding.title.as_deref(),
        finding.impact.as_deref(),
        finding.hint.as_deref(),
        finding.path.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        for token in value
            .to_lowercase()
            .split(|ch: char| !ch.is_alphanumeric())
            .filter(|token| token.len() >= 4)
        {
            tokens.insert(token.to_string());
        }
    }
    let mut files: Vec<(i32, u64, PathBuf)> = Vec::new();
    walk(root, root, &tokens, &mut files);
    files.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut selected = Vec::new();
    let mut bytes = 0usize;
    for (score, size, path) in files {
        if selected.len() >= MAX_FILES {
            break;
        }
        if score <= 0 && !selected.is_empty() {
            continue;
        }
        if bytes + size as usize > MAX_BYTES {
            continue;
        }
        bytes += size as usize;
        selected.push(path);
    }
    selected
}

fn walk(root: &Path, dir: &Path, tokens: &HashSet<String>, out: &mut Vec<(i32, u64, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if matches!(
                name.as_str(),
                "node_modules" | "target" | "vendor" | ".git" | "dist" | "build"
            ) {
                continue;
            }
            walk(root, &path, tokens, out);
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_lowercase();
        if !matches!(
            path.extension().and_then(|ext| ext.to_str()).unwrap_or(""),
            "rs" | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "py"
                | "go"
                | "java"
                | "rb"
                | "php"
                | "sql"
                | "yml"
                | "yaml"
                | "json"
        ) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if meta.len() > 200_000 {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let lower = text.to_lowercase();
        let mut score = 0;
        if rel.contains("auth") || rel.contains("account") || rel.contains("user") {
            score += 6;
        }
        for token in tokens {
            if lower.contains(token) {
                score += 3;
            }
        }
        out.push((score, meta.len(), path));
    }
}

fn code_prompt(_job: &Job, finding: &Finding, root: &Path, files: &[PathBuf]) -> String {
    let mut code = String::new();
    for path in files {
        let rel = path.strip_prefix(root).unwrap_or(path).display();
        if let Ok(text) = fs::read_to_string(path) {
            code.push_str(&format!("\n--- FILE: {rel} ---\n{text}\n"));
        }
    }
    format!(
        "Eres un ingeniero de seguridad. Genera un parche real para el repositorio.\n\
         Devuelve SOLO un unified diff de git, aplicable con `git apply`.\n\
         No expliques, no uses markdown, no inventes archivos.\n\
         Cambia lo minimo necesario y mantén el estilo del proyecto.\n\n\
         Hallazgo: {}\nSeveridad: {}\nCWE: {}\nImpacto: {}\nFix esperado: {}\n\n\
         Codigo relevante:\n{}\n",
        finding.title.as_deref().unwrap_or("hallazgo"),
        finding.severity.as_deref().unwrap_or("medium"),
        finding.cwe.as_deref().unwrap_or("N/A"),
        finding.impact.as_deref().unwrap_or("N/A"),
        finding.hint.as_deref().unwrap_or("N/A"),
        code
    )
}

fn extract_diff(content: &str) -> Option<String> {
    let start = content.find("diff --git")?;
    let mut diff = content[start..].to_string();
    if let Some(end) = diff.find("```") {
        diff.truncate(end);
    }
    let diff = diff.trim();
    if diff.is_empty() || !diff.contains("@@") {
        return None;
    }
    Some(format!("{diff}\n"))
}

// Keep JobKind referenced: patch generation is only used for investigations.
#[allow(dead_code)]
fn _kind(kind: JobKind) -> bool {
    matches!(kind, JobKind::Investigation)
}
