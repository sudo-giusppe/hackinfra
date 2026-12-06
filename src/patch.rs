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
    git_base(&root)?;
    let prompt = code_prompt(job, finding, &root, &files);
    let (content, _tokens, _provider) =
        inference::complete_provider(providers, &prompt, 2048).await?;
    let mut applied = false;
    if let Some(edits) = parse_edits(&content) {
        if apply_edits(&root, &edits) {
            applied = true;
        }
    }
    if !applied {
        // Fallback for models that ignore the JSON contract and return a diff.
        if let Some(diff) = extract_diff(&content) {
            let diff = sanitize_diff(&diff);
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
            if check.status.success() {
                let apply = Command::new("git")
                    .args([
                        "apply",
                        "--recount",
                        patch_path.to_str().unwrap_or("candidate.patch"),
                    ])
                    .current_dir(&root)
                    .output()?;
                if apply.status.success() {
                    applied = true;
                }
            }
            if !applied {
                eprintln!(
                    "patch: candidate does not apply: {}",
                    String::from_utf8_lossy(&check.stderr).trim()
                );
            }
        }
    }
    if !applied {
        return Ok(None);
    }
    let add = Command::new("git")
        .args(["add", "-A"])
        .current_dir(&root)
        .output()?;
    if !add.status.success() {
        return Ok(None);
    }
    let diff = Command::new("git")
        .args(["diff", "--cached", "--binary"])
        .current_dir(&root)
        .output()?;
    if !diff.status.success() {
        return Ok(None);
    }
    let diff = String::from_utf8_lossy(&diff.stdout).to_string();
    if diff.trim().is_empty() {
        return Ok(None);
    }
    let artifacts = evidence_dir.join("artifacts");
    fs::create_dir_all(&artifacts)?;
    fs::write(artifacts.join("patch.diff"), &diff)?;
    Ok(Some(diff))
}

fn git_base(root: &Path) -> Result<()> {
    let run = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "HackInfra")
            .env("GIT_AUTHOR_EMAIL", "hackinfra@localhost")
            .env("GIT_COMMITTER_NAME", "HackInfra")
            .env("GIT_COMMITTER_EMAIL", "hackinfra@localhost")
            .output()
    };
    let _ = run(&["init", "-q"]);
    let add = run(&["add", "-A"])?;
    if !add.status.success() {
        anyhow::bail!("git add base failed");
    }
    let commit = run(&["commit", "-q", "-m", "hackinfra base"])?;
    if !commit.status.success() {
        anyhow::bail!("git commit base failed");
    }
    Ok(())
}

fn parse_edits(content: &str) -> Option<Vec<serde_json::Value>> {
    let start = content.find('{')?;
    let end = content.rfind('}')?;
    let value: serde_json::Value = serde_json::from_str(&content[start..=end]).ok()?;
    if let Some(files) = value.get("files").and_then(|v| v.as_array()) {
        let mut edits = Vec::new();
        for file in files {
            let path = file.get("path")?.as_str()?.to_string();
            if let Some(items) = file.get("edits").and_then(|v| v.as_array()) {
                for item in items {
                    let mut item = item.clone();
                    item["path"] = serde_json::Value::String(path.clone());
                    edits.push(item);
                }
            }
            if let Some(content) = file.get("content").and_then(|v| v.as_str()) {
                edits.push(serde_json::json!({"path": path, "content": content}));
            }
        }
        if !edits.is_empty() {
            return Some(edits);
        }
    }
    if let Some(edits) = value.get("edits").and_then(|v| v.as_array()) {
        if !edits.is_empty() {
            return Some(edits.clone());
        }
    }
    None
}

fn apply_edits(root: &Path, edits: &[serde_json::Value]) -> bool {
    let mut changed = false;
    for edit in edits {
        let Some(path) = edit.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        if path.starts_with('/') || path.contains("..") {
            continue;
        }
        let file = root.join(path);
        if let Some(content) = edit.get("content").and_then(|v| v.as_str()) {
            if fs::write(&file, content).is_ok() {
                changed = true;
            }
            continue;
        }
        let (Some(find), Some(replace)) = (
            edit.get("find").and_then(|v| v.as_str()),
            edit.get("replace").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        if find.is_empty() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&file) else {
            eprintln!("patch: edit file not found: {path}");
            continue;
        };
        if !text.contains(find) {
            eprintln!("patch: edit find not found in {path}");
            continue;
        }
        let updated = text.replacen(find, replace, 1);
        if fs::write(&file, updated).is_ok() {
            changed = true;
        }
    }
    changed
}

fn sanitize_diff(diff: &str) -> String {
    let mut out = String::new();
    let mut in_hunk = false;
    for line in diff.lines() {
        if line.starts_with("@@") {
            in_hunk = true;
            out.push_str(line);
        } else if line.starts_with("diff --git")
            || line.starts_with("index ")
            || line.starts_with("--- ")
            || line.starts_with("+++ ")
            || line.starts_with("new file")
            || line.starts_with("deleted file")
        {
            in_hunk = false;
            out.push_str(line);
        } else if in_hunk && line.is_empty() {
            out.push(' ');
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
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
        "Eres un ingeniero de seguridad. Propón un parche real y mínimo.\n\
         Devuelve SOLO JSON válido, sin markdown ni explicaciones:\n\
         {{\"files\":[{{\"path\":\"ruta/relativa\",\"edits\":[{{\"find\":\"texto exacto existente\",\"replace\":\"texto nuevo\"}}]}}]}}\n\
         Usa rutas y fragmentos exactos del código. Si necesitas reemplazar el archivo completo usa content.\n\
         No inventes archivos ni rutas.\n\n\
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_structured_edits() {
        let text = r#"```json
        {"files":[{"path":"src/app.ts","edits":[{"find":"return x;","replace":"return y;"}]}]}
        ```"#;
        let edits = parse_edits(text).unwrap();
        assert_eq!(edits.len(), 1);
        assert_eq!(edits[0]["path"], "src/app.ts");
    }

    #[test]
    fn applies_edits_to_temp_file() {
        let dir = std::env::temp_dir().join(format!("hackinfra-edit-{}", Uuid::new_v4()));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/app.ts"), "return x;").unwrap();
        let edits = vec![serde_json::json!({
            "path": "src/app.ts",
            "find": "return x;",
            "replace": "return y;"
        })];
        assert!(apply_edits(&dir, &edits));
        assert_eq!(
            fs::read_to_string(dir.join("src/app.ts")).unwrap(),
            "return y;"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn repairs_blank_context_lines() {
        let diff = "diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1,3 +1,3 @@\n line1\n\n-line3\n+line3x\n";
        let fixed = sanitize_diff(diff);
        assert!(fixed.contains("\n \n"));
    }
}
