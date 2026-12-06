//! Host-side corpus index and vsock query service.
//!
//! The 20+ MB JSON corpus never enters the microVM. The runner parses it once,
//! builds exact-match indexes and serves small ranked results to the guest.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

pub const CORPUS_VSOCK_PORT: u32 = 5001;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Entry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub severity_default: String,
    #[serde(default)]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub cve: Vec<String>,
    #[serde(default)]
    pub owasp: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub detection: Option<Detection>,
    #[serde(default)]
    pub remediation: Option<Remediation>,
    #[serde(default)]
    pub database_links: Vec<DatabaseLink>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Detection {
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(default)]
    pub probes: Vec<Probe>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Probe {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Remediation {
    #[serde(default)]
    pub summary: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DatabaseLink {
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Default)]
pub struct CorpusIndex {
    entries: Vec<Entry>,
    by_id: HashMap<String, usize>,
    by_cwe: HashMap<String, Vec<usize>>,
    by_cve: HashMap<String, Vec<usize>>,
    by_tag: HashMap<String, Vec<usize>>,
    by_category: HashMap<String, Vec<usize>>,
    by_kind: HashMap<String, Vec<usize>>,
    by_severity: HashMap<String, Vec<usize>>,
    by_source: HashMap<String, Vec<usize>>,
}

impl CorpusIndex {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read corpus {}", path.display()))?;
        let mut entries: Vec<Entry> = if let Ok(array) = serde_json::from_str::<Vec<Entry>>(&text) {
            array
        } else {
            let value: Value = serde_json::from_str(&text).context("parse corpus JSON")?;
            serde_json::from_value(
                value
                    .get("entries")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(vec![])),
            )
            .context("parse corpus entries")?
        };
        // Old corpora used category as the only tag.
        for entry in &mut entries {
            if entry.kind.is_empty() {
                entry.kind = "class".into();
            }
            if entry.tags.is_empty() && !entry.category.is_empty() {
                entry.tags.push(entry.category.clone());
            }
            entry
                .tags
                .iter_mut()
                .for_each(|tag| *tag = tag.to_lowercase());
            if let Some(cwe) = &entry.cwe {
                entry.cwe = Some(cwe.to_uppercase());
            }
        }
        let mut index = Self {
            entries,
            ..Self::default()
        };
        for (i, entry) in index.entries.iter().enumerate() {
            if !entry.id.is_empty() {
                index.by_id.insert(entry.id.clone(), i);
            }
            if let Some(cwe) = &entry.cwe {
                index.by_cwe.entry(cwe.clone()).or_default().push(i);
            }
            for cve in &entry.cve {
                index.by_cve.entry(cve.clone()).or_default().push(i);
            }
            for tag in &entry.tags {
                index.by_tag.entry(tag.clone()).or_default().push(i);
            }
            index
                .by_category
                .entry(entry.category.clone())
                .or_default()
                .push(i);
            index.by_kind.entry(entry.kind.clone()).or_default().push(i);
            index
                .by_severity
                .entry(entry.severity_default.clone())
                .or_default()
                .push(i);
            for link in &entry.database_links {
                index
                    .by_source
                    .entry(link.source.to_lowercase())
                    .or_default()
                    .push(i);
            }
        }
        Ok(index)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn query(&self, query: &Value) -> Vec<Value> {
        let limit = query
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(5)
            .clamp(1, 10) as usize;
        let want = |key: &str| query.get(key).and_then(Value::as_str);
        let list = |key: &str| -> Vec<String> {
            query
                .get(key)
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|v| v.to_lowercase())
                        .collect()
                })
                .unwrap_or_default()
        };
        let id = want("id");
        let cve = want("cve").map(|v| v.to_uppercase());
        let cwe = want("cwe").map(|v| v.to_uppercase());
        let owasp = want("owasp").map(|v| v.to_uppercase());
        let kind = want("kind");
        let categories = list("categories");
        let tags = list("tags");
        let sources = list("sources");
        let text = want("text").map(|v| v.to_lowercase());
        let min_severity = want("min_severity").map(severity_rank).unwrap_or(0);
        let min_cvss = query.get("min_cvss").and_then(Value::as_f64);

        let mut candidates: Option<Vec<usize>> = None;
        let mut narrow = |set: &[usize]| {
            candidates = Some(match candidates.take() {
                None => set.to_vec(),
                Some(current) => {
                    let allowed: HashSet<usize> = set.iter().copied().collect();
                    current
                        .into_iter()
                        .filter(|index| allowed.contains(index))
                        .collect()
                }
            });
        };

        if let Some(id) = id {
            if let Some(index) = self.by_id.get(id) {
                narrow(&[*index]);
            } else {
                return Vec::new();
            }
        } else if let Some(cve) = &cve {
            let set = self.by_cve.get(cve).cloned().unwrap_or_default();
            narrow(&set);
        } else if let Some(cwe) = &cwe {
            let set = self.by_cwe.get(cwe).cloned().unwrap_or_default();
            narrow(&set);
        }
        if !tags.is_empty() {
            let mut best: Option<&Vec<usize>> = None;
            for tag in &tags {
                let Some(set) = self.by_tag.get(tag) else {
                    return Vec::new();
                };
                if best
                    .map(|current| set.len() < current.len())
                    .unwrap_or(true)
                {
                    best = Some(set);
                }
            }
            if let Some(set) = best {
                narrow(set);
                for tag in &tags {
                    let set = self.by_tag.get(tag).expect("tag checked");
                    narrow(set);
                }
            }
        }
        if !categories.is_empty() {
            let mut union = Vec::new();
            for category in &categories {
                if let Some(set) = self.by_category.get(category) {
                    union.extend(set);
                }
            }
            narrow(&union);
        }
        if let Some(kind) = kind {
            let set = self.by_kind.get(kind).cloned().unwrap_or_default();
            narrow(&set);
        }
        if !sources.is_empty() {
            let mut union = Vec::new();
            for source in &sources {
                if let Some(set) = self.by_source.get(source) {
                    union.extend(set);
                }
            }
            narrow(&union);
        }

        let candidate: Vec<usize> = candidates.unwrap_or_else(|| (0..self.entries.len()).collect());
        let text_tokens: Vec<String> = text
            .as_deref()
            .map(|text| {
                text.split(|c: char| !c.is_alphanumeric())
                    .filter(|token| token.len() >= 2)
                    .map(str::to_lowercase)
                    .collect()
            })
            .unwrap_or_default();

        let mut scored: Vec<(i32, usize)> = Vec::new();
        for index in candidate {
            let entry = &self.entries[index];
            if let Some(kind) = kind {
                if !entry.kind.eq_ignore_ascii_case(kind) {
                    continue;
                }
            }
            if let Some(cwe) = &cwe {
                if entry.cwe.as_deref() != Some(cwe.as_str()) {
                    continue;
                }
            }
            if let Some(owasp) = &owasp {
                if entry.owasp.as_deref().map(|value| value.to_uppercase()) != Some(owasp.clone()) {
                    continue;
                }
            }
            if severity_rank(&entry.severity_default) < min_severity {
                continue;
            }
            if let Some(min) = min_cvss {
                if entry.cvss.unwrap_or(0.0) < min as f32 {
                    continue;
                }
            }
            if !tags.is_empty()
                && !tags
                    .iter()
                    .all(|tag| entry.tags.iter().any(|value| value == tag))
            {
                continue;
            }
            if !sources.is_empty() {
                let source_ok = entry.database_links.iter().any(|link| {
                    sources
                        .iter()
                        .any(|source| link.source.to_lowercase() == *source)
                });
                if !source_ok {
                    continue;
                }
            }
            let haystack = format!(
                "{} {} {} {} {}",
                entry.id,
                entry.title,
                entry.tags.join(" "),
                entry.cwe.clone().unwrap_or_default(),
                entry.owasp.clone().unwrap_or_default()
            )
            .to_lowercase();
            let mut score = severity_rank(&entry.severity_default) * 10;
            score += entry.cvss.unwrap_or(0.0) as i32;
            for tag in &tags {
                if entry.tags.iter().any(|value| value == tag) {
                    score += 25;
                }
            }
            let mut text_ok = true;
            for token in &text_tokens {
                if haystack.contains(token) {
                    score += 12;
                } else {
                    text_ok = false;
                }
            }
            if !text_ok {
                continue;
            }
            scored.push((score, index));
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0));
        scored
            .into_iter()
            .take(limit)
            .map(|(_, index)| render(&self.entries[index]))
            .collect()
    }
}

fn render(entry: &Entry) -> Value {
    let probes = entry
        .detection
        .as_ref()
        .map(|detection| {
            detection
                .probes
                .iter()
                .take(5)
                .map(|probe| {
                    json!({
                        "method": probe.method,
                        "path": probe.path,
                        "note": truncate(&probe.note, 200),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let signals = entry
        .detection
        .as_ref()
        .map(|detection| {
            detection
                .signals
                .iter()
                .take(3)
                .map(|value| truncate(value, 200))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let guidance = format!(
        "{}. {} {} {}",
        truncate(&entry.title, 160),
        truncate(&entry.summary, 700),
        signals.join(" "),
        entry
            .remediation
            .as_ref()
            .map(|remediation| truncate(&remediation.summary, 400))
            .unwrap_or_default()
    );
    json!({
        "id": entry.id,
        "kind": entry.kind,
        "category": entry.category,
        "severity": entry.severity_default,
        "cvss": entry.cvss,
        "cwe": entry.cwe,
        "cve": entry.cve,
        "owasp": entry.owasp,
        "tags": entry.tags,
        "title": entry.title,
        "summary": truncate(&entry.summary, 700),
        "guidance": guidance,
        "probes": probes,
    })
}

fn truncate(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn severity_rank(value: &str) -> i32 {
    match value.to_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub struct CorpusHandle {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CorpusHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn spawn(vsock_uds: &Path, index: Arc<CorpusIndex>) -> Result<CorpusHandle> {
    let path = format!("{}_{CORPUS_VSOCK_PORT}", vsock_uds.display());
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path)
        .with_context(|| format!("bind corpus service at {path}"))?;
    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    let last_request = Arc::new(Mutex::new(String::new()));
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let index = index.clone();
                    let last_request = last_request.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle(stream, &index, &last_request).await {
                            eprintln!("corpus service: {err:#}");
                        }
                    });
                }
                Err(err) => {
                    eprintln!("corpus service accept failed: {err}");
                    break;
                }
            }
        }
    });
    Ok(CorpusHandle { task })
}

async fn handle(
    stream: UnixStream,
    index: &CorpusIndex,
    last_request: &Arc<Mutex<String>>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
        .await
        .context("corpus query timeout")??;
    if read == 0 {
        return Ok(());
    }
    let query: Value = serde_json::from_str(line.trim()).unwrap_or_else(|_| json!({}));
    // Reuse the last request when the guest only asks "again".
    let query = if query.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        serde_json::from_str(&last_request.lock().unwrap()).unwrap_or(query)
    } else {
        *last_request.lock().unwrap() = line.trim().to_string();
        query
    };
    let entries = index.query(&query);
    let body = json!({ "ok": true, "entries": entries });
    let mut out = serde_json::to_vec(&body)?;
    out.push(b'\n');
    reader.get_mut().write_all(&out).await?;
    reader.get_mut().flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexes_queries_and_ranges() {
        let text = r#"[
          {"id":"a","kind":"class","category":"api","severity_default":"high",
           "cvss":8.1,"cwe":"CWE-89","cve":[],"tags":["api","sqli"],
           "title":"SQL injection","summary":"query","detection":{"probes":[]}},
          {"id":"b","kind":"cve","category":"cve","severity_default":"critical",
           "cvss":9.8,"cwe":"CWE-89","cve":["CVE-2021-44228"],"tags":["fintech"],
           "title":"Log4Shell","summary":"jndi","detection":{"probes":[]}},
          {"id":"c","kind":"class","category":"web","severity_default":"low",
           "cvss":3.1,"cwe":"CWE-79","cve":[],"tags":["web"],"title":"XSS",
           "summary":"script","detection":{"probes":[]}}
        ]"#;
        let path = std::env::temp_dir().join(format!("corpus-test-{}.json", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let index = CorpusIndex::load(&path).unwrap();
        let critical = index.query(&json!({"min_severity":"critical"}));
        assert_eq!(critical.len(), 1);
        assert_eq!(critical[0]["id"], "b");
        let sqli = index.query(&json!({"cwe":"cwe-89","min_cvss":9.0}));
        assert_eq!(sqli.len(), 1);
        assert_eq!(sqli[0]["id"], "b");
        let tags = index.query(&json!({"tags":["fintech"]}));
        assert_eq!(tags.len(), 1);
        let text = index.query(&json!({"text":"log4shell"}));
        assert_eq!(text[0]["id"], "b");
        let _ = std::fs::remove_file(path);
    }
}
