//! Hybrid scan agent: deterministic HTTP/TLS crawl + optional Mistral triage.
//! Runs inside the guest and writes findings.json/report.json/scan.log to /evidence.

use anyhow::Context;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use url::Url;

const AF_VSOCK: i32 = 40;
const VMADDR_CID_HOST: u32 = 2;
const INFERENCE_PORT: u32 = 5000;
const CORPUS_PORT: u32 = 5001;
const MAX_PAGES: usize = 60;
const MAX_BODY: usize = 512 * 1024;

#[repr(C)]
struct SockaddrVm {
    svm_family: u16,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

struct Http {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

struct Page {
    path: String,
    status: u16,
    content_type: String,
    bytes: usize,
    forms: usize,
}

struct Finding {
    fingerprint: String,
    title: String,
    severity: String,
    cwe: Option<String>,
    port: u16,
    path: String,
    impact: String,
    fix_note: String,
    evidence: String,
    validated: bool,
    context_request: Option<Value>,
}

struct CorpusEntry {
    tags: Value,
    guidance: String,
    probe_paths: Vec<String>,
}

impl CorpusEntry {
    fn matches(&self, selected: &HashSet<String>) -> bool {
        self.tags
            .as_array()
            .map(|tags| {
                tags.iter()
                    .filter_map(Value::as_str)
                    .any(|tag| selected.contains(tag))
            })
            .unwrap_or(false)
    }
}

fn load_corpus(tags: &HashSet<String>) -> Vec<CorpusEntry> {
    let mut query = serde_json::Map::new();
    query.insert("limit".into(), json!(8));
    query.insert(
        "tags".into(),
        json!(tags.iter().cloned().collect::<Vec<_>>()),
    );
    query.insert("kind".into(), json!("class"));
    if let Some(value) = vsock_json(CORPUS_PORT, &Value::Object(query)) {
        if let Some(entries) = value.get("entries").and_then(Value::as_array) {
            let parsed: Vec<CorpusEntry> = entries
                .iter()
                .filter_map(|entry| {
                    Some(CorpusEntry {
                        tags: entry.get("tags")?.clone(),
                        guidance: entry.get("guidance")?.as_str()?.to_string(),
                        probe_paths: entry
                            .get("probes")
                            .and_then(Value::as_array)
                            .map(|probes| {
                                probes
                                    .iter()
                                    .filter_map(|probe| probe.get("path")?.as_str())
                                    .filter(|path| path.starts_with('/'))
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                })
                .collect();
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    load_basic_corpus()
}

fn load_basic_corpus() -> Vec<CorpusEntry> {
    let paths: Vec<String> = match std::env::var("AGENT_CORPUS") {
        Ok(path) => vec![path],
        Err(_) => vec!["/corpus-basic.json".into(), "/corpus.json".into()],
    };
    let mut entries = Vec::new();
    for path in paths {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if let Some(array) = value.as_array() {
            for entry in array {
                if let Some(entry) = corpus_entry_from_array(entry) {
                    entries.push(entry);
                }
            }
        } else if let Some(array) = value.get("entries").and_then(Value::as_array) {
            for entry in array {
                if let Some(entry) = corpus_entry_from_object(entry) {
                    entries.push(entry);
                }
            }
        }
    }
    entries
}

fn corpus_entry_from_object(entry: &Value) -> Option<CorpusEntry> {
    Some(CorpusEntry {
        tags: entry.get("tags")?.clone(),
        guidance: entry.get("guidance")?.as_str()?.to_string(),
        probe_paths: entry
            .get("probe_paths")
            .and_then(Value::as_array)
            .map(|paths| {
                paths
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
    })
}

fn corpus_entry_from_array(entry: &Value) -> Option<CorpusEntry> {
    let category = entry.get("category")?.as_str()?;
    let title = entry.get("title").and_then(Value::as_str).unwrap_or("");
    let summary = entry.get("summary").and_then(Value::as_str).unwrap_or("");
    let prec = entry
        .get("preconditions")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .take(3)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let guidance = format!("{title}. {summary} {prec}")
        .chars()
        .take(700)
        .collect::<String>();
    let mut probe_paths = Vec::new();
    if let Some(probes) = entry
        .get("detection")
        .and_then(|value| value.get("probes"))
        .and_then(Value::as_array)
    {
        for probe in probes {
            let Some(path) = probe.get("path").and_then(Value::as_str) else {
                continue;
            };
            if path.starts_with('/')
                && !path.contains('{')
                && !path.contains('?')
                && !probe_paths.contains(&path.to_string())
            {
                probe_paths.push(path.to_string());
            }
            if probe_paths.len() >= 4 {
                break;
            }
        }
    }
    Some(CorpusEntry {
        tags: json!([category]),
        guidance,
        probe_paths,
    })
}

fn normalize_context(value: Option<&Value>) -> Option<Value> {
    let value = value?;
    let message = value.get("message")?.as_str()?.trim();
    if message.is_empty() {
        return None;
    }
    let fields = value
        .get("fields")
        .and_then(Value::as_array)
        .map(|fields| {
            fields
                .iter()
                .take(12)
                .filter_map(|field| {
                    let key = field.get("key")?.as_str()?;
                    if key.is_empty()
                        || key.len() > 64
                        || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    {
                        return None;
                    }
                    Some(json!({
                        "key": key,
                        "label": field.get("label").and_then(Value::as_str).unwrap_or(key),
                        "kind": if field.get("kind").and_then(Value::as_str) == Some("secret") { "secret" } else { "text" },
                        "required": field.get("required").and_then(Value::as_bool).unwrap_or(false),
                        "placeholder": field.get("placeholder").and_then(Value::as_str),
                        "multiline": field.get("multiline").and_then(Value::as_bool).unwrap_or(false),
                    }))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Some(json!({ "message": message, "fields": fields }))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "investigate" {
        match investigate(&args) {
            Ok(code) => std::process::exit(code),
            Err(err) => {
                eprintln!("agent investigate failed: {err:#}");
                let evidence =
                    std::env::var("AGENT_EVIDENCE").unwrap_or_else(|_| "/evidence".into());
                let _ = fs::write(
                    format!("{evidence}/scan.log"),
                    format!("investigate error={err:#}\n"),
                );
                std::process::exit(1);
            }
        }
    }
    if args.len() < 5 || args[1] != "scan" {
        eprintln!("usage: agent scan <job> <ip> <ports> [sni]");
        std::process::exit(2);
    }
    let _job = &args[2];
    let ip: IpAddr = match args[3].parse() {
        Ok(ip) => ip,
        Err(err) => {
            eprintln!("bad target ip: {err}");
            std::process::exit(2);
        }
    };
    let ports: Vec<u16> = args[4].split(',').filter_map(|p| p.parse().ok()).collect();
    let sni = args.get(5).cloned().filter(|s| !s.is_empty());
    if let Err(err) = run(ip, &ports, sni.as_deref()) {
        eprintln!("agent failed: {err:#}");
        let evidence = std::env::var("AGENT_EVIDENCE").unwrap_or_else(|_| "/evidence".into());
        let _ = fs::write(format!("{evidence}/scan.log"), format!("error={err:#}\n"));
        std::process::exit(1);
    }
}

fn run(ip: IpAddr, ports: &[u16], sni: Option<&str>) -> anyhow::Result<()> {
    let host = sni.unwrap_or("").to_string();
    let display_host = if host.is_empty() {
        ip.to_string()
    } else {
        host.clone()
    };
    let mut pages: Vec<Page> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut transcript = Vec::new();
    let mut hsts_seen: HashSet<u16> = HashSet::new();
    let mut login_form = false;
    let mut admin_protected: Option<(u16, String)> = None;
    let mut api_auth = false;
    let mut corpus_tags: HashSet<String> = HashSet::new();
    corpus_tags.insert("headers".into());
    corpus_tags.insert("api".into());
    corpus_tags.insert("web".into());
    corpus_tags.insert("secrets".into());
    corpus_tags.insert("infra".into());
    if ports.iter().any(|port| *port == 443 || *port == 8443) {
        corpus_tags.insert("tls".into());
    }
    let corpus = load_corpus(&corpus_tags);
    for path in ["/api", "/login", "/admin"] {
        if let Some(entry) = corpus
            .iter()
            .find(|entry| entry.probe_paths.contains(&path.to_string()))
        {
            let tags = entry.tags.as_array().cloned().unwrap_or_default();
            for tag in tags {
                if let Some(tag) = tag.as_str() {
                    corpus_tags.insert(tag.to_string());
                }
            }
        }
    }

    for &port in ports {
        let scheme = if port == 443 || port == 8443 {
            "https"
        } else {
            "http"
        };
        let base_host = if host.is_empty() {
            ip.to_string()
        } else {
            host.clone()
        };
        let base = format!("{scheme}://{base_host}:{port}");
        let client = client_for(&host, ip, port)?;
        let mut queue: VecDeque<String> = VecDeque::new();
        let mut seen: HashSet<String> = HashSet::new();
        for path in [
            "/",
            "/admin",
            "/login",
            "/api",
            "/api/docs",
            "/docs",
            "/swagger",
            "/robots.txt",
            "/sitemap.xml",
            "/.well-known/security.txt",
        ] {
            queue.push_back(path.to_string());
        }
        for entry in &corpus {
            if entry.matches(&corpus_tags) {
                for path in &entry.probe_paths {
                    if !seen.contains(path) {
                        queue.push_back(path.clone());
                    }
                }
            }
        }
        while let Some(path) = queue.pop_front() {
            if pages.len() >= MAX_PAGES || !seen.insert(path.clone()) {
                continue;
            }
            let url = format!("{base}{path}");
            let result = match fetch(&client, &url) {
                Ok(result) => result,
                Err(err) => {
                    transcript.push(format!("GET {url} error={err}"));
                    continue;
                }
            };
            transcript.push(format!("GET {url} status={}", result.status));
            let lower = result.body.to_ascii_lowercase();
            if lower.contains("type=\"password\"") || lower.contains("type=password") {
                login_form = true;
            }
            if matches!(result.status, 401 | 403) {
                if path.starts_with("/admin") {
                    admin_protected = Some((port, path.clone()));
                }
                if path.starts_with("/api") {
                    api_auth = true;
                }
            }
            let content_type = result
                .headers
                .get("content-type")
                .cloned()
                .unwrap_or_default();
            let forms = result.body.matches("<form").count();
            for link in extract_links(&result.body, &base, &path) {
                if queue.len() < MAX_PAGES * 3 {
                    queue.push_back(link);
                }
            }
            if content_type.contains("json")
                && (path.contains("openapi")
                    || path.contains("swagger")
                    || path.contains("api-docs"))
            {
                if let Ok(spec) = serde_json::from_str::<Value>(&result.body) {
                    if let Some(paths) = spec.get("paths").and_then(Value::as_object) {
                        for route in paths.keys().take(40) {
                            if route.starts_with('/') {
                                queue.push_back(route.clone());
                            }
                        }
                        transcript.push(format!("openapi routes={}", paths.len()));
                    }
                }
            }
            if content_type.contains("javascript") || path.ends_with(".js") {
                let routes = extract_js_routes(&result.body);
                if !routes.is_empty() {
                    transcript.push(format!("js routes={}", routes.len()));
                }
                for route in routes.into_iter().take(40) {
                    queue.push_back(route);
                }
            }
            pages.push(Page {
                path: path.clone(),
                status: result.status,
                content_type: content_type.clone(),
                bytes: result.body.len(),
                forms,
            });

            if result.status == 200
                && (path.starts_with("/admin")
                    || path.starts_with("/debug")
                    || path.starts_with("/actuator")
                    || path.starts_with("/manager"))
            {
                findings.push(Finding {
                    fingerprint: format!("admin-exposed-{port}-{path}"),
                    title: format!(
                        "Endpoint administrativo expuesto en {display_host}:{port}{path}"
                    ),
                    severity: "high".into(),
                    cwe: Some("CWE-287".into()),
                    port,
                    path: path.clone(),
                    impact: "El endpoint responde 200 sin autenticación aparente".into(),
                    fix_note: "Exigir autenticación y limitar el endpoint a redes autorizadas"
                        .into(),
                    evidence: format!("GET {url} -> 200"),
                    validated: true,
                    context_request: None,
                });
            }
            if result.status == 200 && is_sensitive_file(&path) {
                findings.push(Finding {
                    fingerprint: format!("sensitive-file-{port}-{path}"),
                    title: format!("Archivo sensible expuesto: {path}"),
                    severity: "medium".into(),
                    cwe: Some("CWE-538".into()),
                    port,
                    path: path.clone(),
                    impact: "El archivo de metadatos o configuración es accesible públicamente"
                        .into(),
                    fix_note: "Bloquear el archivo en el servidor web".into(),
                    evidence: format!("GET {url} -> 200; {} bytes", result.body.len()),
                    validated: true,
                    context_request: None,
                });
            }
            if scheme == "https"
                && result.status < 500
                && !result.headers.contains_key("strict-transport-security")
                && hsts_seen.insert(port)
            {
                findings.push(Finding {
                    fingerprint: format!("missing-hsts-{port}"),
                    title: "HSTS ausente".into(),
                    severity: "low".into(),
                    cwe: Some("CWE-319".into()),
                    port,
                    path: path.clone(),
                    impact: "El navegador puede aceptar una conexión HTTP downgrade".into(),
                    fix_note: "Enviar Strict-Transport-Security en todas las respuestas HTTPS"
                        .into(),
                    evidence: format!("GET {url}: header Strict-Transport-Security ausente"),
                    validated: true,
                    context_request: None,
                });
            }
        }
    }

    if let (true, Some((port, path))) = (login_form, admin_protected.clone()) {
        findings.push(Finding {
            fingerprint: format!("admin-auth-required-{port}"),
            title: format!("Acceso administrativo sin validar en {display_host}:{port}{path}"),
            severity: "low".into(),
            cwe: Some("CWE-287".into()),
            port,
            path: path.clone(),
            impact: "El panel pide autenticacion; falta una cuenta para confirmar si un usuario comun accede a datos de otros clientes".into(),
            fix_note: "Verificar autorizacion por rol y principio de menor privilegio".into(),
            evidence: format!("GET {display_host}:{port}{path}; login form presente; requiere cuenta de prueba"),
            validated: false,
            context_request: Some(json!({
                "message": "Encontre un panel administrativo protegido y un formulario de login. Necesito una cuenta de prueba para verificar si un usuario comun puede acceder a datos que no le corresponden.",
                "fields": [
                    {"key": "username", "label": "Usuario de prueba", "kind": "text", "required": true, "placeholder": "qa@empresa.test"},
                    {"key": "password", "label": "Contrasena", "kind": "secret", "required": true},
                    {"key": "notes", "label": "Notas para el agente", "kind": "text", "required": false, "multiline": true}
                ]
            })),
        });
    }

    if let Ok(content) = infer(&inventory_prompt(
        &display_host,
        &pages,
        &corpus,
        &corpus_tags,
    )) {
        transcript.push(format!("infer bytes={}", content.len()));
        if let Some(values) = parse_llm_findings(&content) {
            // The model only sees the inventory, so its suggestions stay
            // "needs_review" and must reference a path we actually observed.
            for value in values.into_iter().take(5) {
                let Some(title) = value.get("title").and_then(Value::as_str) else {
                    continue;
                };
                let path = value.get("path").and_then(Value::as_str).unwrap_or("/");
                let Some(page) = pages.iter().find(|p| p.path == path) else {
                    transcript.push(format!("llm path not in inventory: {path}"));
                    continue;
                };
                let port = value
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok())
                    .or_else(|| ports.first().copied())
                    .unwrap_or(443);
                let severity = match value.get("severity").and_then(Value::as_str) {
                    Some("critical" | "high" | "medium" | "low") => {
                        value["severity"].as_str().unwrap().to_string()
                    }
                    _ => "medium".to_string(),
                };
                findings.push(Finding {
                    fingerprint: format!("agent-{port}-{}", sanitize(path)),
                    title: title.to_string(),
                    severity,
                    cwe: value.get("cwe").and_then(Value::as_str).map(str::to_owned),
                    port,
                    path: path.to_string(),
                    impact: value
                        .get("impact")
                        .and_then(Value::as_str)
                        .unwrap_or("Requiere validación manual")
                        .to_string(),
                    fix_note: value
                        .get("fix_note")
                        .and_then(Value::as_str)
                        .unwrap_or("Revisar y corregir el endpoint")
                        .to_string(),
                    evidence: format!(
                        "model triage on observed {} status {} (manual validation required)",
                        path, page.status
                    ),
                    validated: false,
                    context_request: normalize_context(value.get("context_request")),
                });
            }
        }
    }

    findings.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    findings.dedup_by(|a, b| a.fingerprint == b.fingerprint);
    let findings_value: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "fingerprint": f.fingerprint,
                "title": f.title,
                "severity": f.severity,
                "cwe": f.cwe,
                "cve": null,
                "port": f.port,
                "path": f.path,
                "file_path": null,
                "impact": f.impact,
                "fix_note": f.fix_note,
                "validation": {
                    "status": if f.validated { "confirmed" } else { "needs_review" },
                    "checks": [{"name": "http_probe", "status": if f.validated { "passed" } else { "pending" }, "evidence": f.evidence}]
                },
                "context_request": f.context_request,
                "evidence": f.evidence,
            })
        })
        .collect();
    let report = json!({
        "kind": "scan",
        "target": display_host,
        "agent": true,
        "endpoints": pages.len(),
        "findings": findings_value.len(),
        "auth_signal": login_form || admin_protected.is_some() || api_auth,
        "corpus": corpus_tags.iter().cloned().collect::<Vec<_>>(),
        "corpus_entries": corpus.len(),
        "simulated": false,
    });
    let evidence = std::env::var("AGENT_EVIDENCE").unwrap_or_else(|_| "/evidence".into());
    fs::create_dir_all(&evidence)?;
    fs::write(
        format!("{evidence}/findings.json"),
        serde_json::to_vec_pretty(&findings_value)?,
    )?;
    fs::write(
        format!("{evidence}/report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    fs::write(format!("{evidence}/scan.log"), transcript.join("\n") + "\n")?;
    println!("scan-ok findings={}", findings_value.len());
    Ok(())
}

fn investigate(args: &[String]) -> anyhow::Result<i32> {
    let _job = args.get(2).map(String::as_str).unwrap_or("investigation");
    let ip: IpAddr = args.get(3).context("ip")?.parse()?;
    let ports: Vec<u16> = args
        .get(4)
        .context("ports")?
        .split(',')
        .filter_map(|value| value.parse().ok())
        .collect();
    let hostname = args.get(5).map(String::as_str).unwrap_or("");
    let proxy_ip = args.get(6).map(String::as_str).unwrap_or("");
    let scheme = args.get(7).map(String::as_str).unwrap_or("http");
    let user_ref = args.get(8).map(String::as_str).unwrap_or("");
    let pass_ref = args.get(9).map(String::as_str).unwrap_or("");
    let login_url = args.get(10).map(String::as_str).unwrap_or("");
    let port = ports.first().copied().unwrap_or(80);
    let display = if hostname.is_empty() {
        ip.to_string()
    } else {
        hostname.to_string()
    };
    let base = format!("{scheme}://{display}:{port}");
    let direct = client_for(hostname, ip, port)?;
    let proxy = if proxy_ip.is_empty() {
        None
    } else {
        Some(format!("http://{proxy_ip}:8088"))
    };
    let mut transcript = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut cookies = false;
    let mut auth_signal = false;

    let login_page = direct
        .get(format!("{base}/login"))
        .send()
        .ok()
        .filter(|response| response.status().is_success())
        .or_else(|| direct.get(format!("{base}/")).send().ok());
    let mut discovered = Vec::new();
    let (login_path, user_field, pass_field) = login_page
        .map(|response| {
            let body = response.text().unwrap_or_default();
            let lower = body.to_ascii_lowercase();
            if lower.contains("type=password") || lower.contains("type=\"password\"") {
                auth_signal = true;
            }
            for link in extract_links(&body, &base, "/") {
                discovered.push(link);
            }
            for route in extract_js_routes(&body) {
                discovered.push(route);
            }
            let action = extract_form_action(&body).unwrap_or_else(|| "/login".into());
            let user = extract_input_name(&body, "text").unwrap_or_else(|| "username".into());
            let pass = extract_input_name(&body, "password").unwrap_or_else(|| "password".into());
            (action, user, pass)
        })
        .unwrap_or_else(|| ("/login".into(), "username".into(), "password".into()));
    for candidate in [
        "/app.js",
        "/main.js",
        "/openapi.json",
        "/api/openapi.json",
        "/swagger.json",
        "/v3/api-docs",
    ] {
        if let Ok(response) = direct.get(format!("{base}{candidate}")).send() {
            if response.status().is_success() {
                let body = response.text().unwrap_or_default();
                if candidate.ends_with(".js") {
                    discovered.extend(extract_js_routes(&body));
                } else if let Ok(spec) = serde_json::from_str::<Value>(&body) {
                    if let Some(paths) = spec.get("paths").and_then(Value::as_object) {
                        for route in paths.keys().take(40) {
                            discovered.push(route.clone());
                        }
                    }
                }
            }
        }
    }

    if let Some(proxy) = &proxy {
        if !user_ref.is_empty() && !pass_ref.is_empty() {
            let mut login = json!({
                "target": base,
                "login_path": login_path,
                "user_value": user_ref,
                "pass_ref": pass_ref,
                "user_field": user_field,
                "pass_field": pass_field,
            });
            if !login_url.is_empty() {
                login["mode"] = json!("json");
                login["login_url"] = json!(login_url);
            }
            let response = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()?
                .post(format!("{proxy}/__hackinfra/login"))
                .json(&login)
                .send()?;
            let value: Value = response.json().unwrap_or_else(|_| json!({"ok": false}));
            cookies = value.get("ok").and_then(Value::as_bool).unwrap_or(false);
            transcript.push(format!("login ok={cookies}"));
        }
    }

    let mut paths = vec![
        "/admin".to_string(),
        "/dashboard".to_string(),
        "/api".to_string(),
        "/api/v1".to_string(),
        "/api/users/1".to_string(),
        "/api/users/2".to_string(),
        "/api/accounts/1".to_string(),
        "/api/accounts/2".to_string(),
    ];
    if let Some(corpus) = vsock_json(
        CORPUS_PORT,
        &json!({"kind":"class","categories":["api"],"limit":5}),
    ) {
        if let Some(entries) = corpus.get("entries").and_then(Value::as_array) {
            for entry in entries {
                if let Some(probes) = entry.get("probes").and_then(Value::as_array) {
                    for probe in probes {
                        if let Some(path) = probe.get("path").and_then(Value::as_str) {
                            if path.starts_with('/') && !path.contains('{') && !path.contains('?') {
                                paths.push(path.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    paths.extend(discovered.into_iter().filter(|path| {
        path.starts_with('/')
            && path.len() < 120
            && !path.contains('{')
            && !path.contains('?')
            && !path.contains("//")
    }));
    paths.sort();
    paths.dedup();

    let proxy_client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()?;
    if pass_ref.is_empty() {
        for path in paths.iter().filter(|path| {
            let path = path.to_ascii_lowercase();
            path.contains("login") || path.contains("auth") || path.contains("session")
        }) {
            let url = format!("{base}{path}");
            if let Ok(response) = direct
                .post(&url)
                .header("content-type", "application/json")
                .body("{}")
                .send()
            {
                if matches!(response.status().as_u16(), 400 | 401 | 422) {
                    auth_signal = true;
                    transcript.push(format!(
                        "POST {url} status={} auth-signal",
                        response.status().as_u16()
                    ));
                }
            }
        }
    }
    let mut results: Vec<(String, u16, usize, String)> = Vec::new();
    for path in &paths {
        let url = format!("{base}{path}");
        let response = if let Some(proxy) = &proxy {
            proxy_client
                .get(format!("{proxy}/"))
                .header("x-hackinfra-target", &url)
                .send()
        } else {
            direct.get(&url).send()
        };
        let Ok(response) = response else {
            transcript.push(format!("GET {url} error"));
            continue;
        };
        let status = response.status().as_u16();
        if matches!(status, 401 | 403) {
            auth_signal = true;
        }
        let body = response.text().unwrap_or_default();
        transcript.push(format!("GET {url} status={status} bytes={}", body.len()));
        results.push((path.clone(), status, body.len(), body));
    }

    if cookies {
        let mut admin_reported = false;
        for (path, status, bytes, body) in &results {
            if !admin_reported
                && *status == 200
                && (path.starts_with("/admin") || path.starts_with("/dashboard"))
                && !body.is_empty()
            {
                admin_reported = true;
                findings.push(Finding {
                    fingerprint: format!("auth-admin-{}", sanitize(path)),
                    title: "Panel administrativo accesible con usuario comun".into(),
                    severity: "high".into(),
                    cwe: Some("CWE-285".into()),
                    port,
                    path: path.clone(),
                    impact:
                        "Un usuario autenticado sin privilegios accede a una ruta administrativa"
                            .into(),
                    fix_note:
                        "Aplicar autorizacion por rol en el servidor, no solo ocultar la ruta"
                            .into(),
                    evidence: format!(
                        "GET {base}{path} con sesion de usuario comun -> 200; {bytes} bytes"
                    ),
                    validated: true,
                    context_request: None,
                });
            }
        }
        for pair in [
            ("/api/users/1", "/api/users/2"),
            ("/api/accounts/1", "/api/accounts/2"),
        ] {
            let a = results.iter().find(|(path, _, _, _)| path == pair.0);
            let b = results.iter().find(|(path, _, _, _)| path == pair.1);
            if let (Some((_, 200, size_a, body_a)), Some((_, 200, size_b, body_b))) = (a, b) {
                if body_a != body_b && !body_a.is_empty() && !body_b.is_empty() {
                    findings.push(Finding {
                        fingerprint: format!("possible-idor-{}", sanitize(pair.0)),
                        title: "Posible IDOR en recurso de usuario".into(),
                        severity: "medium".into(),
                        cwe: Some("CWE-639".into()),
                        port,
                        path: pair.0.into(),
                        impact: "Dos identificadores distintos devuelven contenido distinto con la misma sesion".into(),
                        fix_note: "Verificar que el recurso pertenece al usuario autenticado".into(),
                        evidence: format!(
                            "{} -> 200 {} bytes; {} -> 200 {} bytes",
                            pair.0, size_a, pair.1, size_b
                        ),
                        validated: false,
                        context_request: None,
                    });
                }
            }
        }
    }

    findings.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    findings.dedup_by(|a, b| a.fingerprint == b.fingerprint);
    let findings_value: Vec<Value> = findings
        .iter()
        .map(|finding| {
            json!({
                "fingerprint": finding.fingerprint,
                "title": finding.title,
                "severity": finding.severity,
                "cwe": finding.cwe,
                "port": finding.port,
                "path": finding.path,
                "impact": finding.impact,
                "fix_note": finding.fix_note,
                "validation": {
                    "status": if finding.validated { "confirmed" } else { "needs_review" },
                    "checks": [{"name": "authenticated_probe", "status": if finding.validated { "passed" } else { "pending" }, "evidence": finding.evidence}]
                },
                "evidence": finding.evidence,
            })
        })
        .collect();
    let report = json!({
        "kind": "investigation",
        "target": display,
        "authenticated": cookies,
        "auth_signal": auth_signal,
        "endpoints": results.len(),
        "findings": findings_value.len(),
    });
    let evidence = std::env::var("AGENT_EVIDENCE").unwrap_or_else(|_| "/evidence".into());
    fs::create_dir_all(&evidence)?;
    fs::write(
        format!("{evidence}/findings.json"),
        serde_json::to_vec_pretty(&findings_value)?,
    )?;
    fs::write(
        format!("{evidence}/report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    fs::write(format!("{evidence}/scan.log"), transcript.join("\n") + "\n")?;
    println!("investigate-ok findings={}", findings_value.len());
    Ok(if auth_signal && pass_ref.is_empty() {
        42
    } else {
        0
    })
}

fn extract_form_action(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let pos = lower.find("action=")?;
    let rest = &body[pos + 7..];
    let quote = rest.chars().next()?;
    if quote == '"' || quote == '\'' {
        let end = rest[1..].find(quote)?;
        Some(rest[1..1 + end].to_string())
    } else {
        Some(unquoted_value(rest))
    }
}

fn unquoted_value(rest: &str) -> String {
    rest.split(|c: char| c.is_whitespace() || c == '>')
        .next()
        .unwrap_or("")
        .to_string()
}

fn extract_input_name(body: &str, kind: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let needle = format!("type=\"{kind}\"");
    let alt = format!("type={kind}");
    let pos = lower.find(&needle).or_else(|| lower.find(&alt))?;
    let start = lower[..pos].rfind("<input")?;
    let tag = &body[start..pos + needle.len().max(alt.len())];
    let tag_lower = tag.to_ascii_lowercase();
    let name_pos = tag_lower.find("name=")?;
    let rest = &tag[name_pos + 5..];
    let quote = rest.chars().next()?;
    if quote == '"' || quote == '\'' {
        let end = rest[1..].find(quote)?;
        Some(rest[1..1 + end].to_string())
    } else {
        Some(unquoted_value(rest))
    }
}

fn client_for(host: &str, ip: IpAddr, port: u16) -> anyhow::Result<reqwest::blocking::Client> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::limited(3));
    if !host.is_empty() {
        builder = builder.resolve(host, SocketAddr::new(ip, port));
    }
    Ok(builder.build()?)
}

fn fetch(client: &reqwest::blocking::Client, url: &str) -> anyhow::Result<Http> {
    let response = client.get(url).send()?;
    let status = response.status().as_u16();
    let mut headers = HashMap::new();
    for (name, value) in response.headers() {
        headers.insert(
            name.as_str().to_ascii_lowercase(),
            value.to_str().unwrap_or_default().to_string(),
        );
    }
    let mut body = String::new();
    response
        .take(MAX_BODY as u64)
        .read_to_string(&mut body)
        .unwrap_or(0);
    Ok(Http {
        status,
        headers,
        body,
    })
}

fn extract_links(body: &str, base: &str, _current: &str) -> Vec<String> {
    let mut out = Vec::new();
    for attr in ["href=\"", "src=\"", "action=\""] {
        let mut rest = body;
        while let Some(pos) = rest.find(attr) {
            rest = &rest[pos + attr.len()..];
            let Some(end) = rest.find('"') else { break };
            let value = &rest[..end];
            rest = &rest[end + 1..];
            if value.starts_with('#')
                || value.starts_with("mailto:")
                || value.starts_with("javascript:")
            {
                continue;
            }
            if let Ok(full) = Url::parse(base).and_then(|b| b.join(value)) {
                if let Ok(base_url) = Url::parse(base) {
                    if full.origin() == base_url.origin() {
                        let path = full.path().to_string();
                        if path.starts_with('/') {
                            out.push(path);
                        }
                    }
                }
            }
        }
    }
    out
}

fn is_sensitive_file(path: &str) -> bool {
    matches!(
        path,
        "/.git/config" | "/.env" | "/server-status" | "/server-info" | "/.DS_Store"
    )
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

fn inventory_prompt(
    host: &str,
    pages: &[Page],
    corpus: &[CorpusEntry],
    tags: &HashSet<String>,
) -> String {
    let inventory = pages
        .iter()
        .take(40)
        .map(|p| {
            format!(
                "{{\"path\":\"{}\",\"status\":{},\"type\":\"{}\",\"bytes\":{},\"forms\":{}}}",
                p.path, p.status, p.content_type, p.bytes, p.forms
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let guidance = corpus
        .iter()
        .filter(|entry| entry.matches(tags))
        .take(6)
        .map(|entry| entry.guidance.clone())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "Eres un analista de seguridad web. Target: {host}. Inventario: [{inventory}]. \
         Guias relevantes: {guidance} \
         Devuelve SOLO JSON: {{\"findings\":[{{\"title\":\"...\",\"severity\":\"critical|high|medium|low\",\"cwe\":\"CWE-...\",\"port\":443,\"path\":\"/...\",\"impact\":\"...\",\"fix_note\":\"...\",\"context_request\":null}}]}}. \
         Usa context_request solo si necesitas credenciales o datos del operador: {{\"message\":\"...\",\"fields\":[{{\"key\":\"username\",\"label\":\"Usuario\",\"kind\":\"text\",\"required\":true}},{{\"key\":\"password\",\"label\":\"Contrasena\",\"kind\":\"secret\",\"required\":true}}]}}. \
         No inventes rutas fuera del inventario. Máximo 5 findings."
    )
}

fn vsock_json(port: u32, request: &Value) -> Option<Value> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return None;
    }
    let addr = SockaddrVm {
        svm_family: AF_VSOCK as u16,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: VMADDR_CID_HOST,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    let ok = unsafe {
        libc::connect(
            fd,
            &addr as *const SockaddrVm as *const libc::sockaddr,
            std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
        )
    };
    if ok != 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    let timeout = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const _ as *const _,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let payload = format!("{}\n", serde_json::to_string(request).ok()?);
    unsafe {
        libc::write(fd, payload.as_ptr() as *const _, payload.len());
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut _, chunk.len()) };
        if n <= 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n as usize]);
        if buf.contains(&b'\n') {
            break;
        }
    }
    unsafe { libc::close(fd) };
    serde_json::from_slice(&buf).ok()
}

fn extract_js_routes(body: &str) -> Vec<String> {
    let mut routes = Vec::new();
    let mut quote: Option<char> = None;
    let mut current = String::new();
    for ch in body.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    if current.starts_with('/')
                        && current.len() < 120
                        && !current.contains("//")
                        && !current.contains(' ')
                        && !current.contains('$')
                        && !current.starts_with("/static")
                        && ![
                            ".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".map",
                        ]
                        .iter()
                        .any(|ext| current.ends_with(ext))
                    {
                        routes.push(current.clone());
                    }
                    current.clear();
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' || ch == '`' {
                    quote = Some(ch);
                    current.clear();
                }
            }
        }
    }
    routes.sort();
    routes.dedup();
    routes
}

fn infer(prompt: &str) -> anyhow::Result<String> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        anyhow::bail!("vsock socket");
    }
    let addr = SockaddrVm {
        svm_family: AF_VSOCK as u16,
        svm_reserved1: 0,
        svm_port: INFERENCE_PORT,
        svm_cid: VMADDR_CID_HOST,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    let ok = unsafe {
        libc::connect(
            fd,
            &addr as *const SockaddrVm as *const libc::sockaddr,
            std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
        )
    };
    if ok != 0 {
        unsafe { libc::close(fd) };
        anyhow::bail!("vsock connect");
    }
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &libc::timeval {
                tv_sec: 30,
                tv_usec: 0,
            } as *const _ as *const _,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let request = format!("{prompt}\n");
    unsafe {
        libc::write(fd, request.as_ptr() as *const _, request.len());
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut _, chunk.len()) };
        if n <= 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n as usize]);
        if buf.contains(&b'\n') {
            break;
        }
    }
    unsafe { libc::close(fd) };
    let text = String::from_utf8_lossy(&buf);
    let value: Value = serde_json::from_str(text.trim())?;
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(value
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    } else {
        anyhow::bail!(
            "inference error: {}",
            value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
        )
    }
}

fn parse_llm_findings(content: &str) -> Option<Vec<Value>> {
    let start = content.find('{')?;
    let end = content.rfind('}')?;
    let value: Value = serde_json::from_str(&content[start..=end]).ok()?;
    value.get("findings").and_then(Value::as_array).cloned()
}
