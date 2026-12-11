use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Parser)]
#[command(name = "slopguard", about = "Never install a hallucination.")]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Scan {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        staged: bool,
        #[arg(long)]
        stdin: bool,
        #[arg(long, value_enum, default_value = "terminal")]
        format: Output,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        offline: bool,
        #[arg(long, default_value = "slopguard.toml")]
        policy: PathBuf,
    },
    Check {
        reference: String,
        #[arg(long)]
        offline: bool,
        #[arg(long, default_value = "slopguard.toml")]
        policy: PathBuf,
    },
    Serve {
        #[arg(long, default_value = "127.0.0.1:7331")]
        bind: String,
        #[arg(long, default_value = "slopguard.toml")]
        policy: PathBuf,
    },
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    Init,
}
#[derive(Subcommand)]
enum PolicyCommand {
    Validate {
        #[arg(long, default_value = "slopguard.toml")]
        path: PathBuf,
    },
}
#[derive(Clone, ValueEnum)]
enum Output {
    Terminal,
    Json,
}
#[derive(Serialize, Deserialize, Clone)]
struct Finding {
    package: String,
    ecosystem: String,
    source: String,
    line: usize,
    reference: String,
    reference_type: String,
    status: String,
    age_days: Option<i64>,
    verdict: String,
    rule: String,
    remediation: String,
}
#[derive(Clone, Deserialize)]
#[serde(default)]
struct Policy {
    minimum_package_age_days: i64,
    review_package_age_days: i64,
    block_unregistered: bool,
    fail_on_registry_unavailable: bool,
    fail_on_unresolved_identity: bool,
    denylist: Vec<String>,
    internal_dependencies: Vec<String>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            minimum_package_age_days: 7,
            review_package_age_days: 30,
            block_unregistered: true,
            fail_on_registry_unavailable: true,
            fail_on_unresolved_identity: false,
            denylist: Vec::new(),
            internal_dependencies: Vec::new(),
        }
    }
}
#[derive(Deserialize, Default)]
struct PolicyFile {
    #[serde(default)]
    policy: Policy,
}
#[derive(Serialize)]
struct Report {
    schema_version: &'static str,
    evaluated_at: DateTime<Utc>,
    findings: Vec<Finding>,
    verdict: String,
    complete: bool,
}
#[derive(Deserialize)]
struct ApiFile {
    path: String,
    content: String,
}
#[derive(Deserialize)]
struct ApiScanRequest {
    files: Vec<ApiFile>,
    #[serde(default)]
    offline: bool,
}
#[derive(Deserialize)]
struct PyPi {
    info: PyInfo,
    releases: std::collections::HashMap<String, Vec<PyFile>>,
}
#[derive(Deserialize)]
struct PyInfo {
    name: String,
    version: String,
}
#[derive(Deserialize)]
struct PyFile {
    upload_time_iso_8601: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let a = Args::parse();
    match a.command {
        Command::Init => {
            if Path::new("slopguard.toml").exists() {
                anyhow::bail!("slopguard.toml already exists; refusing to overwrite it")
            }
            fs::write(
                "slopguard.toml",
                include_str!("../../../slopguard.toml.example"),
            )?;
            println!("Created slopguard.toml");
            Ok(())
        }
        Command::Check {
            reference,
            offline,
            policy,
        } => {
            let policy = load_policy(&policy)?;
            let (eco, name) = parse_ref(&reference)?;
            let r = (
                eco.clone(),
                name.clone(),
                "command line".into(),
                1,
                reference,
                "package_reference".into(),
            );
            let f = evaluate_reference(&r, offline, &policy).await?;
            println!("{} {} {} — {}", f.verdict, eco, f.package, f.rule);
            if f.verdict == "BLOCK" {
                std::process::exit(1)
            }
            if f.verdict == "REVIEW" && review_fails(std::slice::from_ref(&f), false, &policy) {
                std::process::exit(3)
            }
            Ok(())
        }
        Command::Serve { bind, policy } => {
            let policy = load_policy(&policy)?;
            let addr: std::net::SocketAddr = bind.parse().context("invalid bind address")?;
            if !addr.ip().is_loopback() {
                anyhow::bail!("the unauthenticated API can only bind to loopback")
            }
            let app = Router::new()
                .route("/api/v1/health", get(api_health))
                .route("/api/v1/scans", post(api_scan))
                .layer(DefaultBodyLimit::max(2_000_000))
                .with_state(policy);
            let listener = tokio::net::TcpListener::bind(addr).await?;
            println!("SlopGuard API listening on http://{addr}");
            axum::serve(listener, app).await?;
            Ok(())
        }
        Command::Scan {
            path,
            staged,
            stdin,
            format,
            strict,
            offline,
            policy,
        } => {
            let policy = load_policy(&policy)?;
            let start = Instant::now();
            let inputs = if stdin {
                let mut s = String::new();
                io::stdin().read_to_string(&mut s)?;
                vec![("<stdin>".into(), s)]
            } else if staged {
                staged_files()?
            } else {
                read_tree(&path)?
            };
            let refs = extract(&inputs);
            let mut findings = Vec::new();
            let mut checked = std::collections::HashMap::<String, Finding>::new();
            for r in refs {
                let key = format!("{}:{}:{}", r.0, r.1, r.5);
                if let Some(cached) = checked.get(&key) {
                    let mut finding = cached.clone();
                    bind_reference(&mut finding, &r);
                    findings.push(finding);
                } else {
                    let finding = evaluate_reference(&r, offline, &policy).await?;
                    checked.insert(key, finding.clone());
                    findings.push(finding);
                }
            }
            let blocked = findings.iter().any(|f| f.verdict == "BLOCK");
            let review = findings.iter().any(|f| f.verdict == "REVIEW");
            let complete = scan_complete(&findings, offline);
            let report = Report {
                schema_version: "1.0",
                evaluated_at: Utc::now(),
                findings,
                verdict: if blocked {
                    "BLOCK"
                } else if review {
                    "REVIEW"
                } else {
                    "ALLOW"
                }
                .into(),
                complete,
            };
            if matches!(format, Output::Json) {
                println!("{}", serde_json::to_string_pretty(&report)?)
            } else {
                println!(
                    "SlopGuard · {} dependencies · {:.2}s",
                    report.findings.len(),
                    start.elapsed().as_secs_f32()
                );
                for f in &report.findings {
                    println!(
                        "\n{:<6} {:<5} {}  {}:{}",
                        f.verdict, f.ecosystem, f.package, f.source, f.line
                    );
                    println!("       {}", f.rule);
                    println!("       Action: {}", f.remediation);
                }
                println!(
                    "\n{} · {} references",
                    report.verdict,
                    report.findings.len()
                );
            }
            if blocked {
                std::process::exit(1)
            }
            if review && review_fails(&report.findings, strict, &policy) {
                std::process::exit(3)
            }
            Ok(())
        }
        Command::Policy {
            command: PolicyCommand::Validate { path },
        } => {
            anyhow::ensure!(
                path.exists(),
                "policy file does not exist: {}",
                path.display()
            );
            let policy = load_policy(&path)?;
            validate_policy(&policy)?;
            println!("Policy valid: {}", path.display());
            Ok(())
        }
    }
}

async fn api_health() -> Json<serde_json::Value> {
    Json(
        serde_json::json!({ "status": "ok", "service": "slopguard", "version": env!("CARGO_PKG_VERSION") }),
    )
}

async fn api_scan(
    State(policy): State<Policy>,
    Json(request): Json<ApiScanRequest>,
) -> Result<Json<Report>, StatusCode> {
    if request.files.len() > 128 || request.files.iter().any(|f| f.content.len() > 500_000) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let files: Vec<(String, String)> = request
        .files
        .into_iter()
        .map(|f| (f.path, f.content))
        .collect();
    let references = extract(&files);
    if references.len() > 256 {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let mut checked = std::collections::HashMap::<String, Finding>::new();
    let mut findings = Vec::new();
    for reference in references {
        let key = format!("{}:{}:{}", reference.0, reference.1, reference.5);
        let finding = if let Some(cached) = checked.get(&key) {
            let mut f = cached.clone();
            bind_reference(&mut f, &reference);
            f
        } else {
            match evaluate_reference(&reference, request.offline, &policy).await {
                Ok(f) => {
                    checked.insert(key, f.clone());
                    f
                }
                Err(_) => return Err(StatusCode::BAD_GATEWAY),
            }
        };
        findings.push(finding);
    }
    let blocked = findings.iter().any(|f| f.verdict == "BLOCK");
    let review = findings.iter().any(|f| f.verdict == "REVIEW");
    let complete = scan_complete(&findings, request.offline);
    Ok(Json(Report {
        schema_version: "1.0",
        evaluated_at: Utc::now(),
        findings,
        verdict: if blocked {
            "BLOCK"
        } else if review {
            "REVIEW"
        } else {
            "ALLOW"
        }
        .into(),
        complete,
    }))
}

fn scan_complete(findings: &[Finding], offline: bool) -> bool {
    !offline
        && findings.iter().all(|finding| {
            finding.status == "not_found"
                || finding.status == "approved_internal"
                || (finding.status.starts_with("exists") && finding.age_days.is_some())
        })
}

fn load_policy(path: &Path) -> Result<Policy> {
    if !path.exists() {
        return Ok(Policy::default());
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("reading policy {}", path.display()))?;
    let loaded: PolicyFile =
        toml::from_str(&text).with_context(|| format!("parsing policy {}", path.display()))?;
    validate_policy(&loaded.policy)?;
    Ok(loaded.policy)
}

fn validate_policy(policy: &Policy) -> Result<()> {
    anyhow::ensure!(
        policy.minimum_package_age_days >= 0,
        "minimum_package_age_days must be non-negative"
    );
    anyhow::ensure!(
        policy.review_package_age_days >= policy.minimum_package_age_days,
        "review_package_age_days must be at least minimum_package_age_days"
    );
    for item in policy.denylist.iter().chain(&policy.internal_dependencies) {
        let (ecosystem, name) =
            parse_ref(item).with_context(|| format!("invalid policy package reference: {item}"))?;
        anyhow::ensure!(
            !name.trim().is_empty(),
            "policy package name cannot be empty: {item}"
        );
        anyhow::ensure!(
            ecosystem == "pypi" || ecosystem == "npm",
            "unsupported policy ecosystem: {ecosystem}"
        );
    }
    Ok(())
}

fn package_key(ecosystem: &str, name: &str) -> String {
    let normalized = if ecosystem == "pypi" {
        name.to_ascii_lowercase().replace(['_', '.'], "-")
    } else {
        name.to_ascii_lowercase()
    };
    format!("{ecosystem}:{normalized}")
}

fn policy_contains(items: &[String], ecosystem: &str, name: &str) -> bool {
    let key = package_key(ecosystem, name);
    items.iter().any(|item| {
        parse_ref(item)
            .map(|(eco, pkg)| package_key(&eco, &pkg) == key)
            .unwrap_or(false)
    })
}

fn review_fails(findings: &[Finding], strict: bool, policy: &Policy) -> bool {
    strict
        || findings.iter().any(|finding| {
            (policy.fail_on_registry_unavailable
                && matches!(
                    finding.status.as_str(),
                    "unknown"
                        | "network_unavailable"
                        | "rate_limited"
                        | "registry_error"
                        | "invalid_response"
                        | "response_too_large"
                ))
                || (policy.fail_on_unresolved_identity && finding.status == "identity_unresolved")
        })
}

fn parse_ref(s: &str) -> Result<(String, String)> {
    let (e, n) = s
        .split_once(':')
        .context("use pypi:package or npm:package")?;
    let e = e.to_lowercase();
    if !["pypi", "npm"].contains(&e.as_str()) {
        anyhow::bail!("unsupported ecosystem: {e}")
    }
    Ok((e, n.to_string()))
}
fn read_tree(root: &Path) -> Result<Vec<(String, String)>> {
    let mut out = vec![];
    fn walk(p: &Path, o: &mut Vec<(String, String)>) -> Result<()> {
        for ent in fs::read_dir(p)? {
            let ent = ent?;
            let ty = ent.file_type()?;
            if ty.is_symlink() {
                continue;
            }
            let path = ent.path();
            if ty.is_dir() {
                if ![".git", "target", "node_modules", ".next", "venv"]
                    .contains(&path.file_name().unwrap_or_default().to_str().unwrap_or(""))
                {
                    walk(&path, o)?
                }
            } else if ty.is_file() && path.metadata()?.len() < 2_000_000 {
                if let Some(ext) = path.extension().and_then(|x| x.to_str()) {
                    if [
                        "py",
                        "js",
                        "jsx",
                        "ts",
                        "tsx",
                        "md",
                        "sh",
                        "toml",
                        "txt",
                        "json",
                        "yml",
                        "yaml",
                        "dockerfile",
                        "cfg",
                        "in",
                    ]
                    .contains(&ext)
                        && let Ok(s) = fs::read_to_string(&path)
                    {
                        o.push((path.display().to_string(), s));
                    }
                } else if path.file_name().is_some_and(|n| n == "Dockerfile")
                    && let Ok(s) = fs::read_to_string(&path)
                {
                    o.push((path.display().to_string(), s));
                }
            }
        }
        Ok(())
    }
    walk(root, &mut out)?;
    Ok(out)
}
fn staged_files() -> Result<Vec<(String, String)>> {
    let out = std::process::Command::new("git")
        .args([
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
        ])
        .output()
        .context("git is required for --staged")?;
    if !out.status.success() {
        anyhow::bail!("git diff failed")
    }
    let mut v = vec![];
    for p in String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|s| !s.is_empty())
    {
        let data = std::process::Command::new("git")
            .args(["show", &format!(":{p}")])
            .output()?;
        if data.status.success()
            && let Ok(s) = String::from_utf8(data.stdout)
        {
            v.push((p.into(), s));
        }
    }
    Ok(v)
}
type Reference = (String, String, String, usize, String, String);
fn python_requirement_name(spec: &str) -> Option<(String, bool)> {
    let spec = spec.trim().trim_matches(['\'', '"', ',']);
    if spec.is_empty()
        || spec.starts_with('.')
        || spec.starts_with('/')
        || spec.starts_with("file:")
    {
        return None;
    }
    if spec.starts_with("git+")
        || spec.starts_with("hg+")
        || spec.starts_with("svn+")
        || spec.starts_with("bzr+")
    {
        let name = spec.split("#egg=").nth(1)?.split(['&', '#']).next()?.trim();
        return (!name.is_empty()).then(|| (normalize_python_name(name), true));
    }
    if spec.starts_with("http:") || spec.starts_with("https:") {
        return None;
    }
    let name: String = spec
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .collect();
    if name.is_empty() {
        return None;
    }
    let direct_url = spec[name.len()..].trim_start().starts_with('@');
    Some((normalize_python_name(&name), direct_url))
}
fn normalize_python_name(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}
fn push_python_reference(
    out: &mut Vec<Reference>,
    file: &str,
    line: usize,
    spec: &str,
    default_type: &str,
) {
    if let Some((name, direct_url)) = python_requirement_name(spec) {
        let safe_reference = if direct_url {
            let kind = if ["git+", "hg+", "svn+", "bzr+"]
                .iter()
                .any(|prefix| spec.starts_with(prefix))
            {
                "VCS"
            } else {
                "direct"
            };
            format!("{name} @ [{kind} URL redacted]")
        } else {
            spec.into()
        };
        out.push((
            "pypi".into(),
            name,
            file.into(),
            line,
            safe_reference,
            if direct_url {
                "direct_url"
            } else {
                default_type
            }
            .into(),
        ));
    }
}
fn extract(files: &[(String, String)]) -> Vec<Reference> {
    let mut out = vec![];
    let py=Regex::new(r#"(?i)from\s+([A-Za-z_][A-Za-z0-9_.]*)(?:\s+import\b)?|import\s+([A-Za-z_][A-Za-z0-9_.]*)|(?:pip(?:3)?|python\s+-m\s+pip|uv(?:\s+pip)?|poetry|pipenv)\s+(?:install|add)\s+([A-Za-z0-9_.-]+)"#).unwrap();
    let js=Regex::new(r#"(?i)(?:from\s*|require\s*\(|import\s*\()\s*['\"]([^'\"]+)['\"]|(?:npm|pnpm|yarn|bun)\s+(?:install|i|add|dlx)\s+(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)"#).unwrap();
    let setup_list = Regex::new(r"(?s)install_requires\s*=\s*\[(.*?)\]").unwrap();
    let setup_string = Regex::new(r#"(['\"])([^'\"\n]+)['\"]"#).unwrap();
    let alias = [
        ("sklearn", "scikit-learn"),
        ("PIL", "Pillow"),
        ("cv2", "opencv-python"),
        ("yaml", "PyYAML"),
        ("bs4", "beautifulsoup4"),
        ("dotenv", "python-dotenv"),
        ("dateutil", "python-dateutil"),
        ("Crypto", "pycryptodome"),
    ];
    for (file, text) in files {
        let filename = Path::new(file)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if filename.starts_with("requirements") || filename == "constraints.txt" {
            for (i, line) in text.lines().enumerate() {
                let raw = line.trim();
                let raw = raw.strip_prefix("-e ").unwrap_or(raw).trim();
                let spec = if ["git+", "hg+", "svn+", "bzr+"]
                    .iter()
                    .any(|prefix| raw.starts_with(prefix))
                {
                    raw
                } else {
                    raw.split('#').next().unwrap_or("").trim()
                };
                if spec.is_empty()
                    || line.trim().starts_with('-') && !line.trim().starts_with("-e ")
                {
                    continue;
                }
                push_python_reference(&mut out, file, i + 1, spec, "manifest");
            }
            continue;
        }
        if filename == "pyproject.toml" {
            if let Ok(value) = toml::from_str::<toml::Value>(text) {
                let mut specs = Vec::<String>::new();
                if let Some(items) = value
                    .get("project")
                    .and_then(|v| v.get("dependencies"))
                    .and_then(toml::Value::as_array)
                {
                    specs.extend(
                        items
                            .iter()
                            .filter_map(toml::Value::as_str)
                            .map(str::to_owned),
                    );
                }
                if let Some(optional) = value
                    .get("project")
                    .and_then(|v| v.get("optional-dependencies"))
                    .and_then(toml::Value::as_table)
                {
                    for items in optional.values().filter_map(toml::Value::as_array) {
                        specs.extend(
                            items
                                .iter()
                                .filter_map(toml::Value::as_str)
                                .map(str::to_owned),
                        );
                    }
                }
                if let Some(poetry) = value.get("tool").and_then(|v| v.get("poetry")) {
                    for section in ["dependencies", "dev-dependencies"] {
                        if let Some(deps) = poetry.get(section).and_then(toml::Value::as_table) {
                            for (name, version) in deps {
                                if name.eq_ignore_ascii_case("python") {
                                    continue;
                                }
                                let constraint = version
                                    .as_str()
                                    .or_else(|| {
                                        version.get("version").and_then(toml::Value::as_str)
                                    })
                                    .unwrap_or("");
                                specs.push(format!("{name}{constraint}"));
                            }
                        }
                    }
                }
                if let Some(groups) = value
                    .get("dependency-groups")
                    .and_then(toml::Value::as_table)
                {
                    for items in groups.values().filter_map(toml::Value::as_array) {
                        specs.extend(
                            items
                                .iter()
                                .filter_map(toml::Value::as_str)
                                .map(str::to_owned),
                        );
                    }
                }
                for spec in specs {
                    let line = text
                        .lines()
                        .position(|line| line.contains(&spec))
                        .map(|i| i + 1)
                        .unwrap_or(1);
                    push_python_reference(&mut out, file, line, &spec, "manifest");
                }
            }
            continue;
        }
        if filename == "setup.cfg" {
            let mut in_install_requires = false;
            for (i, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with('[') {
                    in_install_requires = false;
                } else if trimmed.to_ascii_lowercase().starts_with("install_requires") {
                    in_install_requires = true;
                    if let Some((_, inline)) = trimmed.split_once('=') {
                        push_python_reference(&mut out, file, i + 1, inline.trim(), "manifest");
                    }
                } else if in_install_requires && (line.starts_with(' ') || line.starts_with('\t')) {
                    push_python_reference(&mut out, file, i + 1, trimmed, "manifest");
                } else if in_install_requires && !trimmed.is_empty() {
                    in_install_requires = false;
                }
            }
            continue;
        }
        if filename == "setup.py" {
            // Only inspect a literal install_requires list. Never import or run setup.py.
            for block in setup_list.captures_iter(text) {
                let Some(body) = block.get(1) else { continue };
                for item in setup_string.captures_iter(body.as_str()) {
                    let Some(spec) = item.get(2) else { continue };
                    let line = text[..body.start() + spec.start()]
                        .bytes()
                        .filter(|b| *b == b'\n')
                        .count()
                        + 1;
                    push_python_reference(&mut out, file, line, spec.as_str(), "manifest");
                }
            }
            continue;
        }
        if filename == "package.json" {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
                for section in [
                    "dependencies",
                    "devDependencies",
                    "peerDependencies",
                    "optionalDependencies",
                ] {
                    if let Some(deps) = value[section].as_object() {
                        for (name, version) in deps {
                            let requested = version.as_str().unwrap_or("");
                            if requested.starts_with("workspace:") || requested.starts_with("file:")
                            {
                                continue;
                            }
                            let actual = requested
                                .strip_prefix("npm:")
                                .map(|target| {
                                    if target.starts_with('@') {
                                        target
                                            .find('/')
                                            .and_then(|slash| {
                                                target[slash + 1..]
                                                    .find('@')
                                                    .map(|version| &target[..slash + 1 + version])
                                            })
                                            .unwrap_or(target)
                                    } else {
                                        target.split('@').next().unwrap_or(target)
                                    }
                                })
                                .filter(|target| !target.is_empty())
                                .unwrap_or(name);
                            out.push((
                                "npm".into(),
                                actual.into(),
                                file.clone(),
                                text.lines()
                                    .position(|line| line.contains(name))
                                    .map(|i| i + 1)
                                    .unwrap_or(1),
                                format!("{name}@{requested}"),
                                "manifest".into(),
                            ));
                        }
                    }
                }
            }
            continue;
        }
        let low = file.to_lowercase();
        let is_stdin = file == "<stdin>";
        for (i, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            let is_py = if is_stdin {
                if trimmed.starts_with('#') || trimmed.starts_with("//") {
                    continue;
                }
                !js.is_match(line) && py.is_match(line)
            } else {
                let py_file = low.ends_with(".py")
                    || low.contains("requirements")
                    || low.ends_with("pyproject.toml")
                    || low.ends_with(".toml")
                    || low.ends_with(".txt");
                if py_file && trimmed.starts_with('#') {
                    continue;
                }
                if (low.ends_with(".js")
                    || low.ends_with(".jsx")
                    || low.ends_with(".ts")
                    || low.ends_with(".tsx"))
                    && trimmed.starts_with("//")
                {
                    continue;
                }
                py_file
            };
            let eco = if is_py { "pypi" } else { "npm" };
            let re = if is_py { &py } else { &js };
            for c in re.captures_iter(line) {
                let raw = c
                    .get(1)
                    .or_else(|| c.get(2))
                    .or_else(|| c.get(3))
                    .map(|m| m.as_str())
                    .unwrap_or("")
                    .trim_matches(['\'', '"', ')', ',', ';']);
                let mut name = if eco == "npm" && raw.starts_with('@') {
                    raw.split('/').take(2).collect::<Vec<_>>().join("/")
                } else {
                    raw.split(['<', '>', '=', '!', '~', '[', '/'])
                        .next()
                        .unwrap_or(raw)
                        .trim()
                        .to_string()
                };
                if eco == "npm" {
                    if raw.starts_with('@') {
                    } else {
                        name = name.split('@').next().unwrap_or(&name).to_string();
                    }
                }
                if name.is_empty()
                    || name.starts_with('.')
                    || name.starts_with("http")
                    || name.starts_with("workspace:")
                    || name.starts_with('-')
                {
                    continue;
                }
                let is_python_import = eco == "pypi" && c.get(3).is_none();
                let mut mapped_alias = false;
                if eco == "pypi" {
                    if let Some((_, dist)) = alias.iter().find(|(imp, _)| *imp == name) {
                        name = (*dist).into();
                        mapped_alias = true;
                    }
                    name = name.to_lowercase().replace(['_', '.'], "-");
                } else if name.starts_with("node:") {
                    continue;
                }
                let is_stdlib = if eco == "pypi" {
                    [
                        "os",
                        "sys",
                        "json",
                        "re",
                        "path",
                        "fs",
                        "http",
                        "math",
                        "typing",
                        "collections",
                        "subprocess",
                        "asyncio",
                        "argparse",
                        "ast",
                        "base64",
                        "builtins",
                        "calendar",
                        "cmath",
                        "codecs",
                        "concurrent",
                        "contextlib",
                        "copy",
                        "csv",
                        "dataclasses",
                        "datetime",
                        "decimal",
                        "email",
                        "enum",
                        "functools",
                        "glob",
                        "hashlib",
                        "heapq",
                        "importlib",
                        "inspect",
                        "io",
                        "itertools",
                        "logging",
                        "multiprocessing",
                        "operator",
                        "pickle",
                        "platform",
                        "pprint",
                        "random",
                        "shutil",
                        "signal",
                        "socket",
                        "sqlite3",
                        "statistics",
                        "string",
                        "struct",
                        "tempfile",
                        "threading",
                        "time",
                        "traceback",
                        "unittest",
                        "uuid",
                        "warnings",
                        "weakref",
                    ]
                    .contains(&name.as_str())
                } else {
                    [
                        "assert",
                        "async_hooks",
                        "buffer",
                        "child_process",
                        "cluster",
                        "console",
                        "constants",
                        "crypto",
                        "dgram",
                        "diagnostics_channel",
                        "dns",
                        "domain",
                        "events",
                        "fs",
                        "http",
                        "http2",
                        "https",
                        "module",
                        "net",
                        "os",
                        "path",
                        "perf_hooks",
                        "process",
                        "punycode",
                        "querystring",
                        "readline",
                        "repl",
                        "stream",
                        "string_decoder",
                        "sys",
                        "timers",
                        "tls",
                        "trace_events",
                        "tty",
                        "url",
                        "util",
                        "v8",
                        "vm",
                        "wasi",
                        "worker_threads",
                        "zlib",
                        "test",
                    ]
                    .contains(&name.as_str())
                };
                if is_stdlib {
                    continue;
                }
                let reference_type = if is_python_import {
                    if mapped_alias {
                        "mapped_python_import"
                    } else {
                        "python_import"
                    }
                } else if c.get(3).is_some() || c.get(2).is_some() {
                    "install_command"
                } else {
                    "module_import"
                };
                out.push((
                    eco.into(),
                    name,
                    file.clone(),
                    i + 1,
                    raw.into(),
                    reference_type.into(),
                ));
            }
        }
    }
    out
}
fn bind_reference(f: &mut Finding, reference: &Reference) {
    f.source = reference.2.clone();
    f.line = reference.3;
    f.reference = reference.4.clone();
    f.reference_type = reference.5.clone();
}
async fn evaluate_reference(
    reference: &Reference,
    offline: bool,
    policy: &Policy,
) -> Result<Finding> {
    if policy_contains(&policy.denylist, &reference.0, &reference.1) {
        return Ok(reference_finding(
            reference,
            "denied",
            "BLOCK",
            "POLICY_DENYLIST: package is explicitly denied",
            "Remove the dependency or request a policy change.",
        ));
    }
    if policy_contains(&policy.internal_dependencies, &reference.0, &reference.1) {
        return Ok(reference_finding(
            reference,
            "approved_internal",
            "ALLOW",
            "Approved internal dependency; public registry lookup skipped",
            "No action required.",
        ));
    }
    if reference.5 == "python_import" {
        return Ok(reference_finding(
            reference,
            "identity_unresolved",
            "REVIEW",
            "Unresolved Python import identity; public registry lookup was skipped",
            "Confirm the import is public, local, or in the standard library, then map it to its distribution name.",
        ));
    }
    if reference.5 == "direct_url" {
        return Ok(reference_finding(
            reference,
            "unverified_direct_reference",
            "REVIEW",
            "Direct URL or VCS dependency is not verified by public package-name lookup",
            "Review the source, pin an immutable revision, and add an approved registry identity if applicable.",
        ));
    }
    let mut finding = verify(
        &reference.0,
        &reference.1,
        &reference.2,
        reference.3,
        &reference.4,
        offline,
        policy,
    )
    .await?;
    bind_reference(&mut finding, reference);
    Ok(finding)
}

fn reference_finding(
    reference: &Reference,
    status: &str,
    verdict: &str,
    rule: &str,
    remediation: &str,
) -> Finding {
    Finding {
        package: reference.1.clone(),
        ecosystem: reference.0.clone(),
        source: reference.2.clone(),
        line: reference.3,
        reference: reference.4.clone(),
        reference_type: reference.5.clone(),
        status: status.into(),
        age_days: None,
        verdict: verdict.into(),
        rule: rule.into(),
        remediation: remediation.into(),
    }
}
async fn verify(
    eco: &str,
    name: &str,
    source: &str,
    line: usize,
    reference: &str,
    offline: bool,
    policy: &Policy,
) -> Result<Finding> {
    let mut f = Finding {
        package: name.into(),
        ecosystem: eco.into(),
        source: source.into(),
        line,
        reference: reference.into(),
        reference_type: "package_reference".into(),
        status: "unknown".into(),
        age_days: None,
        verdict: "REVIEW".into(),
        rule: "Registry evidence unavailable; identity requires review".into(),
        remediation: "Verify the package name and registry availability, then retry.".into(),
    };
    if offline {
        return Ok(f);
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("slopguard/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let url = if eco == "pypi" {
        format!("https://pypi.org/pypi/{}/json", urlencoding::encode(name))
    } else {
        format!("https://registry.npmjs.org/{}", urlencoding::encode(name))
    };
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(err) => {
            f.status = "network_unavailable".into();
            f.rule = format!("Registry request failed: {}", err.without_url());
            return Ok(f);
        }
    };
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        f.status = "not_found".into();
        f.verdict = if policy.block_unregistered {
            "BLOCK"
        } else {
            "REVIEW"
        }
        .into();
        f.rule = "PACKAGE_NOT_REGISTERED: explicit package reference does not exist in the public registry".into();
        f.remediation = "Remove the reference or confirm it belongs to a private registry.".into();
        return Ok(f);
    }
    if !resp.status().is_success() {
        f.status = if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            "rate_limited"
        } else {
            "registry_error"
        }
        .into();
        f.rule = format!("Registry returned HTTP {}", resp.status());
        return Ok(f);
    }
    if resp.content_length().is_some_and(|size| size > 8_000_000) {
        f.status = "response_too_large".into();
        f.rule = "Registry response exceeded the 8 MB safety limit".into();
        return Ok(f);
    }
    if eco == "pypi" {
        if let Ok(meta) = resp.json::<PyPi>().await {
            f.package = meta.info.name;
            f.status = format!("exists ({})", meta.info.version);
            let times = meta
                .releases
                .values()
                .flatten()
                .filter_map(|x| x.upload_time_iso_8601.as_deref())
                .filter_map(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc));
            if let Some(first) = times.min() {
                let age = (Utc::now() - first).num_days();
                f.age_days = Some(age);
                f.verdict = "ALLOW".into();
                f.rule = format!(
                    "Registry package found; earliest observable publication was {age} days ago"
                );
                f.remediation = "No action required.".into();
                if age < policy.minimum_package_age_days {
                    f.verdict = "BLOCK".into();
                    f.rule = format!(
                        "PACKAGE_TOO_NEW: earliest observable publication was {age} days ago (minimum {})",
                        policy.minimum_package_age_days
                    );
                    f.remediation =
                        "Remove this dependency or obtain an approved, documented exception.".into()
                } else if age < policy.review_package_age_days {
                    f.verdict = "REVIEW".into();
                    f.rule =
                        format!("PACKAGE_NEW: earliest observable publication was {age} days ago");
                }
            } else {
                f.verdict = "REVIEW".into();
                f.rule = "Package exists; earliest observable publication timestamp is unavailable"
                    .into()
            }
        } else {
            f.status = "invalid_response".into();
            f.rule = "PyPI returned malformed package metadata".into();
        }
    } else {
        if let Ok(meta) = resp.json::<serde_json::Value>().await {
            f.package = meta["name"].as_str().unwrap_or(name).into();
            f.status = "exists".into();
            if let Some(s) = meta["time"]["created"].as_str()
                && let Ok(d) = DateTime::parse_from_rfc3339(s)
            {
                let age = (Utc::now() - d.with_timezone(&Utc)).num_days();
                f.age_days = Some(age);
                f.verdict = "ALLOW".into();
                f.rule = format!("Registry package found; created {age} days ago");
                f.remediation = "No action required.".into();
                if age < policy.minimum_package_age_days {
                    f.verdict = "BLOCK".into();
                    f.rule = format!(
                        "PACKAGE_TOO_NEW: package created {age} days ago (minimum {})",
                        policy.minimum_package_age_days
                    );
                    f.remediation =
                        "Remove this dependency or obtain an approved, documented exception.".into()
                } else if age < policy.review_package_age_days {
                    f.verdict = "REVIEW".into();
                    f.rule = format!("PACKAGE_NEW: package created {age} days ago");
                }
            } else {
                f.verdict = "REVIEW".into();
                f.rule =
                    "Package exists; registry creation timestamp is unavailable or invalid".into();
            }
        } else {
            f.status = "invalid_response".into();
            f.rule = "npm returned malformed package metadata".into();
        }
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_ecosystem_reference() {
        assert_eq!(
            parse_ref("npm:@scope/tool").unwrap(),
            ("npm".into(), "@scope/tool".into())
        );
        assert!(parse_ref("other:x").is_err());
    }
    #[test]
    fn normalizes_python_aliases_and_skips_stdlib() {
        let files = vec![(
            "x.py".into(),
            "import sklearn\nfrom yaml import safe_load\nimport os".into(),
        )];
        let got = extract(&files);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, "scikit-learn");
        assert_eq!(got[1].1, "pyyaml");
    }
    #[test]
    fn extracts_npm_scoped_import() {
        let files = vec![(
            "x.ts".into(),
            "import { x } from '@scope/tool/subpath';\nconst y = require('lodash');".into(),
        )];
        let got = extract(&files);
        assert!(got.iter().any(|x| x.1 == "@scope/tool"));
        assert!(got.iter().any(|x| x.1 == "lodash"));
    }
    #[test]
    fn ignores_relative_and_url_references() {
        let files = vec![(
            "x.js".into(),
            "import x from './local';\nimport('https://example.org/a');".into(),
        )];
        assert!(extract(&files).is_empty());
    }
    #[test]
    fn extracts_requirements_lines_with_source_location() {
        let files = vec![(
            "requirements.txt".into(),
            "# comment\nrequests>=2.0\n-r base.txt\n".into(),
        )];
        let got = extract(&files);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, "requests");
        assert_eq!(got[0].3, 2);
    }
    #[test]
    fn extracts_pep621_optional_and_poetry_dependencies_without_execution() {
        let text = "[project]\ndependencies = [\"HTTPX>=0.27\", \"vendor-lib @ https://packages.example/vendor.whl\"]\n[project.optional-dependencies]\ntest = [\"pytest>=8\"]\n[tool.poetry.dependencies]\npython = \"^3.12\"\nrequests = \"^2.32\"\n";
        let got = extract(&[("pyproject.toml".into(), text.into())]);
        assert!(got.iter().any(|r| r.1 == "httpx" && r.5 == "manifest"));
        assert!(got.iter().any(|r| r.1 == "pytest"));
        assert!(got.iter().any(|r| r.1 == "requests"));
        assert!(
            got.iter()
                .any(|r| r.1 == "vendor-lib" && r.5 == "direct_url")
        );
        assert!(!got.iter().any(|r| r.1 == "python"));
    }
    #[test]
    fn setup_cfg_and_vcs_requirements_are_static_and_unverified() {
        let files = vec![
            (
                "setup.cfg".into(),
                "[options]\ninstall_requires =\n    requests>=2\n    package-name[extra]\n".into(),
            ),
            (
                "requirements.txt".into(),
                "-e git+https://user:fake-marker@example.invalid/repo.git?access=fake-marker#egg=private-lib\n".into(),
            ),
        ];
        let got = extract(&files);
        assert!(got.iter().any(|r| r.1 == "requests"));
        assert!(got.iter().any(|r| r.1 == "package-name"));
        let vcs = got
            .iter()
            .find(|r| r.1 == "private-lib" && r.5 == "direct_url")
            .unwrap();
        assert_eq!(vcs.4, "private-lib @ [VCS URL redacted]");
        assert!(!vcs.4.contains("fake-marker"));
    }

    #[test]
    fn extracts_only_literal_setup_py_dependencies_without_execution() {
        let source = "from setuptools import setup\nsetup(\n    install_requires=[\n        'requests>=2',\n        \"pydantic\",\n    ],\n    setup_requires=dynamic_deps(),\n)\n";
        let got = extract(&[("setup.py".into(), source.into())]);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, "requests");
        assert_eq!(got[0].3, 4);
        assert_eq!(got[1].1, "pydantic");
        assert_eq!(got[1].3, 5);
    }
    #[test]
    fn extracts_package_json_dependency_sections() {
        let files = vec![("package.json".into(), r#"{"dependencies":{"react":"^19.0.0","local":"workspace:*"},"devDependencies":{"vitest":"latest"}}"#.into())];
        let got = extract(&files);
        assert_eq!(
            got.iter().map(|r| r.1.as_str()).collect::<Vec<_>>(),
            vec!["react", "vitest"]
        );
    }
    #[tokio::test]
    async fn local_api_accepts_content_without_reading_paths() {
        let request = ApiScanRequest {
            files: vec![ApiFile {
                path: "../../not-opened/requirements.txt".into(),
                content: "requests>=2\n".into(),
            }],
            offline: true,
        };
        let Json(report) = api_scan(State(Policy::default()), Json(request))
            .await
            .unwrap();
        assert_eq!(report.verdict, "REVIEW");
        assert_eq!(
            report.findings[0].source,
            "../../not-opened/requirements.txt"
        );
        assert!(!report.complete);
    }
    #[tokio::test]
    async fn unresolved_python_import_is_reviewed_without_registry_lookup() {
        let reference = (
            "pypi".into(),
            "company_internal".into(),
            "app.py".into(),
            4,
            "company_internal".into(),
            "python_import".into(),
        );
        let finding = evaluate_reference(&reference, false, &Policy::default())
            .await
            .unwrap();
        assert_eq!(finding.status, "identity_unresolved");
        assert_eq!(finding.verdict, "REVIEW");
    }
    #[test]
    fn invalid_policy_age_window_is_rejected() {
        let policy = Policy {
            minimum_package_age_days: 10,
            review_package_age_days: 7,
            ..Policy::default()
        };
        assert!(validate_policy(&policy).is_err());
    }
    #[test]
    fn policy_package_names_use_ecosystem_normalization() {
        let policy = Policy {
            internal_dependencies: vec!["pypi:some_package".into(), "npm:@acme/tool".into()],
            ..Policy::default()
        };
        assert!(policy_contains(
            &policy.internal_dependencies,
            "pypi",
            "some-package"
        ));
        assert!(policy_contains(
            &policy.internal_dependencies,
            "npm",
            "@acme/tool"
        ));
        assert!(!policy_contains(
            &policy.internal_dependencies,
            "npm",
            "@acme/tools"
        ));
    }
    #[tokio::test]
    async fn internal_and_denied_policy_rules_skip_registry_lookups() {
        let reference = (
            "npm".into(),
            "@acme/tool".into(),
            "package.json".into(),
            1,
            "@acme/tool@1".into(),
            "manifest".into(),
        );
        let internal = Policy {
            internal_dependencies: vec!["npm:@acme/tool".into()],
            ..Policy::default()
        };
        let approved = evaluate_reference(&reference, false, &internal)
            .await
            .unwrap();
        assert_eq!(approved.status, "approved_internal");
        assert_eq!(approved.verdict, "ALLOW");

        let denied = Policy {
            denylist: vec!["npm:@acme/tool".into()],
            internal_dependencies: vec!["npm:@acme/tool".into()],
            ..Policy::default()
        };
        let blocked = evaluate_reference(&reference, false, &denied)
            .await
            .unwrap();
        assert_eq!(blocked.status, "denied");
        assert_eq!(blocked.verdict, "BLOCK");
    }
    #[test]
    fn skips_comment_lines_and_extracts_stdin_python_and_js() {
        let py_comments = vec![(
            "valid_imports.py".into(),
            "# Python import extraction fixture.\nimport sklearn\n".into(),
        )];
        let got_py = extract(&py_comments);
        assert_eq!(got_py.len(), 1);
        assert_eq!(got_py[0].1, "scikit-learn");

        let js_comments = vec![(
            "valid_imports.ts".into(),
            "// import foo from 'not-a-dep'\nimport React from 'react';\n".into(),
        )];
        let got_js = extract(&js_comments);
        assert_eq!(got_js.len(), 1);
        assert_eq!(got_js[0].1, "react");

        let stdin_files = vec![(
            "<stdin>".into(),
            "# comment\nimport sklearn\nimport { z } from 'zod';\n".into(),
        )];
        let got_stdin = extract(&stdin_files);
        assert_eq!(got_stdin.len(), 2);
        assert_eq!(got_stdin[0].0, "pypi");
        assert_eq!(got_stdin[0].1, "scikit-learn");
        assert_eq!(got_stdin[1].0, "npm");
        assert_eq!(got_stdin[1].1, "zod");
    }
}
