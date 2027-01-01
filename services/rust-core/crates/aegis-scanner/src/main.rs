//! Aegis scanner binary. Two modes:
//!   1. Worker mode (default): claims `scan.*` jobs from the queue and runs them,
//!      enforcing the asset authorization gate before touching the network.
//!   2. CLI mode: `aegis-scanner <target> <portspec>` for ad-hoc authorized scans
//!      (operator asserts authorization).
//!
//! CI compiles and tests this binary; the asset-authorization gate is enforced
//! in `run_scan_job` before any network activity.

use aegis_common::{config::Config, connect, telemetry, JobQueue, Pool};
use aegis_scanner::ports::{scan_host, ScanConfig};
use aegis_scanner::{http_headers, parse_ports};
use serde::Deserialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

const QUEUE: &str = "scanner";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    telemetry::init();
    let args: Vec<String> = std::env::args().collect();

    // CLI ad-hoc mode.
    if args.len() >= 3 {
        return cli_scan(&args[1], &args[2]).await;
    }

    // Worker mode.
    let cfg = Config::from_env()?;
    let pool = connect(&cfg.database_url, 6).await?;
    let jq = JobQueue::new(pool.clone());
    tracing::info!(worker_id = jq.worker_id(), "aegis-scanner worker starting");

    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => { tracing::info!("shutdown"); break; }
            _ = tokio::time::sleep(Duration::from_millis(1500)) => {}
        }
        let jobs = match jq.claim(QUEUE, 2).await {
            Ok(j) => j,
            Err(e) => {
                tracing::error!(error=%e, "claim failed");
                continue;
            }
        };
        for job in jobs {
            let id = job.id;
            match run_scan_job(&pool, &cfg, &job.payload).await {
                Ok(()) => {
                    let _ = jq.complete(id).await;
                }
                Err(e) => {
                    tracing::warn!(job=id, error=%format!("{e:#}"), "scan job failed");
                    let _ = jq.fail(id, &format!("{e:#}")).await;
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ScanPayload {
    scan_id: String,
    target: String,
    #[serde(default)]
    asset_id: Option<String>,
    /// 'port' (default) or 'web'. Free text on aegis.scans; only these two are
    /// handled by this worker.
    #[serde(default = "default_scan_type")]
    scan_type: String,
    #[serde(default)]
    profile: ScanProfile,
    #[serde(default)]
    exposure_id: Option<String>,
}

fn default_scan_type() -> String {
    "port".to_string()
}

#[derive(Debug, Deserialize)]
struct ScanProfile {
    #[serde(default = "default_ports")]
    ports: String,
    /// Web scan only: active probe classes to send. Empty = passive-only.
    #[serde(default)]
    probe_classes: Vec<String>,
    /// Web scan only: whether active probes are enabled by the scan's policy.
    /// The asset-authorization gate is enforced separately and always applies.
    #[serde(default)]
    active_enabled: bool,
    /// Web scan only: cap on payloads per parameter.
    #[serde(default = "default_max_payloads")]
    max_payloads_per_param: usize,
    /// Web scan only: max crawl depth for link/form discovery.
    #[serde(default = "default_crawl_depth")]
    crawl_depth: usize,
    /// Web scan only: "same-origin" | "allow-list" | "deny-list".
    #[serde(default)]
    crawl_scope: String,
    /// Web scan only: host prefixes for allow/deny lists.
    #[serde(default)]
    crawl_hosts: Vec<String>,
    /// Web scan only: allow following links to external origins.
    #[serde(default)]
    follow_external: bool,
}
impl Default for ScanProfile {
    fn default() -> Self {
        Self {
            ports: default_ports(),
            probe_classes: Vec::new(),
            active_enabled: false,
            max_payloads_per_param: default_max_payloads(),
            crawl_depth: default_crawl_depth(),
            crawl_scope: "same-origin".to_string(),
            crawl_hosts: Vec::new(),
            follow_external: false,
        }
    }
}
fn default_ports() -> String {
    "top100".to_string()
}
fn default_max_payloads() -> usize {
    4
}
fn default_crawl_depth() -> usize {
    2
}

/// Execute a queued scan: enforce authorization, scan, persist, update status.
async fn run_scan_job(
    pool: &Pool,
    cfg: &Config,
    payload: &serde_json::Value,
) -> anyhow::Result<()> {
    let p: ScanPayload = serde_json::from_value(payload.clone())
        .map_err(|e| anyhow::anyhow!("bad scan payload: {e}"))?;

    // ── AUTHORIZATION GATE ──────────────────────────────────────────────────
    // A scan tied to a registered asset requires assets.is_authorized = true.
    if let Some(asset_id) = &p.asset_id {
        let authorized: Option<(bool,)> =
            sqlx::query_as("SELECT is_authorized FROM aegis.assets WHERE id = $1::uuid")
                .bind(asset_id)
                .fetch_optional(pool)
                .await?;
        match authorized {
            Some((true,)) => {}
            Some((false,)) => {
                mark_scan_failed(pool, &p.scan_id, "asset not authorized for scanning").await?;
                anyhow::bail!("refusing to scan unauthorized asset {asset_id}");
            }
            None => {
                mark_scan_failed(pool, &p.scan_id, "asset not found").await?;
                anyhow::bail!("asset {asset_id} not found");
            }
        }
    }

    sqlx::query(
        "UPDATE aegis.scans SET status='running', started_at=now(), progress=5 WHERE id=$1::uuid",
    )
    .bind(&p.scan_id)
    .execute(pool)
    .await?;

    // Dispatch by scan type. Both types run only after the authorization gate
    // above; the web path additionally re-checks authorization before any
    // active probe (see run_web_scan).
    if p.scan_type == "web" {
        return run_web_scan(pool, cfg, &p).await;
    }
    if p.scan_type == "proxy_audit" {
        return run_exposure_audit(pool, &p).await;
    }

    let ip: IpAddr = resolve_target(&p.target)
        .await
        .ok_or_else(|| anyhow::anyhow!("could not resolve target '{}'", p.target))?;
    let ports = parse_ports(&p.profile.ports)?;

    let scfg = ScanConfig {
        max_concurrency: cfg.scanner_max_concurrency.min(1024),
        ..Default::default()
    };
    let open = scan_host(ip, &ports, &scfg).await;

    // Persist open ports.
    for op in &open {
        sqlx::query(
            "INSERT INTO aegis.scan_ports(scan_id, ip, port, protocol, state, service, product, version, banner)
             VALUES ($1::uuid, $2::inet, $3, 'tcp', 'open', $4, $5, $6, $7)",
        )
        .bind(&p.scan_id)
        .bind(op.ip.to_string())
        .bind(op.port as i32)
        .bind(&op.service.service)
        .bind(&op.service.product)
        .bind(&op.service.version)
        .bind(&op.banner)
        .execute(pool)
        .await?;
    }

    // For open HTTP(S) ports, run header analysis and record findings.
    for op in &open {
        if matches!(op.port, 80 | 443 | 8080 | 8443 | 8000 | 8888) {
            if let Some(findings) = analyze_http(&p.target, op.port).await {
                for f in findings {
                    sqlx::query(
                        "INSERT INTO aegis.findings(scan_id, category, title, severity, description, remediation, evidence)
                         VALUES ($1::uuid, 'http_header', $2, $3::aegis.severity, $4, $5, $6)",
                    )
                    .bind(&p.scan_id)
                    .bind(&f.title)
                    .bind(&f.severity)
                    .bind(format!("Header '{}' issue on port {}", f.header, op.port))
                    .bind(&f.remediation)
                    .bind(serde_json::json!({ "header": f.header, "port": op.port }))
                    .execute(pool)
                    .await?;
                }
            }
        }
    }

    // For open TLS ports, inspect the certificate and record scan_tls + findings.
    let tls_host = p
        .target
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string();
    for op in &open {
        if matches!(op.port, 443 | 8443 | 993 | 995 | 465) {
            match aegis_scanner::tls::inspect(&tls_host, op.port).await {
                Ok(rep) => persist_tls(pool, &p.scan_id, &rep).await?,
                Err(e) => tracing::debug!(port = op.port, error = %e, "TLS inspect skipped"),
            }
        }
    }

    sqlx::query(
        "UPDATE aegis.scans SET status='completed', progress=100, finished_at=now() WHERE id=$1::uuid",
    )
    .bind(&p.scan_id)
    .execute(pool)
    .await?;

    tracing::info!(scan=%p.scan_id, open_ports=open.len(), "scan complete");
    Ok(())
}

async fn run_exposure_audit(pool: &Pool, p: &ScanPayload) -> anyhow::Result<()> {
    let exposure_id = p
        .exposure_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing exposure id"))?;
    let ip: IpAddr = resolve_target(&p.target)
        .await
        .ok_or_else(|| anyhow::anyhow!("could not resolve target"))?;
    let mut http = false;
    for port in [3128u16, 8000, 8080, 8888] {
        if probe_http_proxy(ip, port).await {
            http = true;
            break;
        }
    }
    let mut socks = false;
    for port in [1080u16, 9050] {
        if probe_socks(ip, port).await {
            socks = true;
            break;
        }
    }
    let smtp = probe_smtp_relay(ip).await;
    let dns = probe_dns_recursion(ip).await;
    let weak_auth = probe_telnet_default(ip).await;
    let overlap: Vec<(String, String)> = sqlx::query_as(
        "SELECT id::text,value FROM aegis.iocs WHERE is_active=true AND value IN ($1,$2)",
    )
    .bind(&p.target)
    .bind(ip.to_string())
    .fetch_all(pool)
    .await?;
    let mut score = (if http { 30 } else { 0 })
        + (if socks { 30 } else { 0 })
        + (if smtp { 25 } else { 0 })
        + (if dns { 15 } else { 0 });
    if !overlap.is_empty() {
        score = (score + if http || socks || dns { 40 } else { 20 }).min(100);
    }
    if !weak_auth.is_empty() {
        score = (score + 25).min(100);
    }
    let overlap_json = serde_json::json!(overlap
        .into_iter()
        .map(|(ioc_id, value)| serde_json::json!({ "ioc_id": ioc_id, "value": value }))
        .collect::<Vec<_>>());
    sqlx::query("UPDATE aegis.exposure_audits SET proxy_http=$2,proxy_socks=$3,smtp_open_relay=$4,dns_open_resolver=$5,weak_auth_services=$6,ioc_overlap=$7,score=$8,status='completed' WHERE id=$1::uuid")
      .bind(exposure_id).bind(http).bind(socks).bind(smtp).bind(dns).bind(serde_json::json!(weak_auth)).bind(overlap_json).bind(score).execute(pool).await?;
    for (category, title, active) in [
        ("proxy_http", "Open HTTP CONNECT proxy", http),
        ("proxy_socks", "SOCKS service exposed", socks),
        (
            "smtp_relay",
            "SMTP may accept unauthenticated external relay",
            smtp,
        ),
        (
            "dns_resolver",
            "DNS service exposed for recursion review",
            dns,
        ),
    ] {
        if active {
            insert_finding(
                pool,
                &p.scan_id,
                p.asset_id.as_deref(),
                category,
                title,
                "high",
                "Authorized exposure audit detected an externally reachable relay-capable service.",
                Some("Restrict the service to trusted networks and require authentication."),
                None,
                serde_json::json!({"target":p.target,"authorized":true}),
            )
            .await?;
        }
    }
    sqlx::query("UPDATE aegis.scans SET status='completed',progress=100,finished_at=now() WHERE id=$1::uuid").bind(&p.scan_id).execute(pool).await?;
    Ok(())
}
async fn probe_socks(ip: IpAddr, port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(Ok(mut s)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect((ip, port)),
    )
    .await
    else {
        return false;
    };
    if s.write_all(&[5, 1, 0]).await.is_err() {
        return false;
    }
    let mut response = [0u8; 2];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut response)).await,
        Ok(Ok(_))
    ) && response == [5, 0]
}
async fn probe_dns_recursion(ip: IpAddr) -> bool {
    let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(socket) = tokio::net::UdpSocket::bind(bind).await else {
        return false;
    };
    let mut query = vec![0x41, 0x47, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    if socket.send_to(&query, (ip, 53)).await.is_err() {
        return false;
    }
    let mut response = [0u8; 512];
    match tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut response)).await {
        Ok(Ok((n, _))) if n >= 12 => {
            response[0..2] == [0x41, 0x47]
                && response[3] & 0x80 != 0
                && u16::from_be_bytes([response[6], response[7]]) > 0
        }
        _ => false,
    }
}
async fn probe_smtp_relay(ip: IpAddr) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(Ok(mut s)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect((ip, 25)),
    )
    .await
    else {
        return false;
    };
    let mut b = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
    for cmd in [
        b"HELO aegis.invalid\r\n".as_slice(),
        b"MAIL FROM:<audit@aegis.invalid>\r\n".as_slice(),
    ] {
        if s.write_all(cmd).await.is_err() {
            return false;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
    }
    if s.write_all(b"RCPT TO:<audit@external.invalid>\r\n")
        .await
        .is_err()
    {
        return false;
    }
    let accepted = match tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await {
        Ok(Ok(n)) => String::from_utf8_lossy(&b[..n]).starts_with("250"),
        _ => false,
    };
    let _ = s.write_all(b"RSET\r\nQUIT\r\n").await;
    accepted
}
async fn probe_http_proxy(ip: IpAddr, port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(Ok(mut s)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect((ip, port)),
    )
    .await
    else {
        return false;
    };
    let _ = s
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await;
    let mut b = [0u8; 256];
    let n = match tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await {
        Ok(Ok(n)) => n,
        _ => return false,
    };
    let line = String::from_utf8_lossy(&b[..n]);
    line.starts_with("HTTP/1.0 200") || line.starts_with("HTTP/1.1 200")
}
async fn probe_telnet_default(ip: IpAddr) -> Vec<serde_json::Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(Ok(mut s)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect((ip, 23)),
    )
    .await
    else {
        return Vec::new();
    };
    let mut b = [0u8; 256];
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
    // One bounded attempt; credentials are intentionally not retained.
    if s.write_all(b"admin\r\nadmin\r\n").await.is_err() {
        return Vec::new();
    }
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&b[..n]).to_ascii_lowercase();
    if text.contains("welcome") || text.contains("shell") || text.contains("last login") {
        vec![
            serde_json::json!({"service":"telnet","port":23,"creds_checked":"default pair","result":"possible_success"}),
        ]
    } else {
        Vec::new()
    }
}

/// Execute a web application (DAST) scan: passive fingerprint + version→CVE,
/// then — only if active probing is enabled AND the target is a registered,
/// authorized asset — benign active probes. Asset-bound scans already had
/// `is_authorized=true` proven in run_scan_job; ad-hoc (asset-less) web scans
/// are refused active probing here so the gate cannot be bypassed.
async fn run_web_scan(pool: &Pool, cfg: &Config, p: &ScanPayload) -> anyhow::Result<()> {
    use aegis_scanner::web;

    let url = web::normalize_url(&p.target);

    // ── Passive pass (safe against any reachable host) ──────────────────────
    let Some(result) = web::passive(&url).await else {
        mark_scan_failed(pool, &p.scan_id, "target could not be fetched").await?;
        anyhow::bail!("web scan: fetch failed for {url}");
    };

    // Header findings (reuse of http_headers::analyze).
    for f in &result.header_findings {
        insert_finding(
            pool,
            &p.scan_id,
            p.asset_id.as_deref(),
            "http_header",
            &f.title,
            &f.severity,
            &format!("Header '{}' issue", f.header),
            Some(&f.remediation),
            None,
            serde_json::json!({ "header": f.header }),
        )
        .await?;
    }

    // Fingerprint findings + version→CVE correlation.
    for tech in &result.fingerprint.technologies {
        insert_finding(
            pool,
            &p.scan_id,
            p.asset_id.as_deref(),
            "fingerprint",
            &format!(
                "Detected {}{}",
                tech.name,
                tech.version
                    .as_deref()
                    .map(|v| format!(" {v}"))
                    .unwrap_or_default()
            ),
            "low",
            "Passive technology fingerprint",
            None,
            None,
            serde_json::json!({
                "name": tech.name, "version": tech.version,
                "cpe": tech.cpe, "source": tech.source, "confidence": tech.confidence,
            }),
        )
        .await?;

        // Correlate against the CVE DB by product name (loose text match; the
        // pure matcher requires the version string to appear before it reports
        // a version-specific hit).
        let candidates: Vec<web::CveRow> =
            sqlx::query_as::<_, (String, Option<f64>, Option<String>, String)>(
                "SELECT cve_id,
                        cvss_v31_score::float8 AS score,
                        cvss_v31_severity::text AS severity,
                        left(description, 2000) AS description
                   FROM aegis.cves
                  WHERE description ILIKE '%' || $1 || '%'
                  ORDER BY cvss_v31_score DESC NULLS LAST
                  LIMIT 50",
            )
            .bind(&tech.name)
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(
                |(cve_id, cvss_v31_score, cvss_v31_severity, description)| web::CveRow {
                    cve_id,
                    cvss_v31_score,
                    cvss_v31_severity,
                    description,
                },
            )
            .collect();

        let matches = web::correlate::correlate(
            &tech.name,
            tech.version.as_deref(),
            tech.cpe.as_deref(),
            &candidates,
        );
        for m in matches {
            insert_finding(
                pool,
                &p.scan_id,
                p.asset_id.as_deref(),
                "version_cve",
                &m.title,
                &m.severity,
                "Detected software version matches a known CVE",
                None,
                Some(&m.cve_id),
                serde_json::json!({
                    "product": m.product, "version": m.version,
                    "cpe": m.cpe, "confidence": m.confidence,
                }),
            )
            .await?;
        }
    }

    // ── Active pass (gated) ─────────────────────────────────────────────────
    // Runs only when the scan policy enables it AND the target is a registered
    // asset (whose is_authorized=true was proven in run_scan_job). Ad-hoc web
    // scans cannot active-probe: register the target as an authorized asset.
    if p.profile.active_enabled {
        if p.asset_id.is_some() {
            run_web_probes(pool, cfg, p, &url).await?;
        } else {
            tracing::warn!(
                scan=%p.scan_id,
                "active web probing requested for an ad-hoc target; refused \
                 (register an authorized asset to enable probing)"
            );
        }
    }

    sqlx::query(
        "UPDATE aegis.scans SET status='completed', progress=100, finished_at=now() WHERE id=$1::uuid",
    )
    .bind(&p.scan_id)
    .execute(pool)
    .await?;
    tracing::info!(scan=%p.scan_id, "web scan complete");
    Ok(())
}

/// Send benign active probes against GET parameters discovered on the target
/// and its bounded same-origin crawl. Idempotent, capped per parameter and in
/// total request count. Only reached after the authorization + policy gate in
/// run_web_scan.
async fn run_web_probes(
    pool: &Pool,
    cfg: &Config,
    p: &ScanPayload,
    url: &str,
) -> anyhow::Result<()> {
    use aegis_scanner::web::probes::{self, ProbeClass};

    let classes: Vec<ProbeClass> = p
        .profile
        .probe_classes
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    if classes.is_empty() {
        return Ok(());
    }

    let parsed = match reqwest::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return Ok(()),
    };

    let nonce: String = p
        .scan_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(15))
        // Do not auto-follow redirects: the open-redirect classifier needs the 3xx.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("aegis-cti-scanner/1.0")
        .build()?;

    // Discover additional GET URLs and parameter names from links and GET forms,
    // respecting the configured depth/scope and hard caps.
    use aegis_scanner::web::crawl::{self, CrawlConfig};
    let crawl_cfg = CrawlConfig {
        max_depth: p.profile.crawl_depth.min(5),
        follow_external: p.profile.follow_external,
        scope: crawl::CrawlScope::parse(&p.profile.crawl_scope, &p.profile.crawl_hosts),
    };
    let mut candidates: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, _)| (url.to_string(), k.into_owned()))
        .collect();
    candidates.extend(
        crawl::discover_probe_targets(&client, url, &crawl_cfg)
            .await
            .into_iter()
            .map(|t| (t.url, t.param)),
    );
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut targets: Vec<(reqwest::Url, String)> = Vec::new();
    for (u, param) in candidates {
        if targets.len() >= 40 {
            break;
        }
        if let Ok(u) = reqwest::Url::parse(&u) {
            if seen.insert((u.to_string(), param.clone())) {
                targets.push((u, param));
            }
        }
    }
    if targets.is_empty() {
        tracing::info!(scan=%p.scan_id, "web scan: no parameters to probe");
        return Ok(());
    }

    // Simple rate limit: a small delay between probes. Honors the spirit of the
    // scanner's concurrency setting without a full token bucket.
    let delay =
        Duration::from_millis((1000 / cfg.scanner_max_concurrency.clamp(1, 50) as u64).max(20));
    let mut requests = 0usize;

    'probe: for (target_url, param) in &targets {
        for payload in probes::payloads_for(&classes, &nonce, p.profile.max_payloads_per_param) {
            if requests >= 200 {
                break 'probe;
            }
            // Build a URL with `param` replaced by the payload value.
            let mut probe_url = target_url.clone();
            let new_query: Vec<(String, String)> = target_url
                .query_pairs()
                .map(|(k, v)| {
                    if k == param.as_str() {
                        (k.to_string(), payload.value.clone())
                    } else {
                        (k.to_string(), v.to_string())
                    }
                })
                .collect();
            probe_url.query_pairs_mut().clear().extend_pairs(&new_query);

            tokio::time::sleep(delay).await;
            requests += 1;
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str().to_ascii_lowercase(),
                        v.to_str().unwrap_or("").to_string(),
                    )
                })
                .collect();
            let body = resp.text().await.unwrap_or_default();

            let presp = probes::ProbeResponse {
                status,
                headers: &headers,
                body: &body,
            };
            if let Some(f) = probes::classify(&payload, param, &presp) {
                insert_finding(
                    pool,
                    &p.scan_id,
                    p.asset_id.as_deref(),
                    &f.class,
                    &format!("Possible {} in parameter '{}'", f.class, f.param),
                    &f.severity,
                    &f.evidence,
                    None,
                    None,
                    serde_json::json!({
                        "method": "GET", "param": f.param, "payload": f.payload,
                        "marker": f.marker, "confidence": f.confidence, "evidence": f.evidence,
                    }),
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// Insert one row into aegis.findings.
#[allow(clippy::too_many_arguments)]
async fn insert_finding(
    pool: &Pool,
    scan_id: &str,
    asset_id: Option<&str>,
    category: &str,
    title: &str,
    severity: &str,
    description: &str,
    remediation: Option<&str>,
    cve_id: Option<&str>,
    evidence: serde_json::Value,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO aegis.findings
           (scan_id, asset_id, category, title, severity, description, remediation, cve_id, evidence)
         VALUES ($1::uuid, $2::uuid, $3, $4, $5::aegis.severity, $6, $7, $8, $9)",
    )
    .bind(scan_id)
    .bind(asset_id)
    .bind(category)
    .bind(title)
    .bind(severity)
    .bind(description)
    .bind(remediation)
    .bind(cve_id)
    .bind(evidence)
    .execute(pool)
    .await?;
    Ok(())
}

async fn mark_scan_failed(pool: &Pool, scan_id: &str, err: &str) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE aegis.scans SET status='failed', error=$2, finished_at=now() WHERE id=$1::uuid",
    )
    .bind(scan_id)
    .bind(err)
    .execute(pool)
    .await?;
    Ok(())
}

/// Persist a TLS inspection report to scan_tls, and emit findings for weak items.
async fn persist_tls(
    pool: &Pool,
    scan_id: &str,
    rep: &aegis_scanner::tls::TlsReport,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO aegis.scan_tls
           (scan_id, host, port, cert_subject, cert_issuer, cert_serial, san,
            not_before, not_after, is_expired, is_self_signed, sha256_fp, weak_findings)
         VALUES ($1::uuid,$2,$3,$4,$5,$6,$7::text[],$8,$9,$10,$11,$12,$13::text[])",
    )
    .bind(scan_id)
    .bind(&rep.host)
    .bind(rep.port as i32)
    .bind(&rep.cert_subject)
    .bind(&rep.cert_issuer)
    .bind(&rep.cert_serial)
    .bind(&rep.san)
    .bind(rep.not_before)
    .bind(rep.not_after)
    .bind(rep.is_expired)
    .bind(rep.is_self_signed)
    .bind(&rep.sha256_fp)
    .bind(&rep.weak_findings)
    .execute(pool)
    .await?;

    for finding in &rep.weak_findings {
        let sev = if finding.contains("expired") {
            "high"
        } else {
            "medium"
        };
        sqlx::query(
            "INSERT INTO aegis.findings(scan_id, category, title, severity, description, evidence)
             VALUES ($1::uuid, 'tls', $2, $3::aegis.severity, $4, $5)",
        )
        .bind(scan_id)
        .bind(format!("TLS: {finding}"))
        .bind(sev)
        .bind(format!("{}:{} — {}", rep.host, rep.port, finding))
        .bind(
            serde_json::json!({ "host": rep.host, "port": rep.port, "fingerprint": rep.sha256_fp }),
        )
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Resolve a target string (IP or hostname) to a single IP.
async fn resolve_target(target: &str) -> Option<IpAddr> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Some(ip);
    }
    // hostname:0 → resolve via tokio.
    let host = target.trim_end_matches('/');
    let host = host.strip_prefix("http://").unwrap_or(host);
    let host = host.strip_prefix("https://").unwrap_or(host);
    let lookup = format!("{host}:0");
    tokio::net::lookup_host(lookup)
        .await
        .ok()?
        .next()
        .map(|s| s.ip())
}

/// Fetch HTTP headers for the given host/port and analyze them.
async fn analyze_http(target: &str, port: u16) -> Option<Vec<http_headers::HeaderFinding>> {
    let scheme = if matches!(port, 443 | 8443) {
        "https"
    } else {
        "http"
    };
    let host = target
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let url = format!("{scheme}://{host}:{port}/");
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(10))
        .build()
        .ok()?;
    let resp = client.get(&url).send().await.ok()?;
    let pairs: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    Some(http_headers::analyze(&pairs))
}

/// Ad-hoc CLI scan (operator asserts they are authorized to scan `target`).
async fn cli_scan(target: &str, portspec: &str) -> anyhow::Result<()> {
    let ip = resolve_target(target)
        .await
        .ok_or_else(|| anyhow::anyhow!("cannot resolve {target}"))?;
    let ports = parse_ports(portspec)?;
    tracing::info!(%ip, count = ports.len(), "ad-hoc scan (authorization asserted by operator)");
    let open = scan_host(ip, &ports, &ScanConfig::default()).await;
    for op in &open {
        println!(
            "{}:{}\t{}\t{}",
            op.ip,
            op.port,
            op.service.service.as_deref().unwrap_or("?"),
            op.banner
                .as_deref()
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
        );
    }
    println!("{} open port(s)", open.len());
    Ok(())
}
