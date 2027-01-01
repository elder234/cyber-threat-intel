//! Depth- and scope-bounded link/form discovery for authorized web scans.
//!
//! Pure HTML extraction and URL scoping; the caller supplies the HTTP client
//! and performs only benign GET requests (never POST, never authentication).
//! Hard caps on pages, links, forms, inputs and probe targets keep memory and
//! request volume bounded on a small VPS.

use serde::Serialize;
use std::collections::HashSet;

pub const MAX_PAGES: usize = 25;
pub const MAX_LINKS: usize = 200;
pub const MAX_FORMS: usize = 50;
pub const MAX_INPUTS: usize = 100;
pub const MAX_TARGETS: usize = 60;
const MAX_BODY: usize = 512 * 1024;
const MAX_TAG_LEN: usize = 8192;

/// Configuration for the crawler.
#[derive(Debug, Clone)]
pub struct CrawlConfig {
    /// Max link depth from the seed URL (0 = just the seed page).
    pub max_depth: usize,
    /// Whether links to external origins may be followed.
    pub follow_external: bool,
    /// Host prefix scope applied to discovered URLs.
    pub scope: CrawlScope,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        Self {
            max_depth: 2,
            follow_external: false,
            scope: CrawlScope::SameOrigin,
        }
    }
}

/// Crawl scope determines which hosts are allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrawlScope {
    /// Only follow links on the same origin as the seed.
    SameOrigin,
    /// Only follow links whose lowercase host starts with a listed prefix.
    AllowList(Vec<String>),
    /// Do not follow links whose lowercase host starts with a listed prefix.
    DenyList(Vec<String>),
}

impl CrawlScope {
    /// Parse an operator-supplied scope name and host prefixes. Unknown names
    /// fail closed to `SameOrigin`.
    pub fn parse(name: &str, hosts: &[String]) -> Self {
        let prefixes: Vec<String> = hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .map(|h| h.trim_end_matches('/').to_string())
            .collect();
        match name {
            "allow-list" => Self::AllowList(prefixes),
            "deny-list" => Self::DenyList(prefixes),
            _ => Self::SameOrigin,
        }
    }

    fn host_allowed(&self, host: &str) -> bool {
        match self {
            Self::SameOrigin => true, // origin is checked by the caller
            Self::AllowList(prefixes) => prefixes.iter().any(|p| host.starts_with(p)),
            Self::DenyList(prefixes) => !prefixes.iter().any(|p| host.starts_with(p)),
        }
    }
}

/// A link discovered on a crawled page.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiscoveredLink {
    pub url: String,
    pub text: String,
    pub tag: String,
}

/// A single input field within a discovered form.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiscoveredInput {
    pub name: String,
    pub value: String,
    pub r#type: String,
    pub disabled: bool,
}

/// A discovered form and its inputs.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiscoveredForm {
    pub action: String,
    pub method: String,
    pub inputs: Vec<DiscoveredInput>,
}

/// A GET URL together with one parameter name for the active probe stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTarget {
    pub url: String,
    pub param: String,
}

/// Whether `candidate` may be visited when crawling from `seed`.
pub fn is_allowed(seed: &reqwest::Url, candidate: &reqwest::Url, config: &CrawlConfig) -> bool {
    if !matches!(candidate.scheme(), "http" | "https") {
        return false;
    }
    let same_origin = seed.origin() == candidate.origin();
    if !same_origin && !config.follow_external {
        return false;
    }
    candidate
        .host_str()
        .is_some_and(|h| config.scope.host_allowed(&h.to_ascii_lowercase()))
}

/// Normalize a URL for deduplication: strip fragment and sort query parameters.
pub fn normalize_url(url: &str) -> String {
    let url = url.split('#').next().unwrap_or(url);
    match reqwest::Url::parse(url) {
        Ok(mut parsed) => {
            parsed.set_fragment(None);
            let mut pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            pairs.sort();
            parsed.query_pairs_mut().clear().extend_pairs(pairs);
            parsed.to_string()
        }
        Err(_) => url.to_string(),
    }
}

/// Extract links (`<a href>`, `<link href>`, `<img src>`) resolved against
/// `base_url`, deduplicated and capped.
pub fn extract_links(body: &str, base_url: &str) -> Vec<DiscoveredLink> {
    let Ok(base) = reqwest::Url::parse(base_url) else {
        return Vec::new();
    };
    let mut links = Vec::new();
    let mut seen = HashSet::new();
    for tag in parse_tags(body) {
        if tag.closing {
            continue;
        }
        let attr_name = match tag.name.as_str() {
            "a" | "link" => "href",
            "img" => "src",
            _ => continue,
        };
        let Some(href) = attr(&tag, attr_name) else {
            continue;
        };
        let href = href.trim();
        if href.is_empty()
            || href.starts_with("javascript:")
            || href.starts_with("data:")
            || href.starts_with("mailto:")
        {
            continue;
        }
        let Ok(absolute) = base.join(href) else {
            continue;
        };
        if !matches!(absolute.scheme(), "http" | "https") {
            continue;
        }
        let key = normalize_url(absolute.as_str());
        if !seen.insert(key) {
            continue;
        }
        links.push(DiscoveredLink {
            url: absolute.to_string(),
            text: tag.inner_text.unwrap_or_default(),
            tag: tag.name,
        });
        if links.len() >= MAX_LINKS {
            break;
        }
    }
    links
}

/// Extract forms and their named, enabled inputs resolved against `base_url`.
pub fn extract_forms(body: &str, base_url: &str) -> Vec<DiscoveredForm> {
    let Ok(base) = reqwest::Url::parse(base_url) else {
        return Vec::new();
    };
    let mut forms = Vec::new();
    let mut current: Option<DiscoveredForm> = None;

    for tag in parse_tags(body) {
        if tag.name == "form" {
            if tag.closing {
                if let Some(form) = current.take() {
                    if forms.len() < MAX_FORMS {
                        forms.push(form);
                    }
                }
            } else {
                let action = attr(&tag, "action").unwrap_or("").trim();
                let action = if action.is_empty() {
                    base.to_string()
                } else {
                    base.join(action)
                        .map(|u| u.to_string())
                        .unwrap_or_else(|_| base.to_string())
                };
                let method = attr(&tag, "method")
                    .unwrap_or("GET")
                    .trim()
                    .to_ascii_uppercase();
                current = Some(DiscoveredForm {
                    action,
                    method: if method == "POST" {
                        "POST".to_string()
                    } else {
                        "GET".to_string()
                    },
                    inputs: Vec::new(),
                });
            }
            continue;
        }
        let Some(form) = current.as_mut() else {
            continue;
        };
        if tag.closing || !matches!(tag.name.as_str(), "input" | "textarea" | "select") {
            continue;
        }
        let Some(name) = attr(&tag, "name").map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if form.inputs.len() >= MAX_INPUTS {
            continue;
        }
        form.inputs.push(DiscoveredInput {
            name: name.to_string(),
            value: attr(&tag, "value").unwrap_or("").to_string(),
            r#type: attr(&tag, "type")
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| tag.name.clone()),
            disabled: has_attr(&tag, "disabled"),
        });
    }
    if let Some(form) = current.take() {
        if forms.len() < MAX_FORMS {
            forms.push(form);
        }
    }
    forms
}

/// Bounded, scope-checked crawl of `seed`, returning GET URLs and parameter
/// names discovered in links and GET forms for the active probe stage.
pub async fn discover_probe_targets(
    client: &reqwest::Client,
    seed: &str,
    config: &CrawlConfig,
) -> Vec<DiscoveredTarget> {
    let Ok(seed_url) = reqwest::Url::parse(seed) else {
        return Vec::new();
    };
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: Vec<(String, usize)> = vec![(normalize_url(seed), 0)];
    let mut targets: Vec<DiscoveredTarget> = Vec::new();
    let mut seen_targets: HashSet<(String, String)> = HashSet::new();
    let max_depth = config.max_depth.min(5);

    while let Some((url, depth)) = queue.pop() {
        if visited.len() >= MAX_PAGES || !visited.insert(url.clone()) {
            continue;
        }
        let Ok(parsed) = reqwest::Url::parse(&url) else {
            continue;
        };
        if !is_allowed(&seed_url, &parsed, config) {
            continue;
        }
        let Ok(resp) = client.get(parsed.as_str()).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let body = resp.text().await.unwrap_or_default();
        let mut end = body.len().min(MAX_BODY);
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        let body = &body[..end];

        for (key, _) in parsed.query_pairs() {
            push_target(&mut targets, &mut seen_targets, &url, &key);
        }

        for link in extract_links(body, parsed.as_str()) {
            let Ok(link_url) = reqwest::Url::parse(&link.url) else {
                continue;
            };
            if !is_allowed(&seed_url, &link_url, config) {
                continue;
            }
            for (key, _) in link_url.query_pairs() {
                push_target(&mut targets, &mut seen_targets, &link.url, &key);
            }
            if depth < max_depth && queue.len() < MAX_PAGES * 4 {
                let normalized = normalize_url(&link.url);
                if !visited.contains(&normalized) {
                    queue.push((normalized, depth + 1));
                }
            }
        }

        for form in extract_forms(body, parsed.as_str()) {
            // Only GET forms are probed; POST never carries DAST payloads.
            if form.method != "GET" {
                continue;
            }
            let Ok(form_url) = reqwest::Url::parse(&form.action) else {
                continue;
            };
            if !is_allowed(&seed_url, &form_url, config) {
                continue;
            }
            for input in &form.inputs {
                if input.disabled || input.name.is_empty() {
                    continue;
                }
                let mut with_param = form_url.clone();
                with_param.query_pairs_mut().append_pair(&input.name, "");
                push_target(
                    &mut targets,
                    &mut seen_targets,
                    with_param.as_str(),
                    &input.name,
                );
            }
        }
    }
    targets
}

fn push_target(
    targets: &mut Vec<DiscoveredTarget>,
    seen: &mut HashSet<(String, String)>,
    url: &str,
    param: &str,
) {
    if param.is_empty() || targets.len() >= MAX_TARGETS {
        return;
    }
    let key = (normalize_url(url), param.to_string());
    if seen.insert(key) {
        targets.push(DiscoveredTarget {
            url: url.to_string(),
            param: param.to_string(),
        });
    }
}

struct Tag {
    name: String,
    closing: bool,
    attrs: Vec<(String, String)>,
    inner_text: Option<String>,
}

fn attr<'a>(tag: &'a Tag, key: &str) -> Option<&'a str> {
    tag.attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn has_attr(tag: &Tag, key: &str) -> bool {
    tag.attrs.iter().any(|(k, _)| k == key)
}

/// Minimal, bounded HTML tag tokenizer. Handles quoted attributes and comments;
/// intended for link/form discovery, not spec-compliant DOM parsing.
fn parse_tags(body: &str) -> Vec<Tag> {
    let bytes = body.as_bytes();
    let mut tags = Vec::new();
    let mut i = 0;
    while i < bytes.len() && tags.len() < MAX_LINKS + MAX_FORMS * MAX_INPUTS {
        let Some(rel) = body[i..].find('<') else {
            break;
        };
        let start = i + rel;
        if body[start..].starts_with("<!--") {
            let Some(end) = body[start..].find("-->") else {
                break;
            };
            i = start + end + 3;
            continue;
        }
        let mut j = start + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() && j - start < MAX_TAG_LEN {
            let b = bytes[j];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'>' {
            break;
        }
        let mut raw = &body[start + 1..j];
        let closing = raw.starts_with('/');
        if closing {
            raw = &raw[1..];
        }
        let name_end = raw
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .unwrap_or(raw.len());
        let name = raw[..name_end].to_ascii_lowercase();
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
            let attrs = if closing {
                Vec::new()
            } else {
                parse_attrs(&raw[name_end..])
            };
            let inner_text = if !closing && name == "a" {
                let after = j + 1;
                let end = body[after..]
                    .to_ascii_lowercase()
                    .find("</a")
                    .map(|p| after + p)
                    .unwrap_or(after);
                Some(visible_text(&body[after..end]))
            } else {
                None
            };
            tags.push(Tag {
                name,
                closing,
                attrs,
                inner_text,
            });
        }
        i = j + 1;
    }
    tags
}

fn parse_attrs(raw: &str) -> Vec<(String, String)> {
    let bytes = raw.as_bytes();
    let mut attrs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == key_start {
            i += 1;
            continue;
        }
        let key = raw[key_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let val = raw[val_start..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
                val
            } else {
                let val_start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && bytes[i] != b'>'
                    && bytes[i] != b'/'
                {
                    i += 1;
                }
                raw[val_start..i].to_string()
            }
        } else {
            String::new()
        };
        attrs.push((key, value));
    }
    attrs
}

fn visible_text(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = CrawlConfig::default();
        assert_eq!(config.max_depth, 2);
        assert!(!config.follow_external);
        assert_eq!(config.scope, CrawlScope::SameOrigin);
    }

    #[test]
    fn test_normalize_url() {
        let result = normalize_url("https://example.com/page?b=2&a=1#fragment");
        assert_eq!(result, "https://example.com/page?a=1&b=2");
    }

    #[test]
    fn test_is_allowed_fail_closed() {
        let seed = reqwest::Url::parse("https://example.com/").unwrap();
        let same = reqwest::Url::parse("https://example.com/login").unwrap();
        let other = reqwest::Url::parse("https://other.test/page").unwrap();

        let cfg = CrawlConfig::default();
        assert!(is_allowed(&seed, &same, &cfg));
        assert!(!is_allowed(&seed, &other, &cfg));

        let allow = CrawlConfig {
            follow_external: true,
            scope: CrawlScope::parse("allow-list", &["other.test".to_string()]),
            ..CrawlConfig::default()
        };
        assert!(is_allowed(&seed, &other, &allow));
        assert!(!is_allowed(&seed, &same, &allow));

        let deny = CrawlConfig {
            follow_external: true,
            scope: CrawlScope::parse("deny-list", &["other.test".to_string()]),
            ..CrawlConfig::default()
        };
        assert!(!is_allowed(&seed, &other, &deny));
        assert!(is_allowed(&seed, &same, &deny));
        assert_eq!(CrawlScope::parse("unknown", &[]), CrawlScope::SameOrigin);
    }

    #[test]
    fn test_extract_links_and_forms() {
        let html = r#"
          <!-- <a href="/comment">ignored</a> -->
          <a href="/login?next=%2F">Log <b>in</b></a>
          <a href="/login?next=%2F#frag">Log in</a>
          <link href="/style.css">
          <img src="/a.png">
          <a href="javascript:void(0)">bad</a>
          <form action="/search" method="get">
            <input name="q" value="hi">
            <input name="csrf" disabled>
            <textarea name="note"></textarea>
          </form>
          <form action="/post" method="post">
            <input name="secret">
          </form>
        "#;
        let links = extract_links(html, "https://example.com/");
        let urls: Vec<&str> = links.iter().map(|l| l.url.as_str()).collect();
        assert_eq!(urls.len(), 3);
        assert!(urls.contains(&"https://example.com/login?next=%2F"));
        assert!(links.iter().any(|l| l.tag == "a" && l.text == "Log in"));

        let forms = extract_forms(html, "https://example.com/");
        assert_eq!(forms.len(), 2);
        assert_eq!(forms[0].method, "GET");
        assert_eq!(forms[0].action, "https://example.com/search");
        assert_eq!(forms[0].inputs.len(), 3);
        assert!(forms[0]
            .inputs
            .iter()
            .any(|i| i.name == "csrf" && i.disabled));
        assert_eq!(forms[1].method, "POST");
    }
}
