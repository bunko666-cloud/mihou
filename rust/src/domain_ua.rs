//! Domain & User-Agent parsing for mihou (台灣獼猴).

use serde_json::{json, Value};

/// Documented embedded multi-label public suffix list (2-label suffixes).
/// Includes Taiwan (.tw) second-level domains, common ccTLD second-level domains,
/// and common static hosting platform suffixes.
pub const MULTI_LABEL_SUFFIXES: &[&str] = &[
    // Taiwan (.tw)
    "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw", "idv.tw", "game.tw", "ebiz.tw", "club.tw",
    "mil.tw",
    // United Kingdom (.uk)
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "nhs.uk", "police.uk",
    // Australia (.au)
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    // Japan (.jp)
    "co.jp", "or.jp", "ne.jp", "ac.jp", "ad.jp", "ed.jp", "go.jp", "gr.jp", "lg.jp",
    // Hong Kong (.hk)
    "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk", "idv.hk",
    // Singapore (.sg)
    "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg", "per.sg",
    // China (.cn)
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    // Korea (.kr)
    "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr", "re.kr",
    // New Zealand (.nz)
    "co.nz", "org.nz", "govt.nz", "ac.nz", "net.nz",
    // Brazil (.br)
    "com.br", "org.br", "gov.br", "edu.br", "net.br",
    // India (.in)
    "co.in", "org.in", "gov.in", "ac.in", "net.in", "edu.in",
    // Malaysia (.my)
    "com.my", "org.my", "gov.my", "edu.my", "net.my",
    // Thailand (.th)
    "co.th", "or.th", "go.th", "ac.th", "in.th", "net.th",
    // Vietnam (.vn)
    "com.vn", "org.vn", "gov.vn", "edu.vn", "net.vn",
    // Indonesia (.id)
    "co.id", "or.id", "go.id", "ac.id", "web.id", "my.id",
    // Philippines (.ph)
    "com.ph", "org.ph", "gov.ph", "edu.ph", "net.ph",
    // South Africa (.za)
    "co.za", "org.za", "gov.za", "ac.za", "net.za",
    // Mexico (.mx)
    "com.mx", "org.mx", "gob.mx", "edu.mx", "net.mx",
    // Israel (.il)
    "co.il", "org.il", "gov.il", "ac.il", "net.il",
    // Turkey (.tr)
    "com.tr", "org.tr", "gov.tr", "edu.tr", "net.tr",
    // Common hosting platform suffixes
    "github.io", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com", "appspot.com",
    "cloudfront.net", "amazonaws.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDomain {
    pub valid: bool,
    pub is_ip: bool,
    pub normalized_host: Option<String>,
    pub subdomain: Option<String>,
    pub registrable_domain: Option<String>,
    pub public_suffix: Option<String>,
    pub reason: Option<&'static str>,
}

fn invalid_domain(reason: &'static str) -> ParsedDomain {
    ParsedDomain {
        valid: false,
        is_ip: false,
        normalized_host: None,
        subdomain: None,
        registrable_domain: None,
        public_suffix: None,
        reason: Some(reason),
    }
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    for p in parts {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if p.len() > 1 && p.starts_with('0') {
            return false;
        }
        if p.parse::<u16>().map(|n| n > 255).unwrap_or(true) {
            return false;
        }
    }
    true
}

fn is_ipv6_literal(s: &str) -> bool {
    let inner = if s.starts_with('[') && s.ends_with(']') && s.len() >= 4 {
        &s[1..s.len() - 1]
    } else {
        s
    };
    if !inner.contains(':') || inner.len() < 2 || inner.len() > 45 {
        return false;
    }
    inner
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
}

fn is_valid_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let bytes = label.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    // Allow ASCII letters, digits, hyphen, and underscore (underscore appears in some DNS records)
    // plus non-ASCII UTF-8 characters (IDN).
    label
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || !c.is_ascii())
}

pub fn domain_parse_struct(host: &str) -> ParsedDomain {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return invalid_domain("empty_host");
    }
    let lower = trimmed.to_ascii_lowercase();

    // Check IPv6 first (before stripping trailing dot)
    if lower.contains(':') {
        if is_ipv6_literal(&lower) {
            return ParsedDomain {
                valid: true,
                is_ip: true,
                normalized_host: Some(lower),
                subdomain: None,
                registrable_domain: None,
                public_suffix: None,
                reason: None,
            };
        }
        return invalid_domain("invalid_host");
    }

    let normalized = lower.strip_suffix('.').unwrap_or(&lower);
    if normalized.is_empty() || normalized.len() > 253 {
        return invalid_domain("invalid_host");
    }

    if is_ipv4(normalized) {
        return ParsedDomain {
            valid: true,
            is_ip: true,
            normalized_host: Some(normalized.to_string()),
            subdomain: None,
            registrable_domain: None,
            public_suffix: None,
            reason: None,
        };
    }

    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.iter().any(|l| !is_valid_label(l)) {
        return invalid_domain("invalid_host");
    }

    if labels.len() == 1 {
        return ParsedDomain {
            valid: true,
            is_ip: false,
            normalized_host: Some(normalized.to_string()),
            subdomain: None,
            registrable_domain: None,
            public_suffix: None,
            reason: None,
        };
    }

    // Check embedded 2-label suffix list
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let suffix_len = if MULTI_LABEL_SUFFIXES.contains(&last_two.as_str()) {
        2
    } else {
        1
    };

    let public_suffix = if suffix_len == 2 {
        last_two
    } else {
        labels[labels.len() - 1].to_string()
    };

    let (registrable_domain, subdomain) = if labels.len() == suffix_len {
        (None, None)
    } else {
        let reg_start = labels.len() - suffix_len - 1;
        let reg = labels[reg_start..].join(".");
        let sub = if reg_start > 0 {
            Some(labels[..reg_start].join("."))
        } else {
            None
        };
        (Some(reg), sub)
    };

    ParsedDomain {
        valid: true,
        is_ip: false,
        normalized_host: Some(normalized.to_string()),
        subdomain,
        registrable_domain,
        public_suffix: Some(public_suffix),
        reason: None,
    }
}

pub fn domain_parse(host: &str) -> Value {
    let p = domain_parse_struct(host);
    json!({
        "valid": p.valid,
        "is_ip": p.is_ip,
        "normalized_host": p.normalized_host,
        "subdomain": p.subdomain,
        "registrable_domain": p.registrable_domain,
        "public_suffix": p.public_suffix,
        "reason": p.reason,
    })
}

pub fn domain_is_tw(host: &str) -> bool {
    let p = domain_parse_struct(host);
    if !p.valid || p.is_ip {
        return false;
    }
    match p.normalized_host {
        Some(h) => h.ends_with(".tw"),
        None => false,
    }
}

// =========================================================================
// User-Agent parsing
// =========================================================================

const BOT_PATTERNS: &[&str] = &[
    "bot",
    "spider",
    "crawler",
    "slurp",
    "bingpreview",
    "mediapartners-google",
    "adsbot-google",
    "googleother",
    "facebookexternalhit",
    "facebot",
    "twitterbot",
    "linkedinbot",
    "slackbot",
    "discordbot",
    "telegrambot",
    "whatsapp",
    "line-poker",
    "applebot",
    "duckduckbot",
    "baiduspider",
    "yandex",
    "semrush",
    "ahrefs",
    "mj12bot",
    "petalbot",
    "bytespider",
    "gptbot",
    "claudebot",
    "anthropic-ai",
    "perplexitybot",
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "go-http-client",
    "java/",
    "apache-httpclient",
    "okhttp/",
    "axios/",
    "node-fetch",
    "postmanruntime",
    "insomnia/",
    "headlesschrome",
    "phantomjs",
    "selenium",
    "playwright",
    "puppeteer",
];

fn extract_version_after(ua: &str, token: &str, underscore_to_dot: bool) -> Option<String> {
    let lower_ua = ua.to_ascii_lowercase();
    let lower_tok = token.to_ascii_lowercase();
    let idx = lower_ua.find(&lower_tok)?;
    let rest = &ua[idx + lower_tok.len()..];
    let mut out = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            out.push(ch);
        } else if underscore_to_dot && ch == '_' {
            out.push('.');
        } else {
            break;
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn ua_is_bot(ua: &str) -> bool {
    let lower = ua.to_ascii_lowercase();
    BOT_PATTERNS.iter().any(|p| lower.contains(p))
}

fn detect_browser(ua: &str, is_bot: bool) -> (&'static str, Option<String>) {
    let lower = ua.to_ascii_lowercase();

    if is_bot {
        let bot_browsers: &[(&str, &str)] = &[
            ("googlebot/", "Googlebot"),
            ("bingbot/", "Bingbot"),
            ("gptbot/", "GPTBot"),
            ("claudebot/", "ClaudeBot"),
            ("applebot/", "Applebot"),
            ("duckduckbot/", "DuckDuckBot"),
            ("baiduspider/", "Baiduspider"),
            ("curl/", "curl"),
            ("wget/", "Wget"),
            ("python-requests/", "python-requests"),
            ("go-http-client/", "Go-http-client"),
            ("headlesschrome/", "HeadlessChrome"),
        ];
        for (tok, name) in bot_browsers {
            if lower.contains(tok) {
                return (name, extract_version_after(ua, tok, false));
            }
        }
    }

    if lower.contains("edg/") {
        return ("Edge", extract_version_after(ua, "Edg/", false));
    }
    if lower.contains("edga/") {
        return ("Edge", extract_version_after(ua, "EdgA/", false));
    }
    if lower.contains("edgios/") {
        return ("Edge", extract_version_after(ua, "EdgiOS/", false));
    }
    if lower.contains("edge/") {
        return ("Edge", extract_version_after(ua, "Edge/", false));
    }
    if lower.contains("opr/") {
        return ("Opera", extract_version_after(ua, "OPR/", false));
    }
    if lower.contains("opera/") {
        return ("Opera", extract_version_after(ua, "Opera/", false));
    }
    if lower.contains("samsungbrowser/") {
        return (
            "Samsung Internet",
            extract_version_after(ua, "SamsungBrowser/", false),
        );
    }
    if lower.contains("line/") {
        return ("LINE", extract_version_after(ua, "Line/", false));
    }
    if lower.contains("fban/") || lower.contains("fbav/") {
        return ("Facebook App", extract_version_after(ua, "FBAV/", false));
    }
    if lower.contains("instagram ") {
        return (
            "Instagram",
            extract_version_after(ua, "Instagram ", false),
        );
    }
    if lower.contains("crios/") {
        return ("Chrome", extract_version_after(ua, "CriOS/", false));
    }
    if lower.contains("fxios/") {
        return ("Firefox", extract_version_after(ua, "FxiOS/", false));
    }
    if lower.contains("firefox/") {
        return ("Firefox", extract_version_after(ua, "Firefox/", false));
    }
    if lower.contains("chrome/") {
        return ("Chrome", extract_version_after(ua, "Chrome/", false));
    }
    if lower.contains("safari/") {
        let ver = extract_version_after(ua, "Version/", false)
            .or_else(|| extract_version_after(ua, "Safari/", false));
        return ("Safari", ver);
    }
    if lower.contains("trident/") {
        return ("Internet Explorer", extract_version_after(ua, "rv:", false));
    }
    if lower.contains("msie ") {
        return (
            "Internet Explorer",
            extract_version_after(ua, "MSIE ", false),
        );
    }

    if is_bot {
        ("Bot", None)
    } else {
        ("Unknown", None)
    }
}

fn detect_os(ua: &str) -> (&'static str, Option<String>) {
    let lower = ua.to_ascii_lowercase();

    if lower.contains("iphone") || lower.contains("ipod") {
        let ver = extract_version_after(ua, "iPhone OS ", true)
            .or_else(|| extract_version_after(ua, "CPU OS ", true));
        return ("iOS", ver);
    }
    if lower.contains("ipad") {
        let ver = extract_version_after(ua, "CPU OS ", true)
            .or_else(|| extract_version_after(ua, "OS ", true));
        return ("iPadOS", ver);
    }
    if lower.contains("android") {
        let ver = extract_version_after(ua, "Android ", false);
        return ("Android", ver);
    }
    if lower.contains("windows nt ") {
        let raw = extract_version_after(ua, "Windows NT ", false);
        let mapped = raw.map(|v| match v.as_str() {
            "10.0" => "10".to_string(),
            "6.3" => "8.1".to_string(),
            "6.2" => "8".to_string(),
            "6.1" => "7".to_string(),
            "6.0" => "Vista".to_string(),
            "5.1" => "XP".to_string(),
            _ => v,
        });
        return ("Windows", mapped);
    }
    if lower.contains("windows") {
        return ("Windows", None);
    }
    if lower.contains("mac os x ") {
        let ver = extract_version_after(ua, "Mac OS X ", true);
        return ("macOS", ver);
    }
    if lower.contains("macintosh") || lower.contains("mac os x") {
        return ("macOS", None);
    }
    if lower.contains("cros ") {
        return ("ChromeOS", None);
    }
    if lower.contains("linux") {
        return ("Linux", None);
    }

    ("Unknown", None)
}

pub fn ua_device_type(ua: &str) -> &'static str {
    if ua_is_bot(ua) {
        return "bot";
    }
    let lower = ua.to_ascii_lowercase();
    if lower.contains("ipad")
        || lower.contains("tablet")
        || lower.contains("silk/")
        || lower.contains("playbook")
        || (lower.contains("android") && !lower.contains("mobile"))
    {
        return "tablet";
    }
    if lower.contains("iphone")
        || lower.contains("ipod")
        || lower.contains("mobile")
        || lower.contains("windows phone")
        || lower.contains("blackberry")
    {
        return "mobile";
    }
    if lower.contains("windows")
        || lower.contains("macintosh")
        || lower.contains("mac os x")
        || lower.contains("x11")
        || lower.contains("cros ")
        || lower.contains("linux")
    {
        return "desktop";
    }
    "other"
}

pub fn ua_parse(ua: &str) -> Value {
    let is_bot = ua_is_bot(ua);
    let (browser, browser_version) = detect_browser(ua, is_bot);
    let (os, os_version) = detect_os(ua);
    let device_type = ua_device_type(ua);

    json!({
        "browser": browser,
        "browser_version": browser_version,
        "os": os,
        "os_version": os_version,
        "device_type": device_type,
        "is_bot": is_bot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_parse_taiwan_and_global() {
        let d = domain_parse_struct("Shop.Example.COM.TW.");
        assert!(d.valid);
        assert!(!d.is_ip);
        assert_eq!(d.normalized_host.as_deref(), Some("shop.example.com.tw"));
        assert_eq!(d.subdomain.as_deref(), Some("shop"));
        assert_eq!(d.registrable_domain.as_deref(), Some("example.com.tw"));
        assert_eq!(d.public_suffix.as_deref(), Some("com.tw"));
        assert!(domain_is_tw("Shop.Example.COM.TW."));
        assert!(domain_is_tw("ntu.edu.tw"));
        assert!(domain_is_tw("moi.gov.tw"));
        assert!(!domain_is_tw("example.com"));
        assert!(!domain_is_tw("127.0.0.1"));

        let uk = domain_parse_struct("a.b.bbc.co.uk");
        assert_eq!(uk.subdomain.as_deref(), Some("a.b"));
        assert_eq!(uk.registrable_domain.as_deref(), Some("bbc.co.uk"));
        assert_eq!(uk.public_suffix.as_deref(), Some("co.uk"));

        let au = domain_parse_struct("abc.com.au");
        assert_eq!(au.subdomain, None);
        assert_eq!(au.registrable_domain.as_deref(), Some("abc.com.au"));
        assert_eq!(au.public_suffix.as_deref(), Some("com.au"));

        let suffix_only = domain_parse_struct("com.tw");
        assert!(suffix_only.valid);
        assert_eq!(suffix_only.registrable_domain, None);
        assert_eq!(suffix_only.public_suffix.as_deref(), Some("com.tw"));

        let ip = domain_parse_struct("192.168.1.1");
        assert!(ip.valid && ip.is_ip);
        assert_eq!(ip.registrable_domain, None);

        let bad = domain_parse_struct("-bad..host");
        assert!(!bad.valid);
    }

    #[test]
    fn test_ua_parse_variants() {
        let chrome = ua_parse(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        );
        assert_eq!(chrome["browser"], "Chrome");
        assert_eq!(chrome["browser_version"], "131.0.0.0");
        assert_eq!(chrome["os"], "macOS");
        assert_eq!(chrome["os_version"], "10.15.7");
        assert_eq!(chrome["device_type"], "desktop");
        assert_eq!(chrome["is_bot"], false);

        let iphone = ua_parse(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
        );
        assert_eq!(iphone["browser"], "Safari");
        assert_eq!(iphone["browser_version"], "18.1");
        assert_eq!(iphone["os"], "iOS");
        assert_eq!(iphone["os_version"], "18.1");
        assert_eq!(iphone["device_type"], "mobile");

        let ipad = ua_parse(
            "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
        );
        assert_eq!(ipad["os"], "iPadOS");
        assert_eq!(ipad["device_type"], "tablet");

        let gbot = ua_parse(
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        );
        assert_eq!(gbot["browser"], "Googlebot");
        assert_eq!(gbot["browser_version"], "2.1");
        assert_eq!(gbot["device_type"], "bot");
        assert_eq!(gbot["is_bot"], true);

        assert_eq!(ua_device_type("curl/8.5.0"), "bot");
        assert_eq!(ua_device_type("CustomApp/1.0"), "other");
    }
}
