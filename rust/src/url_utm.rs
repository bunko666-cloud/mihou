//! URL, Query Parameter, UTM Attribution & Referrer Classification for mihou (台灣獼猴).

use serde_json::{json, Map, Value};

use crate::domain_ua::domain_parse_struct;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub valid: bool,
    pub scheme: Option<String>,
    pub userinfo: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
    pub query: Option<String>,
    pub fragment: Option<String>,
    pub reason: Option<&'static str>,
}

fn invalid_url(reason: &'static str) -> ParsedUrl {
    ParsedUrl {
        valid: false,
        scheme: None,
        userinfo: None,
        host: None,
        port: None,
        path: None,
        query: None,
        fragment: None,
        reason: Some(reason),
    }
}

fn is_valid_scheme(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

pub fn url_parse_struct(url: &str) -> ParsedUrl {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return invalid_url("empty_url");
    }

    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b == b' ')
    {
        return invalid_url("invalid_characters");
    }

    let Some(sep_idx) = trimmed.find("://") else {
        return invalid_url("missing_or_invalid_scheme");
    };
    let raw_scheme = &trimmed[..sep_idx];
    if !is_valid_scheme(raw_scheme) {
        return invalid_url("missing_or_invalid_scheme");
    }
    let scheme = raw_scheme.to_ascii_lowercase();
    let after_scheme = &trimmed[sep_idx + 3..];

    // Authority ends at first '/', '?', or '#'
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let rest = &after_scheme[auth_end..];

    // Split optional userinfo@hostport (last '@' in authority)
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(at_idx) => {
            let ui = &authority[..at_idx];
            let ui_opt = if ui.is_empty() {
                None
            } else {
                Some(ui.to_string())
            };
            (ui_opt, &authority[at_idx + 1..])
        }
        None => (None, authority),
    };

    if hostport.is_empty() {
        return invalid_url("empty_host");
    }

    // Parse host and optional :port (handling IPv6 literals [::1]:8080)
    let (host, port) = if hostport.starts_with('[') {
        let Some(close_idx) = hostport.find(']') else {
            return invalid_url("invalid_host");
        };
        let h = hostport[..=close_idx].to_ascii_lowercase();
        let after_bracket = &hostport[close_idx + 1..];
        if after_bracket.is_empty() {
            (h, None)
        } else if let Some(port_str) = after_bracket.strip_prefix(':') {
            if port_str.is_empty() {
                (h, None)
            } else {
                match parse_port(port_str) {
                    Some(p) => (h, Some(p)),
                    None => return invalid_url("invalid_port"),
                }
            }
        } else {
            return invalid_url("invalid_host");
        }
    } else if let Some(colon_idx) = hostport.rfind(':') {
        let h = &hostport[..colon_idx];
        let port_str = &hostport[colon_idx + 1..];
        if h.is_empty() {
            return invalid_url("empty_host");
        }
        if h.contains(':') {
            return invalid_url("invalid_host");
        }
        let port_opt = if port_str.is_empty() {
            None
        } else {
            match parse_port(port_str) {
                Some(p) => Some(p),
                None => return invalid_url("invalid_port"),
            }
        };
        (h.to_ascii_lowercase(), port_opt)
    } else {
        (hostport.to_ascii_lowercase(), None)
    };

    if host.is_empty() {
        return invalid_url("empty_host");
    }

    // Split #fragment
    let (before_frag, fragment) = match rest.find('#') {
        Some(idx) => (&rest[..idx], Some(rest[idx + 1..].to_string())),
        None => (rest, None),
    };

    // Split ?query
    let (path_str, query) = match before_frag.find('?') {
        Some(idx) => (&before_frag[..idx], Some(before_frag[idx + 1..].to_string())),
        None => (before_frag, None),
    };

    ParsedUrl {
        valid: true,
        scheme: Some(scheme),
        userinfo,
        host: Some(host),
        port,
        path: Some(path_str.to_string()),
        query,
        fragment,
        reason: None,
    }
}

fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = s.parse::<u32>().ok()?;
    if (1..=65535).contains(&val) {
        Some(val as u16)
    } else {
        None
    }
}

pub fn url_parse(url: &str) -> Value {
    let p = url_parse_struct(url);
    json!({
        "valid": p.valid,
        "scheme": p.scheme,
        "userinfo": p.userinfo,
        "host": p.host,
        "port": p.port,
        "path": p.path,
        "query": p.query,
        "fragment": p.fragment,
        "reason": p.reason,
    })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn read_pct_byte(bytes: &[u8], i: usize) -> Option<u8> {
    if i + 2 < bytes.len() && bytes[i] == b'%' {
        let hi = hex_val(bytes[i + 1])?;
        let lo = hex_val(bytes[i + 2])?;
        Some((hi << 4) | lo)
    } else {
        None
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Normalize percent-encoding: uppercase hex digits, decode RFC 3986 unreserved ASCII chars.
fn normalize_percent_encoding(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(val) = read_pct_byte(bytes, i) {
            if is_unreserved(val) {
                out.push(val as char);
            } else {
                out.push_str(&format!("%{:02X}", val));
            }
            i += 3;
        } else {
            // Preserve valid UTF-8 char starting at byte index i
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Decode query key/value component ('+' -> ' ', valid non-NUL UTF-8 %XX decoded).
/// Invalid %XX or invalid UTF-8 sequences are preserved literally so PL/pgSQL matches 100%.
pub fn decode_query_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(' ');
            i += 1;
            continue;
        }
        if let Some(b0) = read_pct_byte(bytes, i) {
            if b0 >= 0x01 && b0 <= 0x7F {
                out.push(b0 as char);
                i += 3;
                continue;
            }
            // 2-byte UTF-8
            if (0xC2..=0xDF).contains(&b0) {
                if let Some(b1) = read_pct_byte(bytes, i + 3) {
                    if (0x80..=0xBF).contains(&b1) {
                        if let Ok(st) = std::str::from_utf8(&[b0, b1]) {
                            out.push_str(st);
                            i += 6;
                            continue;
                        }
                    }
                }
            }
            // 3-byte UTF-8
            if (0xE0..=0xEF).contains(&b0) {
                if let (Some(b1), Some(b2)) =
                    (read_pct_byte(bytes, i + 3), read_pct_byte(bytes, i + 6))
                {
                    if let Ok(st) = std::str::from_utf8(&[b0, b1, b2]) {
                        out.push_str(st);
                        i += 9;
                        continue;
                    }
                }
            }
            // 4-byte UTF-8
            if (0xF0..=0xF4).contains(&b0) {
                if let (Some(b1), Some(b2), Some(b3)) = (
                    read_pct_byte(bytes, i + 3),
                    read_pct_byte(bytes, i + 6),
                    read_pct_byte(bytes, i + 9),
                ) {
                    if let Ok(st) = std::str::from_utf8(&[b0, b1, b2, b3]) {
                        out.push_str(st);
                        i += 12;
                        continue;
                    }
                }
            }
            // Invalid UTF-8 or NUL byte (%00): keep literal '%' and advance by 1
            out.push('%');
            i += 1;
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// RFC 3986 Section 5.2.4 remove_dot_segments.
fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output: Vec<&str> = Vec::new();

    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("/./") {
            input = &input[2..]; // replace "/./" with "/"
            let _ = rest;
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            input = &input[3..]; // replace "/../" with "/"
            output.pop();
        } else if input == "/.." {
            input = "/";
            output.pop();
        } else if input == "." || input == ".." {
            input = "";
        } else {
            // Move first path segment (including initial '/' if any) to output
            let search_start = if input.starts_with('/') { 1 } else { 0 };
            let next_slash = input[search_start..]
                .find('/')
                .map(|pos| pos + search_start)
                .unwrap_or(input.len());
            output.push(&input[..next_slash]);
            input = &input[next_slash..];
        }
    }

    output.concat()
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

pub fn url_normalize(url: &str) -> Option<String> {
    let p = url_parse_struct(url);
    if !p.valid {
        return None;
    }

    let scheme = p.scheme?;
    let raw_host = p.host?;
    let host = raw_host.strip_suffix('.').unwrap_or(&raw_host);

    let port = match p.port {
        Some(port_num) if default_port(&scheme) == Some(port_num) => None,
        other => other,
    };

    let raw_path = p.path.unwrap_or_default();
    let norm_path = if raw_path.is_empty() {
        "/".to_string()
    } else {
        let resolved = remove_dot_segments(&raw_path);
        let enc = normalize_percent_encoding(&resolved);
        if enc.is_empty() {
            "/".to_string()
        } else {
            enc
        }
    };

    let norm_query = match p.query {
        Some(q) if !q.is_empty() => {
            let mut pairs: Vec<(String, Option<String>)> = Vec::new();
            for seg in q.split('&') {
                if seg.is_empty() {
                    continue;
                }
                match seg.find('=') {
                    Some(eq) => {
                        let k = normalize_percent_encoding(&seg[..eq]);
                        let v = normalize_percent_encoding(&seg[eq + 1..]);
                        pairs.push((k, Some(v)));
                    }
                    None => {
                        let k = normalize_percent_encoding(seg);
                        pairs.push((k, None));
                    }
                }
            }
            pairs.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.as_deref().unwrap_or("").cmp(b.1.as_deref().unwrap_or("")))
            });
            if pairs.is_empty() {
                None
            } else {
                let joined = pairs
                    .into_iter()
                    .map(|(k, v)| match v {
                        Some(val) => format!("{k}={val}"),
                        None => k,
                    })
                    .collect::<Vec<_>>()
                    .join("&");
                Some(joined)
            }
        }
        _ => None,
    };

    let mut out = String::new();
    out.push_str(&scheme);
    out.push_str("://");
    if let Some(ui) = p.userinfo {
        out.push_str(&ui);
        out.push('@');
    }
    out.push_str(host);
    if let Some(port_num) = port {
        out.push(':');
        out.push_str(&port_num.to_string());
    }
    out.push_str(&norm_path);
    if let Some(q) = norm_query {
        out.push('?');
        out.push_str(&q);
    }
    Some(out)
}

fn extract_raw_query(input: &str) -> &str {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return "";
    }
    let before_frag = match trimmed.find('#') {
        Some(i) => &trimmed[..i],
        None => trimmed,
    };
    if before_frag.contains("://") {
        match before_frag.find('?') {
            Some(i) => &before_frag[i + 1..],
            None => "",
        }
    } else if let Some(rest) = before_frag.strip_prefix('?') {
        rest
    } else if let Some(i) = before_frag.find('?') {
        &before_frag[i + 1..]
    } else {
        before_frag
    }
}

pub fn query_params(url: &str) -> Value {
    let raw_q = extract_raw_query(url);
    let mut map: Map<String, Value> = Map::new();
    if raw_q.is_empty() {
        return Value::Object(map);
    }

    for seg in raw_q.split('&') {
        if seg.is_empty() {
            continue;
        }
        let (rk, rv) = match seg.find('=') {
            Some(eq) => (&seg[..eq], &seg[eq + 1..]),
            None => (seg, ""),
        };
        let key = decode_query_component(rk);
        let val = decode_query_component(rv);

        match map.get_mut(&key) {
            None => {
                map.insert(key, Value::String(val));
            }
            Some(existing) => match existing {
                Value::Array(arr) => {
                    arr.push(Value::String(val));
                }
                Value::String(prev) => {
                    let prev_owned = std::mem::take(prev);
                    *existing = Value::Array(vec![Value::String(prev_owned), Value::String(val)]);
                }
                _ => {}
            },
        }
    }

    Value::Object(map)
}

pub fn utm_parse(url: &str) -> Value {
    let raw_q = extract_raw_query(url);

    let mut utm_source: Option<String> = None;
    let mut utm_medium: Option<String> = None;
    let mut utm_campaign: Option<String> = None;
    let mut utm_term: Option<String> = None;
    let mut utm_content: Option<String> = None;
    let mut gclid: Option<String> = None;
    let mut fbclid: Option<String> = None;

    for seg in raw_q.split('&') {
        if seg.is_empty() {
            continue;
        }
        let (rk, rv) = match seg.find('=') {
            Some(eq) => (&seg[..eq], &seg[eq + 1..]),
            None => (seg, ""),
        };
        let key = decode_query_component(rk).to_ascii_lowercase();
        let val = decode_query_component(rv);
        let val_trimmed = val.trim();
        if val_trimmed.is_empty() {
            continue;
        }
        let v = val_trimmed.to_string();
        match key.as_str() {
            "utm_source" if utm_source.is_none() => utm_source = Some(v),
            "utm_medium" if utm_medium.is_none() => utm_medium = Some(v),
            "utm_campaign" if utm_campaign.is_none() => utm_campaign = Some(v),
            "utm_term" if utm_term.is_none() => utm_term = Some(v),
            "utm_content" if utm_content.is_none() => utm_content = Some(v),
            "gclid" if gclid.is_none() => gclid = Some(v),
            "fbclid" if fbclid.is_none() => fbclid = Some(v),
            _ => {}
        }
    }

    let has_utm = utm_source.is_some()
        || utm_medium.is_some()
        || utm_campaign.is_some()
        || utm_term.is_some()
        || utm_content.is_some();
    let has_click_id = gclid.is_some() || fbclid.is_some();

    json!({
        "utm_source": utm_source,
        "utm_medium": utm_medium,
        "utm_campaign": utm_campaign,
        "utm_term": utm_term,
        "utm_content": utm_content,
        "gclid": gclid,
        "fbclid": fbclid,
        "has_utm": has_utm,
        "has_click_id": has_click_id,
    })
}

const SOCIAL_SOURCES: &[&str] = &[
    "facebook",
    "fb",
    "instagram",
    "ig",
    "twitter",
    "x",
    "t.co",
    "linkedin",
    "tiktok",
    "youtube",
    "yt",
    "pinterest",
    "reddit",
    "threads",
    "line",
    "dcard",
    "ptt",
    "plurk",
    "weibo",
    "wechat",
];

const SEARCH_SOURCES: &[&str] = &[
    "google",
    "bing",
    "yahoo",
    "duckduckgo",
    "baidu",
    "yandex",
    "ecosia",
    "naver",
    "ask",
    "aol",
    "qwant",
    "brave",
    "kagi",
];

const EMAIL_SOURCES: &[&str] = &[
    "email",
    "e-mail",
    "e_mail",
    "newsletter",
    "edm",
    "mailchimp",
    "sendgrid",
    "klaviyo",
];

pub fn utm_source_group(source: &str, medium: &str) -> &'static str {
    let s = source.trim().to_ascii_lowercase();
    let m = medium.trim().to_ascii_lowercase();

    // 1. direct
    if matches!(s.as_str(), "" | "(direct)" | "direct")
        && matches!(m.as_str(), "" | "(none)" | "none" | "(not set)")
    {
        return "direct";
    }

    // 2. email
    if matches!(
        m.as_str(),
        "email" | "e-mail" | "e_mail" | "newsletter" | "edm"
    ) || EMAIL_SOURCES.contains(&s.as_str())
    {
        return "email";
    }

    // 3. affiliate
    if matches!(m.as_str(), "affiliate" | "affiliates" | "partner") {
        return "affiliate";
    }

    let is_social_src = SOCIAL_SOURCES.contains(&s.as_str());
    let is_search_src = SEARCH_SOURCES.contains(&s.as_str());

    // 4. paid_social
    if matches!(
        m.as_str(),
        "paid_social" | "paidsocial" | "social_paid" | "social-paid" | "paid-social"
    ) || (is_social_src
        && matches!(
            m.as_str(),
            "cpc" | "ppc" | "paid" | "cpm" | "cpv" | "cpa" | "ads" | "ad"
        ))
    {
        return "paid_social";
    }

    // 5. paid_search
    if matches!(
        m.as_str(),
        "paid_search" | "paidsearch" | "search_paid" | "search-paid" | "paid-search"
    ) || (is_search_src
        && matches!(m.as_str(), "cpc" | "ppc" | "paid" | "sem" | "ads" | "ad"))
        || matches!(m.as_str(), "cpc" | "ppc" | "sem")
    {
        return "paid_search";
    }

    // 6. display
    if matches!(
        m.as_str(),
        "display"
            | "banner"
            | "cpm"
            | "programmatic"
            | "retargeting"
            | "remarketing"
            | "gdn"
            | "native"
            | "interstitial"
    ) {
        return "display";
    }

    // 7. organic_social
    if matches!(
        m.as_str(),
        "social" | "social-network" | "social-media" | "social_media" | "organic_social" | "sm"
    ) || is_social_src
    {
        return "organic_social";
    }

    // 8. organic_search
    if matches!(m.as_str(), "organic" | "organic_search" | "search") || is_search_src {
        return "organic_search";
    }

    // 9. referral
    if matches!(m.as_str(), "referral" | "ref" | "link" | "website") {
        return "referral";
    }

    // 10. other
    "other"
}

fn classify_referrer_host(host: &str, reg_domain: Option<&str>) -> &'static str {
    let h = host.to_ascii_lowercase();
    let d = reg_domain.unwrap_or(&h);

    // Webmail hosts first (before yahoo/google general search)
    if h.starts_with("mail.google.")
        || h.starts_with("mail.yahoo.")
        || h.starts_with("tw.mail.yahoo.")
        || h.starts_with("outlook.live.")
        || h.starts_with("outlook.office.")
        || h.starts_with("mail.proton.")
    {
        return "email";
    }

    // Search engines
    if d.starts_with("google.")
        || matches!(
            d,
            "bing.com"
                | "duckduckgo.com"
                | "baidu.com"
                | "ecosia.org"
                | "qwant.com"
                | "kagi.com"
                | "ask.com"
        )
        || d.starts_with("yandex.")
        || h.contains("search.yahoo.")
        || h == "search.naver.com"
        || h == "search.brave.com"
    {
        return "organic_search";
    }

    // Social networks (including Taiwan LINE, Dcard, PTT, Plurk)
    if matches!(
        d,
        "facebook.com"
            | "fb.com"
            | "instagram.com"
            | "twitter.com"
            | "x.com"
            | "t.co"
            | "linkedin.com"
            | "lnkd.in"
            | "youtube.com"
            | "youtu.be"
            | "tiktok.com"
            | "reddit.com"
            | "pinterest.com"
            | "threads.net"
            | "line.me"
            | "dcard.tw"
            | "ptt.cc"
            | "plurk.com"
            | "weibo.com"
    ) {
        return "organic_social";
    }

    "referral"
}

pub fn referrer_classify(referrer: &str, landing_url: &str) -> Value {
    let land_parsed = url_parse_struct(landing_url);
    let land_host = if land_parsed.valid {
        land_parsed.host.clone()
    } else {
        None
    };
    let land_domain = land_host
        .as_deref()
        .and_then(|h| domain_parse_struct(h).registrable_domain);

    let ref_trimmed = referrer.trim();
    if ref_trimmed.is_empty() {
        return json!({
            "referrer_host": Value::Null,
            "landing_host": land_host,
            "referrer_domain": Value::Null,
            "landing_domain": land_domain,
            "channel_group": "direct",
            "relation": "direct",
            "is_internal": false,
        });
    }

    let ref_parsed = url_parse_struct(ref_trimmed);
    if !ref_parsed.valid {
        return json!({
            "referrer_host": Value::Null,
            "landing_host": land_host,
            "referrer_domain": Value::Null,
            "landing_domain": land_domain,
            "channel_group": "other",
            "relation": "invalid",
            "is_internal": false,
        });
    }

    let ref_host = ref_parsed.host.unwrap_or_default();
    let ref_domain = domain_parse_struct(&ref_host).registrable_domain;

    let is_internal = match (&land_host, &land_domain, &ref_domain) {
        (Some(lh), _, _) if lh == &ref_host => true,
        (_, Some(ld), Some(rd)) if ld == rd => true,
        _ => false,
    };

    let (relation, channel_group) = if is_internal {
        ("internal", "internal")
    } else {
        (
            "external",
            classify_referrer_host(&ref_host, ref_domain.as_deref()),
        )
    };

    json!({
        "referrer_host": ref_host,
        "landing_host": land_host,
        "referrer_domain": ref_domain,
        "landing_domain": land_domain,
        "channel_group": channel_group,
        "relation": relation,
        "is_internal": is_internal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_parse_and_normalize() {
        let p = url_parse_struct("HTTPS://User:Pass@Example.COM:443/a/b/../c/./%7e?z=1&a=2#sec");
        assert!(p.valid);
        assert_eq!(p.scheme.as_deref(), Some("https"));
        assert_eq!(p.userinfo.as_deref(), Some("User:Pass"));
        assert_eq!(p.host.as_deref(), Some("example.com"));
        assert_eq!(p.port, Some(443));
        assert_eq!(p.fragment.as_deref(), Some("sec"));

        let n = url_normalize("HTTPS://Example.COM.:443/a/b/../c/./%7e?b=2&a=1&b=1#frag").unwrap();
        assert_eq!(n, "https://example.com/a/c/~?a=1&b=1&b=2");

        let n2 = url_normalize("http://example.com:80").unwrap();
        assert_eq!(n2, "http://example.com/");

        let n3 = url_normalize("http://example.com:8080/p/%2f").unwrap();
        assert_eq!(n3, "http://example.com:8080/p/%2F");

        assert_eq!(url_normalize("not-a-url"), None);
    }

    #[test]
    fn test_query_and_utm() {
        let q = query_params("https://example.com/s?tag=rust&tag=pg&q=%E5%8F%B0%E7%81%A3+SQL&empty=");
        assert_eq!(q["tag"], json!(["rust", "pg"]));
        assert_eq!(q["q"], "台灣 SQL");
        assert_eq!(q["empty"], "");

        let u = utm_parse(
            "https://shop.example.com.tw/?utm_source=Google&utm_medium=cpc&utm_campaign=winter&gclid=abc123",
        );
        assert_eq!(u["utm_source"], "Google");
        assert_eq!(u["utm_medium"], "cpc");
        assert_eq!(u["utm_campaign"], "winter");
        assert_eq!(u["gclid"], "abc123");
        assert_eq!(u["fbclid"], Value::Null);
        assert_eq!(u["has_utm"], true);
        assert_eq!(u["has_click_id"], true);
    }

    #[test]
    fn test_utm_source_group_and_referrer() {
        assert_eq!(utm_source_group("", ""), "direct");
        assert_eq!(utm_source_group("(direct)", "(none)"), "direct");
        assert_eq!(utm_source_group("google", "cpc"), "paid_search");
        assert_eq!(utm_source_group("google", "organic"), "organic_search");
        assert_eq!(utm_source_group("facebook", "cpc"), "paid_social");
        assert_eq!(utm_source_group("dcard", "social"), "organic_social");
        assert_eq!(utm_source_group("newsletter", "email"), "email");
        assert_eq!(utm_source_group("shopback", "affiliate"), "affiliate");
        assert_eq!(utm_source_group("gdn", "display"), "display");
        assert_eq!(utm_source_group("blog.example.tw", "referral"), "referral");
        assert_eq!(utm_source_group("mystery", "custom"), "other");

        let r1 = referrer_classify(
            "https://www.google.com.tw/search?q=mihou",
            "https://shop.example.com.tw/item/1",
        );
        assert_eq!(r1["channel_group"], "organic_search");
        assert_eq!(r1["relation"], "external");
        assert_eq!(r1["is_internal"], false);

        let r2 = referrer_classify(
            "https://blog.example.com.tw/post",
            "https://shop.example.com.tw/item/1",
        );
        assert_eq!(r2["channel_group"], "internal");
        assert_eq!(r2["relation"], "internal");
        assert_eq!(r2["is_internal"], true);

        let r3 = referrer_classify("", "https://shop.example.com.tw/");
        assert_eq!(r3["channel_group"], "direct");
    }
}
