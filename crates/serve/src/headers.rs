//! A site's own headers at a site host, from the `_headers` file at its
//! bundle's root (`crate::HEADERS_FILE`), in the form static hosts read
//! (Netlify, Cloudflare Pages):
//!
//! ```text
//! # every answer
//! /*
//!   Content-Security-Policy: default-src 'self'
//! /assets/*
//!   Cache-Control: public, max-age=31536000, immutable
//! /index.html
//!   X-Frame-Options: DENY
//! ```
//!
//! A line at the left margin that starts with `/` opens a rule for the
//! URLs it names: one path exactly, or, ending in `/*`, every path under
//! that prefix (`/*` is every path). Each indented `Name: value` line under
//! it is a header of those answers. Every rule that names a URL applies,
//! in the file's order, and a later value of a header replaces an
//! earlier one. A blank line and one starting with `#` say nothing.
//!
//! Only the headers in `SETTABLE` may be named: each is certified with
//! the answers (`SITE_HOST_HEADERS`), and none is one the serving sets
//! (the content type, the provenance headers, `Content-Range`). A
//! `Cache-Control` replaces the `no-cache` every answer has otherwise. A
//! file that names another header, or breaks the form, is refused whole,
//! with the line that did: a site does not lose a header its author
//! wrote (its CSP, say) to a typo.

/// The headers a site's `_headers` may set.
pub const SETTABLE: [&str; 11] = [
    "Cache-Control",
    "Content-Security-Policy",
    "Content-Security-Policy-Report-Only",
    "Permissions-Policy",
    "Referrer-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy",
    "Access-Control-Allow-Origin",
];

/// The response headers a site host's certificates cover: the git
/// canister's (`crate::cert::CERTIFIED_HEADERS`), and those a site may
/// set (`SETTABLE`).
pub const SITE_HOST_HEADERS: [&str; 17] = [
    "Content-Type",
    "Cache-Control",
    "Location",
    "X-Ic-Git-Repo",
    "X-Ic-Git-Commit",
    "X-Ic-Git-Path",
    "Content-Security-Policy",
    "Content-Range",
    "Content-Security-Policy-Report-Only",
    "Permissions-Policy",
    "Referrer-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy",
    "Access-Control-Allow-Origin",
];

/// The largest `_headers` read.
pub const MAX_FILE: usize = 64 * 1024;
/// The most rules a file holds.
pub const MAX_RULES: usize = 200;
/// The most headers one rule names.
pub const MAX_PER_RULE: usize = 20;
/// The longest value.
pub const MAX_VALUE: usize = 4 * 1024;

/// One rule: the URLs it names and the headers it gives them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// A path, or, ending in `/*`, a prefix.
    pub pattern: String,
    pub headers: Vec<(String, String)>,
}

impl Rule {
    fn names(&self, url: &str) -> bool {
        match self.pattern.strip_suffix('*') {
            Some(prefix) if prefix.ends_with('/') => url.starts_with(prefix),
            _ => url == self.pattern,
        }
    }
}

/// The rules of a `_headers` file, or why it is refused.
pub fn parse(file: &[u8]) -> Result<Vec<Rule>, String> {
    if file.len() > MAX_FILE {
        return Err(format!("{} is {} bytes, past the {MAX_FILE} read", crate::HEADERS_FILE, file.len()));
    }
    let text = std::str::from_utf8(file).map_err(|_| format!("{} is not UTF-8", crate::HEADERS_FILE))?;
    let mut rules: Vec<Rule> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_end();
        let at = |why: &str| format!("{} line {}: {why}", crate::HEADERS_FILE, i + 1);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            if !line.starts_with('/') || line.contains(char::is_whitespace) || line.contains('*') && !line.ends_with("/*") || line.matches('*').count() > 1 {
                return Err(at("a rule is a path, or a prefix ending in /*, at the left margin"));
            }
            if rules.len() == MAX_RULES {
                return Err(at(&format!("more than {MAX_RULES} rules")));
            }
            rules.push(Rule { pattern: line.to_string(), headers: Vec::new() });
            continue;
        }
        let Some(rule) = rules.last_mut() else {
            return Err(at("a header before any rule"));
        };
        let Some((name, value)) = trimmed.split_once(':') else {
            return Err(at("a header is Name: value"));
        };
        let Some(name) = SETTABLE.iter().find(|s| s.eq_ignore_ascii_case(name.trim())) else {
            return Err(at(&format!("{} is not a header a site sets here; it may set {}", name.trim(), SETTABLE.join(", "))));
        };
        let value = value.trim();
        if value.is_empty() || value.len() > MAX_VALUE || !value.bytes().all(|b| b == b' ' || b == b'\t' || (0x21..0x7f).contains(&b)) {
            return Err(at(&format!("a value is 1 to {MAX_VALUE} printable ASCII characters")));
        }
        if rule.headers.len() == MAX_PER_RULE {
            return Err(at(&format!("more than {MAX_PER_RULE} headers in one rule")));
        }
        rule.headers.push((name.to_string(), value.to_string()));
    }
    Ok(rules)
}

/// The headers `rules` give the answer at `url` (a path from `/`), in
/// the order first named, each at its last value.
pub fn for_url(rules: &[Rule], url: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for rule in rules.iter().filter(|r| r.names(url)) {
        for (name, value) in &rule.headers {
            match out.iter_mut().find(|(n, _)| n == name) {
                Some(slot) => slot.1 = value.clone(),
                None => out.push((name.clone(), value.clone())),
            }
        }
    }
    out
}

/// `headers` onto an answer: each replaces a header of its name the
/// answer has (`Cache-Control`), or is added.
pub fn apply(res: &mut ic_dev_kit_rs::http::HttpResponse, headers: &[(String, String)]) {
    for (name, value) in headers {
        res.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        res.headers.push((name.clone(), value.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_apply_in_order() {
        let file = b"# site\n/*\n  Content-Security-Policy: default-src 'self'\n  X-Frame-Options: DENY\n\n/assets/*\n  cache-control: public, max-age=31536000, immutable\n/index.html\n  X-Frame-Options: SAMEORIGIN\n";
        let rules = parse(file).unwrap();
        assert_eq!(rules.len(), 3);
        let at = |u| for_url(&rules, u);
        assert_eq!(
            at("/index.html"),
            vec![
                ("Content-Security-Policy".to_string(), "default-src 'self'".to_string()),
                ("X-Frame-Options".to_string(), "SAMEORIGIN".to_string()),
            ]
        );
        assert_eq!(at("/assets/a.js")[2], ("Cache-Control".to_string(), "public, max-age=31536000, immutable".to_string()));
        assert_eq!(at("/assetsx").len(), 2, "a prefix is a directory");
        let mut res = crate::response(200, "text/html", Vec::new());
        apply(&mut res, &at("/assets/a.js"));
        let cc: Vec<_> = res.headers.iter().filter(|(k, _)| k == "Cache-Control").collect();
        assert_eq!(cc.len(), 1, "replaced, not added");
        assert!(SETTABLE.iter().all(|s| SITE_HOST_HEADERS.contains(s)), "what a site sets is certified");
        assert!(crate::cert::CERTIFIED_HEADERS.iter().all(|s| SITE_HOST_HEADERS.contains(s)));
    }

    #[test]
    fn a_file_out_of_form_is_refused_whole() {
        for (file, why) in [
            (&b"/*\n  Content-Type: text/plain\n"[..], "not a header a site sets"),
            (b"/*\n  X-Ic-Git-Commit: 00\n", "not a header a site sets"),
            (b"  X-Frame-Options: DENY\n", "before any rule"),
            (b"/a*b\n", "a rule is a path"),
            (b"*\n", "a rule is a path"),
            (b"/*\n  X-Frame-Options\n", "Name: value"),
            (b"/*\n  X-Frame-Options: a\x01b\n", "printable ASCII"),
            (b"/*\n  X-Frame-Options:\n", "printable ASCII"),
        ] {
            let e = parse(file).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        assert!(parse(&vec![b'#'; MAX_FILE + 1]).is_err());
        assert_eq!(parse(b"").unwrap(), Vec::new());
    }
}
