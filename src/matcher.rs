//! Path patterns for allow rules, and strict splitting of incoming request paths.
//!
//! Patterns are matched against the raw (still percent-encoded) path segments, which are exactly
//! what is forwarded upstream, so what is checked is what is sent. Paths that could be interpreted
//! differently upstream (dot segments, encoded slashes, backslashes, empty segments) are rejected
//! before matching.

use anyhow::{Result, bail};

#[derive(Debug, Clone)]
pub struct PathPattern(Vec<Seg>);

#[derive(Debug, Clone)]
enum Seg {
    /// `**`: zero or more segments.
    Any,
    /// A literal segment, possibly containing `*` wildcards that stay within the segment.
    Glob(String),
}

impl PathPattern {
    pub fn parse(pattern: &str) -> Result<Self> {
        let Some(rest) = pattern.strip_prefix('/') else {
            bail!("path pattern `{pattern}` must start with /");
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty() {
            return Ok(Self(Vec::new()));
        }
        let mut segs = Vec::new();
        for seg in rest.split('/') {
            if seg.is_empty() {
                bail!("path pattern `{pattern}` has an empty segment");
            }
            if seg == "**" {
                segs.push(Seg::Any);
            } else if seg.contains("**") {
                bail!("path pattern `{pattern}`: `**` must be a whole segment");
            } else if seg == "." || seg == ".." {
                bail!("path pattern `{pattern}` has a dot segment");
            } else {
                segs.push(Seg::Glob(seg.to_owned()));
            }
        }
        Ok(Self(segs))
    }

    pub fn matches(&self, segments: &[&str]) -> bool {
        match_segs(&self.0, segments)
    }
}

fn match_segs(pattern: &[Seg], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((Seg::Any, rest)) => (0..=path.len()).any(|i| match_segs(rest, &path[i..])),
        Some((Seg::Glob(g), rest)) => match path.split_first() {
            Some((seg, path_rest)) => {
                glob(g.as_bytes(), seg.as_bytes()) && match_segs(rest, path_rest)
            }
            None => false,
        },
    }
}

/// `*` matches any run of bytes (including none) within one segment.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|i| glob(rest, &text[i..])),
        Some((c, rest)) => text.first() == Some(c) && glob(rest, &text[1..]),
    }
}

/// Splits a raw request path (after the route prefix) into segments, or returns `None` if the path
/// is ambiguous. A single trailing slash is allowed and ignored for matching.
pub fn split_path(raw: &str) -> Option<Vec<&str>> {
    let rest = raw.strip_prefix('/')?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let mut segs = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg.contains('\\') {
            return None;
        }
        let decoded = percent_encoding::percent_decode_str(seg).collect::<Vec<u8>>();
        if decoded == b"."
            || decoded == b".."
            || decoded.contains(&b'/')
            || decoded.contains(&b'\\')
        {
            return None;
        }
        segs.push(seg);
    }
    Some(segs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pattern: &str, path: &str) -> bool {
        PathPattern::parse(pattern)
            .unwrap()
            .matches(&split_path(path).unwrap())
    }

    #[test]
    fn globs() {
        assert!(m("/v1/**", "/v1/plans/abc/transactions"));
        assert!(m("/v1/**", "/v1"));
        assert!(!m("/v1/**", "/v2/plans"));
        assert!(m("/v1/plans/*/transactions", "/v1/plans/abc/transactions"));
        assert!(!m(
            "/v1/plans/*/transactions",
            "/v1/plans/abc/def/transactions"
        ));
        assert!(!m("/v1/plans/*", "/v1/plans"));
        assert!(m("/v1/plans/*", "/v1/plans/x/"));
        assert!(m("/repos/*/*/issues", "/repos/me/proj/issues"));
        assert!(m("/files/*.json", "/files/a.json"));
        assert!(!m("/files/*.json", "/files/a.json.exe"));
        assert!(m("/**/healthz", "/a/b/healthz"));
        assert!(m("/", "/"));
        assert!(!m("/", "/x"));
    }

    #[test]
    fn rejects_ambiguous_paths() {
        for p in [
            "/v1/../admin",
            "/v1/./x",
            "/v1//x",
            "/v1/%2e%2e/x",
            "/v1/.%2E/x",
            "/v1/a%2fb",
            "/v1/a%2Fb",
            "/v1/a%5cb",
            "/v1/a\\b",
            "v1/x",
            "",
        ] {
            assert!(split_path(p).is_none(), "{p} should be rejected");
        }
        assert_eq!(split_path("/v1/a%20b/").unwrap(), vec!["v1", "a%20b"]);
    }

    #[test]
    fn bad_patterns() {
        for p in ["v1/**", "/v1//x", "/v1/a**", "/v1/../x"] {
            assert!(PathPattern::parse(p).is_err(), "{p} should be rejected");
        }
    }
}
