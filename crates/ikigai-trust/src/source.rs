//! Sources and how they match (the design's "Source matching").
//!
//! Both sides are normalized first, an entry when the file is loaded and a checked source on
//! each check, then compared byte for byte with a segment boundary (`dir:`, `url:`) or by
//! equality (`git:` repositories).

/// The most bytes a source may be, in an entry or on a check.
pub const MAX_SOURCE: usize = 2048;

/// A normalized source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `url:`: `https://host[:port]` followed by a path that is empty or starts with `/`.
    Url(String),
    /// `dir:`: an absolute path, as written in an entry or as passed on a check.
    Dir(String),
    /// `git:`: a normalized repository URL, and the full ref if one is bound.
    Git {
        /// The repository, normalized as a `url:` is, with one trailing `.git` removed.
        repo: String,
        /// The full ref name, such as `refs/heads/main`.
        reference: Option<String>,
    },
}

/// Whether text is read as a trust-set entry or as a source passed to a check. The rules
/// differ only where the design says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// In `trust-set.toml`.
    Entry,
    /// The `source` argument of a check.
    Checked,
}

/// Why a source was refused. The text is for the log and the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceError(pub String);

fn refuse<T>(why: impl Into<String>) -> Result<T, SourceError> {
    Err(SourceError(why.into()))
}

/// Read and normalize a source.
pub fn parse(text: &str, side: Side) -> Result<Source, SourceError> {
    if text.len() > MAX_SOURCE {
        return refuse(format!("a source is at most {MAX_SOURCE} bytes"));
    }
    if text.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return refuse("a source holds no space or control character");
    }
    if let Some(url) = text.strip_prefix("url:") {
        Ok(Source::Url(normalize_url(url, side)?))
    } else if let Some(path) = text.strip_prefix("dir:") {
        Ok(Source::Dir(dir_path(path, side)?))
    } else if let Some(git) = text.strip_prefix("git:") {
        let (repo, reference) = match git.split_once('#') {
            Some((repo, reference)) => (repo, Some(git_ref(reference)?)),
            None => (git, None),
        };
        // A repository URL is compared whole, so the entry's path-end rule does not apply.
        let mut repo = normalize_url(repo, Side::Checked)?;
        if repo.contains('?') {
            return refuse("a git repository URL has no query");
        }
        if let Some(stripped) = repo.strip_suffix(".git") {
            repo = stripped.to_string();
        }
        if let Some(stripped) = repo.strip_suffix('/') {
            if side == Side::Entry {
                return refuse("a git repository URL does not end with /");
            }
            repo = stripped.to_string();
        }
        Ok(Source::Git { repo, reference })
    } else {
        refuse("a source starts with dir:, url: or git:")
    }
}

/// Whether the entry matches the checked source. `canonical` resolves a `dir:` path to the
/// platform's canonical path (symbolic links followed), or `None` when it does not exist.
pub fn matches(
    entry: &Source,
    checked: &Source,
    canonical: &dyn Fn(&str) -> Option<String>,
) -> bool {
    match (entry, checked) {
        (Source::Url(e), Source::Url(c)) => under(e, c),
        (Source::Dir(e), Source::Dir(c)) => match (canonical(e), canonical(c)) {
            (Some(e), Some(c)) => under(&e, &c),
            _ => false,
        },
        (
            Source::Git {
                repo: er,
                reference: eref,
            },
            Source::Git {
                repo: cr,
                reference: cref,
            },
        ) => er == cr && (eref.is_none() || eref == cref),
        _ => false,
    }
}

/// `checked` equals `entry`, or starts with `entry` followed by `/`.
fn under(entry: &str, checked: &str) -> bool {
    checked == entry
        || (checked.starts_with(entry) && checked.as_bytes().get(entry.len()) == Some(&b'/'))
}

/// A full ref name: `refs/` and segments of printable ASCII, with no `..` and no empty
/// segment.
fn git_ref(reference: &str) -> Result<String, SourceError> {
    let ok = reference.starts_with("refs/")
        && reference.len() <= 255
        && !reference.contains("..")
        && reference
            .split('/')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b'\\'));
    if ok {
        Ok(reference.to_string())
    } else {
        refuse("a git ref is a full ref name, such as refs/heads/main")
    }
}

/// A `dir:` path. An entry refuses `.`, `..`, a doubled `/` and a trailing `/`; a checked path
/// only has to be absolute, because it is canonicalized before it is compared.
fn dir_path(path: &str, side: Side) -> Result<String, SourceError> {
    if !path.starts_with('/') {
        return refuse("a dir: source is an absolute path");
    }
    if side == Side::Entry
        && (path.len() > 1 && path.ends_with('/')
            || path == "/"
            || path[1..]
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == ".."))
    {
        return refuse("a dir: entry has no ., .. or empty segment and does not end with /");
    }
    Ok(path.to_string())
}

/// RFC 3986 unreserved characters.
fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Characters a path segment may hold as written, besides unreserved ones and `%`.
fn segment_char(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@'
    )
}

/// Normalize an `https:` URL as the design says, and return `https://host[:port]` and the
/// path, with no query or fragment.
fn normalize_url(url: &str, side: Side) -> Result<String, SourceError> {
    if url.contains('\\') {
        return refuse("a URL holds no backslash");
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return refuse("a URL source is https://, a host and a path");
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return refuse("a URL source must be https");
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(authority_end);
    if authority.contains('@') {
        return refuse("a URL source has no user name or password");
    }
    let (path, query) = match rest.find(['?', '#']) {
        Some(at) => (&rest[..at], Some(&rest[at..])),
        None => (rest, None),
    };
    if side == Side::Entry && query.is_some() {
        return refuse("a URL entry has no query or fragment");
    }
    let origin = format!("https://{}", host_port(authority)?);
    let path = normalize_path(path, side)?;
    Ok(format!("{origin}{path}"))
}

/// The host in lowercase ASCII (IDNA) form, and the port unless it is 443.
fn host_port(authority: &str) -> Result<String, SourceError> {
    let (host, port) = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => {
                let (host, rest) = authority.split_at(end + 1);
                (host.to_ascii_lowercase(), rest.strip_prefix(':'))
            }
            None => return refuse("an IPv6 host is closed with ]"),
        }
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if host.is_empty() {
            return refuse("a URL source has a host");
        }
        let ascii = idna::domain_to_ascii(host)
            .map_err(|_| SourceError("the URL's host is not a valid domain name".into()))?;
        (ascii, port)
    };
    match port {
        None => Ok(host),
        Some(port) => {
            if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
                return refuse("a URL's port is a number");
            }
            let n: u32 = port.parse().map_err(|_| SourceError("bad port".into()))?;
            if n == 0 || n > 65535 {
                return refuse("a URL's port is 1 to 65535");
            }
            Ok(if n == 443 {
                host
            } else {
                format!("{host}:{n}")
            })
        }
    }
}

/// Decode percent-encoded unreserved characters, uppercase the rest of the hex, remove `.`
/// segments, and refuse `..`, `%2F`, `%5C`, an empty segment and, in an entry, a trailing `/`.
fn normalize_path(path: &str, side: Side) -> Result<String, SourceError> {
    if path.is_empty() {
        return Ok(match side {
            Side::Entry => String::new(),
            Side::Checked => "/".to_string(),
        });
    }
    if side == Side::Entry && path.ends_with('/') {
        return refuse("a URL entry's path does not end with /");
    }
    let body = &path[1..];
    let segments: Vec<&str> = body.split('/').collect();
    let last = segments.len() - 1;
    let mut out = Vec::with_capacity(segments.len());
    for (i, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            // Only a checked URL's final segment may be empty: `https://h/a/` names a
            // directory.
            if i == last && side == Side::Checked {
                out.push(String::new());
                continue;
            }
            return refuse("a URL path has no empty segment");
        }
        let decoded = normalize_segment(segment)?;
        if decoded == ".." {
            return refuse("a URL path has no .. segment");
        }
        if decoded == "." {
            if i == last && side == Side::Checked {
                out.push(String::new());
            }
            continue;
        }
        out.push(decoded);
    }
    Ok(format!("/{}", out.join("/")))
}

/// One path segment, percent-encoding normalized.
fn normalize_segment(segment: &str) -> Result<String, SourceError> {
    let bytes = segment.as_bytes();
    let mut out = String::with_capacity(segment.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let pair = bytes
                .get(i + 1..i + 3)
                .ok_or_else(|| SourceError("a % in a URL is followed by two hex digits".into()))?;
            let value = std::str::from_utf8(pair)
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| SourceError("a % in a URL is followed by two hex digits".into()))?;
            if value == b'/' || value == b'\\' {
                return refuse("a URL path holds no encoded / or \\");
            }
            if unreserved(value) {
                out.push(value as char);
            } else {
                out.push_str(&format!("%{value:02X}"));
            }
            i += 3;
        } else if unreserved(b) || segment_char(b) {
            out.push(b as char);
            i += 1;
        } else if b >= 0x80 {
            out.push_str(&format!("%{b:02X}"));
            i += 1;
        } else {
            return refuse("a URL path holds a character that must be percent-encoded");
        }
    }
    Ok(out)
}

/// The platform's canonical path, for a host on a file system. A host without one (wasm32)
/// supplies its own resolver.
#[cfg(not(target_family = "wasm"))]
pub fn std_canonical(path: &str) -> Option<String> {
    std::fs::canonicalize(path)
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str, side: Side) -> Result<Source, SourceError> {
        parse(text, side)
    }

    #[test]
    fn urls_normalize_as_the_design_says() {
        let n = |t| match url(t, Side::Checked) {
            Ok(Source::Url(u)) => u,
            other => panic!("{t}: {other:?}"),
        };
        assert_eq!(
            n("url:HTTPS://Example.ORG:443/a/%7Eb/./c"),
            "https://example.org/a/~b/c"
        );
        assert_eq!(n("url:https://example.org"), "https://example.org/");
        assert_eq!(
            n("url:https://example.org/a%2a?x=1#f"),
            "https://example.org/a%2A"
        );
        assert_eq!(
            n("url:https://bücher.example/x"),
            "https://xn--bcher-kva.example/x"
        );
        assert_eq!(
            n("url:https://example.org:8443/x"),
            "https://example.org:8443/x"
        );
        for bad in [
            "url:http://example.org/a",
            "url:https://user@example.org/a",
            "url:https://u:p@example.org/a",
            "url:https://example.org/a/../b",
            "url:https://example.org/a/%2e%2e/b",
            "url:https://example.org/a%2Fb",
            "url:https://example.org/a%5cb",
            "url:https://example.org/a\\b",
            "url:https://example.org//a",
        ] {
            assert!(url(bad, Side::Checked).is_err(), "{bad}");
        }
    }
}
