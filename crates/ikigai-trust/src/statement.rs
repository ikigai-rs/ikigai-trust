//! The statement: the signed shape for bundles, scripts and data-only arrangements (the
//! design's "The statement" and "The exact grammar").

use crate::id;
use crate::sentence::echo;
use crate::set::Kind;

/// The most bytes a statement may be.
pub const MAX_STATEMENT: usize = 8192;
/// The most bytes one value may be.
pub const MAX_VALUE: usize = 1024;
/// The most `ceiling` lines.
pub const MAX_CEILING: usize = 64;
/// The domain line's prefix.
pub const DOMAIN: &str = "ikigai-signed/1 ";
/// The written forms of an arrangement.
pub const FORMS: [&str; 4] = ["outline", "sexpr", "turtle", "jsonld"];
/// ikigai-script's reserved names, which no name of a statement kind may be.
pub const RESERVED: [&str; 5] = ["eval", "catalog", "public", "outcome", "principal"];

/// A parsed statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The kind its domain line names.
    pub kind: Kind,
    /// The tagged content digest.
    pub digest: String,
    /// The name it is offered under.
    pub name: String,
    /// The publisher IRI.
    pub publisher: String,
    /// The signer id.
    pub signer: String,
    /// The declared ceiling, ascending.
    pub ceiling: Vec<String>,
    /// A bundle's description digest.
    pub description: Option<String>,
    /// An arrangement's written form.
    pub form: Option<String>,
}

/// Why a statement was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementError {
    /// Malformed: what is wrong, naming the line by number and field.
    Malformed(String),
    /// The `name` line fails its kind's grammar: the name.
    BadName(String),
}

/// The script rule, which bundles and arrangements inherit in format 1: 1 to 64 bytes, the
/// first a lowercase letter or digit, the rest lowercase letters, digits, `-` or `_`, and not a
/// reserved name.
pub fn is_script_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
        && !RESERVED.contains(&name)
}

/// Core's rule for an application's name: one segment, no `:`. Bounded, and no space,
/// control character or `/`, so it is one segment.
pub fn is_application_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_VALUE
        && !name.contains([':', '/'])
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Whether `name` is a valid name for `kind`.
pub fn is_name(kind: Kind, name: &str) -> bool {
    match kind {
        Kind::Application => is_application_name(name),
        _ => is_script_name(name),
    }
}

/// Parse a statement exactly as the grammar says, under the kind its own domain line names.
pub fn parse(bytes: &[u8]) -> Result<Statement, StatementError> {
    use StatementError::Malformed as M;
    if bytes.len() > MAX_STATEMENT {
        return Err(M(format!("it is more than {MAX_STATEMENT} bytes")));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| M("it is not UTF-8".into()))?;
    if text.starts_with('\u{FEFF}') {
        return Err(M("it starts with a byte-order mark".into()));
    }
    if text.contains('\r') {
        return Err(M("it holds a carriage return".into()));
    }
    let Some(body) = text.strip_suffix('\n') else {
        return Err(M("its last line does not end with a line feed".into()));
    };
    let lines: Vec<&str> = body.split('\n').collect();
    let domain = lines[0];
    let kind = domain
        .strip_prefix(DOMAIN)
        .and_then(Kind::from_word)
        .filter(|k| *k != Kind::Application)
        .ok_or_else(|| M("line 1 is not a domain line".into()))?;
    let mut fields = Vec::with_capacity(lines.len() - 1);
    for (i, line) in lines.iter().enumerate().skip(1) {
        let n = i + 1;
        if line.is_empty() {
            return Err(M(format!("line {n} is empty")));
        }
        let Some((field, value)) = line.split_once(' ') else {
            return Err(M(format!("line {n} has no value")));
        };
        if !field.bytes().all(|b| b.is_ascii_lowercase()) || field.is_empty() {
            return Err(M(format!("line {n} does not start with a field name")));
        }
        if value.is_empty()
            || value.len() > MAX_VALUE
            || value
                .chars()
                .any(|c| c == ' ' || c == '\t' || c.is_control())
        {
            return Err(M(format!(
                "line {n}, {}, has an empty, overlong or spaced value",
                echo(field)
            )));
        }
        fields.push((n, field, value));
    }
    let mut at = 0;
    let mut one = |want: &str| -> Result<(usize, &str), StatementError> {
        match fields.get(at) {
            Some((n, field, value)) if *field == want => {
                at += 1;
                Ok((*n, *value))
            }
            Some((n, field, _)) => Err(M(format!(
                "line {n} is {} where {want} belongs",
                echo(field)
            ))),
            None => Err(M(format!("there is no {want} line"))),
        }
    };
    let (n, digest) = one("digest")?;
    let tag = if kind == Kind::Bundle {
        "blake3:"
    } else {
        "sha256:"
    };
    if !id::is_tagged_hex(digest, tag) {
        return Err(M(format!(
            "line {n}, digest, is not {tag} and 64 lowercase hex digits"
        )));
    }
    let (_, name) = one("name")?;
    if !is_name(kind, name) {
        return Err(StatementError::BadName(name.to_string()));
    }
    let (n, publisher) = one("publisher")?;
    if !publisher.starts_with(crate::set::PUBLISHER_PREFIX) {
        return Err(M(format!("line {n}, publisher, is not a publisher IRI")));
    }
    let (n, signer) = one("signer")?;
    if !id::is_signer_id(signer) {
        return Err(M(format!("line {n}, signer, is not a signer id")));
    }
    drop(one);
    let mut ceiling: Vec<String> = Vec::new();
    while let Some((n, "ceiling", value)) = fields.get(at).copied() {
        if kind == Kind::Arrangement {
            return Err(M(format!(
                "line {n}, ceiling, is not in an arrangement's statement"
            )));
        }
        if !value.starts_with("urn:cap:") {
            return Err(M(format!("line {n}, ceiling, is not a urn:cap: scope")));
        }
        if ceiling.last().is_some_and(|last| last.as_str() >= value) {
            return Err(M(format!(
                "line {n}, ceiling, is not in strictly ascending order"
            )));
        }
        if ceiling.len() == MAX_CEILING {
            return Err(M(format!(
                "line {n}: there are more than {MAX_CEILING} ceiling lines"
            )));
        }
        ceiling.push(value.to_string());
        at += 1;
    }
    let mut description = None;
    let mut form = None;
    if kind == Kind::Bundle {
        match fields.get(at) {
            Some((n, "description", value)) => {
                if !id::is_tagged_hex(value, "blake3:") {
                    return Err(M(format!(
                        "line {n}, description, is not blake3: and 64 lowercase hex digits"
                    )));
                }
                description = Some(value.to_string());
                at += 1;
            }
            _ => return Err(M("there is no description line".into())),
        }
    }
    if kind == Kind::Arrangement {
        match fields.get(at) {
            Some((n, "form", value)) => {
                if !FORMS.contains(value) {
                    return Err(M(format!("line {n}, form, is not a written form")));
                }
                form = Some(value.to_string());
                at += 1;
            }
            _ => return Err(M("there is no form line".into())),
        }
    }
    if let Some((n, field, _)) = fields.get(at) {
        return Err(M(format!("line {n}, {}, is not a field here", echo(field))));
    }
    Ok(Statement {
        kind,
        digest: digest.to_string(),
        name: name.to_string(),
        publisher: publisher.to_string(),
        signer: signer.to_string(),
        ceiling,
        description,
        form,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn malformed(bytes: &[u8]) -> String {
        match parse(bytes) {
            Err(StatementError::Malformed(what)) => what,
            other => panic!("{other:?}"),
        }
    }

    // ledger #5317, round 2, number 10: a parse error repeats at most 128 characters of the
    // sender's line, whichever field it names.
    #[test]
    fn a_parse_error_repeats_a_bounded_field_name() {
        let long = "z".repeat(7000);
        let signer = format!("sha256-{}", "a".repeat(64));
        let head = format!(
            "ikigai-signed/1 script\ndigest sha256:{}\nname daily\npublisher urn:iki:principal:name:acme\nsigner {signer}\n",
            "b".repeat(64)
        );
        // A field where another belongs.
        let where_belongs = format!("ikigai-signed/1 script\n{long} x\n");
        // A field that is not one.
        let not_here = format!("{head}{long} x\n");
        // A field with a spaced value.
        let spaced = format!("{head}{long} a\tb\n");
        for text in [where_belongs, not_here, spaced] {
            let what = malformed(text.as_bytes());
            assert!(
                what.chars().count() < 200,
                "{} characters: {}…",
                what.chars().count(),
                &what[..80]
            );
            assert!(what.contains('…'), "{what}");
        }
    }
}
