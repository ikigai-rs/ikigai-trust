//! `trust-set.toml`: read whole and validated, or refused whole (the design's "Where the
//! trust set lives" and "Failure modes").

use crate::id::{self, Algorithm, PublicKey};
use crate::source::{self, Side, Source};
use serde::Deserialize;
use std::collections::BTreeMap;

/// The most bytes the file may be. A bigger file is refused whole, before it is parsed.
pub const MAX_FILE: usize = 1024 * 1024;
/// The most signers one file may hold.
pub const MAX_SIGNERS: usize = 1024;
/// The most sources, or ceiling scopes, one entry may hold.
pub const MAX_LIST: usize = 64;
/// The prefix of every publisher IRI.
pub const PUBLISHER_PREFIX: &str = "urn:iki:principal:name:";
/// The operator's capabilities, never in a signer's ceiling.
pub const OPERATOR_CAPS: [&str; 3] = [
    "urn:cap:trust:write",
    "urn:cap:trust:delete",
    "urn:cap:bundle:install",
];

/// A kind of signed work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A bundle, through a statement.
    Bundle,
    /// A script, through a statement.
    Script,
    /// A data-only arrangement, through a statement.
    Arrangement,
    /// An application document, signed as core says.
    Application,
}

impl Kind {
    /// Every kind, in the design's order.
    pub const ALL: [Kind; 4] = [
        Kind::Bundle,
        Kind::Script,
        Kind::Arrangement,
        Kind::Application,
    ];

    /// The kind's word, as in names, files and statements.
    pub fn word(self) -> &'static str {
        match self {
            Kind::Bundle => "bundle",
            Kind::Script => "script",
            Kind::Arrangement => "arrangement",
            Kind::Application => "application",
        }
    }

    /// The kind with that word.
    pub fn from_word(word: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.word() == word)
    }

    /// The kind with its article, as a sentence spells it: "a bundle", "an arrangement".
    pub fn with_article(self) -> &'static str {
        match self {
            Kind::Bundle => "a bundle",
            Kind::Script => "a script",
            Kind::Arrangement => "an arrangement",
            Kind::Application => "an application document",
        }
    }
}

/// One signer entry, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The id, computed from the key.
    pub id: String,
    /// The publisher IRI this key speaks for.
    pub publisher: String,
    /// The kinds it is trusted for, sorted, no duplicates.
    pub kinds: Vec<Kind>,
    /// The sources as written, in the file's order.
    pub sources: Vec<String>,
    /// The sources, normalized.
    pub normalized: Vec<Source>,
    /// The scopes its work may ever hold here.
    pub ceiling: Vec<String>,
    /// The key's PEM text as written.
    pub key: String,
    /// The key's algorithm.
    pub algorithm: Algorithm,
    /// The id of the key this one replaces, while rotating.
    pub replaces: Option<String>,
}

/// The whole trust set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrustSet {
    /// `sha256-` and the hex SHA-256 of the file's exact bytes; of no bytes when there is no
    /// file.
    pub version: String,
    /// The signers, by id.
    pub signers: BTreeMap<String, Signer>,
}

/// Why a file, or one entry, was refused. For the log and the operator only; a caller of the
/// check never sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetError {
    /// The argument a Sink is refused on, when the problem is one field of one entry.
    pub field: &'static str,
    /// What is wrong.
    pub detail: String,
    /// The sentence a Sink's caller reads, where the design gives one.
    pub sentence: Option<String>,
}

impl std::fmt::Display for SetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

fn err<T>(field: &'static str, detail: impl Into<String>) -> Result<T, SetError> {
    Err(SetError {
        field,
        detail: detail.into(),
        sentence: None,
    })
}

/// The file as written, before validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    format: i64,
    #[serde(default)]
    signer: Vec<RawSigner>,
}

/// One entry as written. Also the body a Sink of `urn:iki:trust:signer:id:{id}` takes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSigner {
    #[serde(default)]
    id: Option<String>,
    publisher: String,
    kinds: Vec<String>,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    ceiling: Vec<String>,
    key: String,
    #[serde(default)]
    replaces: Option<String>,
}

impl TrustSet {
    /// The set when there is no file: empty, at the version of no bytes.
    pub fn empty() -> TrustSet {
        TrustSet {
            version: id::sha256_name(b""),
            signers: BTreeMap::new(),
        }
    }

    /// Read a whole file. Any problem refuses the whole file; nothing of it is kept.
    pub fn parse(bytes: &[u8]) -> Result<TrustSet, SetError> {
        if bytes.len() > MAX_FILE {
            return err("file", format!("the file is more than {MAX_FILE} bytes"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| SetError {
            field: "file",
            detail: "the file is not UTF-8".into(),
            sentence: None,
        })?;
        let raw: RawFile = toml::from_str(text).map_err(|e| SetError {
            field: "file",
            detail: format!("the file is not valid: {}", one_line(&e.to_string())),
            sentence: None,
        })?;
        if raw.format != 1 {
            return err(
                "file",
                format!(
                    "format {} is not known; this host reads format 1",
                    raw.format
                ),
            );
        }
        if raw.signer.len() > MAX_SIGNERS {
            return err(
                "file",
                format!("the file holds more than {MAX_SIGNERS} signers"),
            );
        }
        let mut signers = BTreeMap::new();
        for (n, entry) in raw.signer.into_iter().enumerate() {
            let signer = Signer::validate(entry).map_err(|e| SetError {
                field: e.field,
                detail: format!("signer {}: {}", n + 1, e.detail),
                sentence: e.sentence,
            })?;
            if signers.contains_key(&signer.id) {
                return err(
                    "id",
                    format!("signer {}: {} appears twice", n + 1, signer.id),
                );
            }
            signers.insert(signer.id.clone(), signer);
        }
        Ok(TrustSet {
            version: id::sha256_name(bytes),
            signers,
        })
    }

    /// The file's text for this set. A file written through the resources is rendered here;
    /// comments a person wrote by hand are not kept.
    pub fn render(&self) -> String {
        let mut out =
            String::from("# The trust set: whose signatures this host accepts.\nformat = 1\n");
        for s in self.signers.values() {
            out.push('\n');
            out.push_str(&s.render_table("[[signer]]\n"));
        }
        out
    }

    /// The signers trusted for `kind`.
    pub fn for_kind(&self, kind: Kind) -> impl Iterator<Item = &Signer> {
        self.signers
            .values()
            .filter(move |s| s.kinds.contains(&kind))
    }
}

impl Signer {
    /// Read one entry from the body of a Sink: the fields of one `[[signer]]` table.
    pub(crate) fn parse_entry(text: &str) -> Result<Signer, SetError> {
        let raw: RawSigner = toml::from_str(text).map_err(|e| SetError {
            field: "content",
            detail: format!("the entry is not valid: {}", one_line(&e.to_string())),
            sentence: None,
        })?;
        Signer::validate(raw)
    }

    fn validate(raw: RawSigner) -> Result<Signer, SetError> {
        let key: PublicKey = id::read_public_key(&raw.key).map_err(|e| SetError {
            field: "key",
            detail: format!("the key cannot be read: {e}"),
            sentence: None,
        })?;
        if let Some(stated) = &raw.id {
            if *stated != key.id {
                return Err(SetError {
                    field: "id",
                    detail: format!(
                        "the id {} does not match its key, whose id is {}",
                        crate::sentence::echo(stated),
                        key.id
                    ),
                    sentence: Some(crate::sentence::id_mismatch(stated, &key.id)),
                });
            }
        }
        match raw.publisher.strip_prefix(PUBLISHER_PREFIX) {
            Some(name) if crate::statement::is_script_name(name) => {}
            _ => {
                return err(
                    "publisher",
                    "a publisher is urn:iki:principal:name: and a name of lowercase letters, \
                     digits, - and _",
                )
            }
        }
        if raw.kinds.is_empty() {
            return err("kinds", "an entry is trusted for at least one kind");
        }
        let mut kinds = Vec::new();
        for word in &raw.kinds {
            let Some(kind) = Kind::from_word(word) else {
                return err(
                    "kinds",
                    format!("{} is not a kind", crate::sentence::echo(word)),
                );
            };
            if kinds.contains(&kind) {
                return err("kinds", format!("{word} is listed twice"));
            }
            kinds.push(kind);
        }
        kinds.sort();
        if kinds.contains(&Kind::Application) && key.algorithm != Algorithm::Ed25519 {
            return Err(SetError {
                field: "key",
                detail: format!(
                    "{} is trusted for application documents, whose signatures are Ed25519, \
                     but its key is {}",
                    key.id,
                    key.algorithm.sign_name()
                ),
                sentence: Some(crate::sentence::application_key_not_ed25519(
                    &key.id,
                    key.algorithm.sign_name(),
                )),
            });
        }
        if raw.sources.len() > MAX_LIST || raw.ceiling.len() > MAX_LIST {
            return err(
                "sources",
                format!("an entry lists at most {MAX_LIST} sources and scopes"),
            );
        }
        let mut normalized = Vec::new();
        for text in &raw.sources {
            let source = source::parse(text, Side::Entry).map_err(|e| SetError {
                field: "sources",
                detail: format!(
                    "the source {} is refused: {}",
                    crate::sentence::echo(text),
                    e.0
                ),
                sentence: None,
            })?;
            normalized.push(source);
        }
        let mut ceiling = raw.ceiling.clone();
        for scope in &ceiling {
            if !scope.starts_with("urn:cap:")
                || scope.len() > 1024
                || scope.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return err(
                    "ceiling",
                    "a ceiling scope is a urn:cap: scope with no space",
                );
            }
            if scope.ends_with(':') {
                return err(
                    "ceiling",
                    format!("{scope} ends with :, which names no capability"),
                );
            }
            if is_operator_scope(scope) {
                return err(
                    "ceiling",
                    format!(
                        "{scope} is or covers the operator's capability, which is never in a \
                         signer's ceiling"
                    ),
                );
            }
        }
        ceiling.sort();
        ceiling.dedup();
        if let Some(replaces) = &raw.replaces {
            if !id::is_signer_id(replaces) || *replaces == key.id {
                return err("replaces", "replaces names another signer id");
            }
        }
        Ok(Signer {
            id: key.id,
            publisher: raw.publisher,
            kinds,
            sources: raw.sources,
            normalized,
            ceiling,
            key: raw.key,
            algorithm: key.algorithm,
            replaces: raw.replaces,
        })
    }

    /// This entry as a TOML table under `header` (empty for a bare entry).
    pub fn render_table(&self, header: &str) -> String {
        let list = |items: &[String]| {
            let quoted: Vec<String> = items.iter().map(|i| toml_string(i)).collect();
            format!("[{}]", quoted.join(", "))
        };
        let kinds: Vec<String> = self.kinds.iter().map(|k| k.word().to_string()).collect();
        let mut out = String::from(header);
        out.push_str(&format!("id = {}\n", toml_string(&self.id)));
        out.push_str(&format!("publisher = {}\n", toml_string(&self.publisher)));
        out.push_str(&format!("kinds = {}\n", list(&kinds)));
        out.push_str(&format!("sources = {}\n", list(&self.sources)));
        out.push_str(&format!("ceiling = {}\n", list(&self.ceiling)));
        if let Some(r) = &self.replaces {
            out.push_str(&format!("replaces = {}\n", toml_string(r)));
        }
        out.push_str(&format!("key = {}\n", toml_string(self.key.trim())));
        out
    }
}

/// Whether scope `a` covers `b`: equal, or `b` under `a` at a `:` boundary, or `a` ends with
/// `*` and `b` starts with what comes before it, as ikigai-script reads a `*` scope (a prefix,
/// with no boundary: `urn:cap:trust:w*` covers `urn:cap:trust:write`).
fn covers(a: &str, b: &str) -> bool {
    if let Some(prefix) = a.strip_suffix('*') {
        return b.starts_with(prefix);
    }
    b == a || (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b':'))
}

/// Whether `scope` is one of the operator's capabilities ([`OPERATOR_CAPS`]), is under one,
/// or covers one, plainly or through a `*`. Such a scope is refused in a signer's ceiling and
/// stripped from a statement's.
pub fn is_operator_scope(scope: &str) -> bool {
    OPERATOR_CAPS
        .iter()
        .any(|op| covers(scope, op) || covers(op, scope))
}

/// A TOML basic string, written by the `toml` crate.
fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// A parser's message on one line, bounded, for the log.
fn one_line(text: &str) -> String {
    crate::sentence::echo(&text.split_whitespace().collect::<Vec<_>>().join(" "))
}
