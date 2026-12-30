//! The names under `urn:iki:trust:` (the design's "Resource map"), and the check.

use crate::id::{self, hex};
use crate::sentence as say;
use crate::set::{self, Kind, SetError, Signer, TrustSet};
use crate::source::{self, Side, Source};
use crate::statement::{self, StatementError};
use async_trait::async_trait;
use ikigai_core::{
    turtle_literal, ActionSpec, ArgRef, ArgSpec, ContentId, Description, Endpoint, EndpointSpace,
    Error, Exact, Invocation, Iri, ReprType, Representation, Request, Result, UriTemplate, Verb,
};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The golden thread of the whole set. Every answer here depends on it; a host that notices
/// a hand edit cuts it, as a write through the store does.
pub const SET_THREAD: &str = "urn:iki:trust:signer";
/// Reading the trust set, its keys and the decoy.
pub const CAP_READ: &str = "urn:cap:trust:read";
/// Adding, updating and rotating a signer.
pub const CAP_WRITE: &str = "urn:cap:trust:write";
/// Removing a signer.
pub const CAP_DELETE: &str = "urn:cap:trust:delete";
/// Storing a statement.
pub const CAP_STATEMENT_WRITE: &str = "urn:cap:trust:statement:write";
/// The verification endpoint, asked through the kernel.
pub const VERIFY: &str = "urn:sign:verify";
/// The decoy template passed to `urn:sign:verify`; ikigai-sign appends the graph's
/// algorithm.
pub const DECOY_TEMPLATE: &str = "urn:iki:trust:decoy:algorithm:";
/// The decoy algorithms served, one per algorithm ikigai-sign verifies (Decision 8 (c)),
/// spelled as ikigai-sign's `decoy_iri` appends them.
pub const DECOY_ALGORITHMS: [&str; 4] = ["ed25519", "es256", "ml-dsa-65", "ed25519+ml-dsa-65"];
/// A signer's key, by id.
pub const KEY_PREFIX: &str = "urn:iki:trust:key:signer:";
/// A signer entry, by id.
pub const SIGNER_PREFIX: &str = "urn:iki:trust:signer:id:";

/// The most bytes of each check argument; a bigger one is refused before it is read.
const MAX_NAME: usize = 1024;
const MAX_SIG: usize = 16 * 1024;
const MAX_SMALL: usize = 2048;
const MAX_DESCRIPTION: usize = 1024 * 1024;
const MAX_ENTRY: usize = 16 * 1024;
const MAX_VERDICT: usize = 64 * 1024;
/// The first line of an application document's signed bytes.
const APPLICATION_DOMAIN: &str = "ikigai-application-v1\n";

/// Resolves a `dir:` path to its canonical form, or `None` when it does not exist.
pub type Canonical = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
/// Receives one line for the host's log.
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// Where the host keeps the trust set's state. The space reaches nothing by itself: each of
/// these is a name the host binds, and every read and write goes through the kernel under
/// the grant the host gives this space's bindings.
#[derive(Clone)]
pub struct Store {
    /// The trust-set file. `Source` answers its bytes, or `NotFound` when there is none.
    /// `Sink` replaces the whole file atomically with the inline argument `content`, and
    /// refuses with `Conflict` when the inline argument `if-version` is not the `sha256-`
    /// digest of the bytes it holds.
    pub set: Iri,
    /// The prefix of each decoy's name: one of [`DECOY_ALGORITHMS`] is appended, and
    /// `Source` answers that decoy's public half as SPKI PEM (the hybrid's is its two
    /// `PUBLIC KEY` blocks).
    pub decoy: String,
    /// The prefix of each stored statement's name: the statement's digest is appended.
    /// `Source` and `Sink` as for `set`.
    pub statements: String,
    /// What the log calls the file, such as its path.
    pub path: String,
}

/// How the host builds the trust space.
#[derive(Clone)]
pub struct Config {
    /// Where the state lives.
    pub store: Store,
    /// The canonical path of a `dir:` source.
    pub canonical: Canonical,
    /// The host's log. Every refusal's cause goes here and nowhere else.
    pub log: Log,
}

struct State {
    config: Config,
    /// The last set that parsed, for work already loaded (Decision 16).
    last_good: Mutex<Option<Arc<TrustSet>>>,
    /// Why the store's last read did not give a set, when it did not: the file did not parse
    /// or could not be read. [`State::load`] answers it when the view refuses.
    failure: Mutex<Option<Loaded>>,
    /// The set parsed from the file's current bytes, by its version (the digest of those
    /// bytes): a file is parsed once per version, whichever name reads it.
    parsed: Mutex<Option<Arc<TrustSet>>>,
    /// Each read of the store carries a new value, so the kernel never answers it from its
    /// cache: a recompute after a cut of [`SET_THREAD`] alone reads the file as it is now.
    reads: AtomicU64,
    /// How many times a file has been parsed.
    parses: AtomicU64,
}

/// A handle on the space's state, for the host.
#[derive(Clone)]
pub struct Trust {
    state: Arc<State>,
}

impl Trust {
    /// The last trust set that parsed, if one has. Work already loaded keeps it while the file
    /// does not parse; a new check never uses it. A file that is missing is the empty set,
    /// not a broken file, so after it is deleted this is the empty set.
    pub fn last_good(&self) -> Option<TrustSet> {
        self.state
            .last_good
            .lock()
            .expect("last good")
            .as_deref()
            .cloned()
    }

    /// How many times a trust-set file has been parsed. A file is parsed once per version,
    /// whichever name reads it, so this grows by one for each new version read.
    pub fn parses(&self) -> u64 {
        self.state.parses.load(Ordering::Relaxed)
    }
}

/// Build the trust space: the space to mount, and the host's handle on its state.
///
/// The host grants the prefix `urn:iki:trust:check:` [`CAP_READ`] and whatever its store
/// needs to be read: the check's caller holds nothing, and the check reads the file, and
/// `urn:sign:verify` the key and the decoy, under that grant. Every other name reaches the
/// store under its caller's capability, so the store's Source should need [`CAP_READ`] and
/// its Sink [`CAP_WRITE`] or [`CAP_DELETE`] (or [`CAP_STATEMENT_WRITE`] for statements).
pub fn space(config: Config) -> (EndpointSpace, Trust) {
    let state = Arc::new(State {
        config,
        last_good: Mutex::new(None),
        failure: Mutex::new(None),
        parsed: Mutex::new(None),
        reads: AtomicU64::new(0),
        parses: AtomicU64::new(0),
    });
    let t = |s| UriTemplate::parse(s).expect("a constant template");
    let space = EndpointSpace::new()
        .bind(Exact::new(SET_THREAD), SetView(state.clone()))
        .bind(
            t("urn:iki:trust:signer:kind:{kind}"),
            KindView(state.clone()),
        )
        .bind(t("urn:iki:trust:signer:id:{id}"), SignerAtom(state.clone()))
        .bind(t("urn:iki:trust:key:signer:{id}"), KeyView(state.clone()))
        .bind(
            t("urn:iki:trust:decoy:algorithm:{algorithm}"),
            Decoy(state.clone()),
        )
        .bind(
            t("urn:iki:trust:statement:digest:{digest}"),
            StatementAtom(state.clone()),
        );
    // The check is the template `urn:iki:trust:check:kind:{kind}`, bound once per kind by its
    // exact name: core gives a host's grant only to an exact binding, and the check reads
    // under that grant. Any other kind is unbound, so it names nothing.
    let space = Kind::ALL.into_iter().fold(space, |space, kind| {
        space.bind(
            Exact::new(format!("urn:iki:trust:check:kind:{}", kind.word())),
            Check(state.clone(), kind),
        )
    });
    let space = space.named(ikigai_core::space_iri("trust"));
    (space, Trust { state })
}

/// What reading the store found.
#[derive(Clone)]
enum Loaded {
    /// A file that parsed.
    Set(Arc<TrustSet>),
    /// No file.
    Missing,
    /// A file that does not parse, with the reason.
    Broken(String),
    /// The store answered an error other than `NotFound`, with the reason.
    Unreadable(String),
}

/// Issue a request to the host's store: under this binding's grant where the host gave one
/// (the check, whose caller holds nothing), or else under the caller's capability, which the
/// kernel has already checked for the scope the name requires. Core gives grants to exact
/// bindings only, so a template's endpoint has none.
async fn through(inv: &Invocation<'_>, request: Request) -> Result<Representation> {
    if inv.grant().is_some() {
        inv.issue_granted(request).await
    } else {
        inv.issue(request).await
    }
}

impl State {
    fn log(&self, line: &str) {
        (self.config.log)(line)
    }

    /// The trust set. Every name but [`SetView`]'s own Source asks `urn:iki:trust:signer`
    /// first, which the kernel caches until the set's thread or the store is cut, and takes
    /// the parsed set when that answer's version is the one already parsed. So the store is
    /// read once per cut, by whichever request comes first, and a known id's first check, an
    /// unknown id's and a refused one's leave the same reads and the same cache entries
    /// (ledger #5317, number 3). Anything else reads the store as [`State::read_store`] does.
    async fn load(&self, inv: &Invocation<'_>) -> Loaded {
        inv.depends_on(SET_THREAD);
        let view = Request::new(Verb::Source, Iri::parse(SET_THREAD).expect("a constant"));
        match through(inv, view).await {
            Ok(answer) => {
                let version = std::str::from_utf8(&answer.bytes)
                    .ok()
                    .and_then(|text| text.lines().next())
                    .and_then(|line| line.strip_prefix("version "))
                    .map(str::to_string);
                let cached = self.parsed.lock().expect("parsed").clone();
                if let Some(set) = cached.filter(|set| Some(&set.version) == version.as_ref()) {
                    *self.last_good.lock().expect("last good") = Some(set.clone());
                    return Loaded::Set(set);
                }
            }
            // The view refused because the file does not parse or cannot be read, and its own
            // read of the store just found why: answer that, without reading the store again.
            Err(_) => {
                if let Some(failure) = self.failure.lock().expect("failure").clone() {
                    return failure;
                }
            }
        }
        self.read_store(inv).await
    }

    /// Read the file from the store. A parse refuses it whole. The file is parsed once per
    /// version. Only [`SetView`]'s Source calls this directly, and [`State::load`] when the
    /// view's answer does not settle it.
    async fn read_store(&self, inv: &Invocation<'_>) -> Loaded {
        inv.depends_on(SET_THREAD);
        let read_number = self.reads.fetch_add(1, Ordering::Relaxed);
        let read = Request::new(Verb::Source, self.config.store.set.clone())
            .with_arg("read", ArgRef::Inline(read_number.to_string().into_bytes()));
        let loaded = match through(inv, read).await {
            Ok(answer) => {
                let version = id::sha256_name(&answer.bytes);
                let cached = self.parsed.lock().expect("parsed").clone();
                if let Some(set) = cached.filter(|set| set.version == version) {
                    // The file came back with bytes already parsed (deleted, then put back):
                    // it is the good set again (ledger #5317, number 4).
                    *self.last_good.lock().expect("last good") = Some(set.clone());
                    Loaded::Set(set)
                } else {
                    self.parses.fetch_add(1, Ordering::Relaxed);
                    match TrustSet::parse(&answer.bytes) {
                        Ok(set) => {
                            let set = Arc::new(set);
                            *self.parsed.lock().expect("parsed") = Some(set.clone());
                            *self.last_good.lock().expect("last good") = Some(set.clone());
                            Loaded::Set(set)
                        }
                        Err(e) => Loaded::Broken(e.detail),
                    }
                }
            }
            Err(Error::NotFound(_)) => {
                // A missing file is the empty set (Decision 16 keeps the last good set only
                // for a file that does not parse).
                *self.last_good.lock().expect("last good") = Some(Arc::new(TrustSet::empty()));
                Loaded::Missing
            }
            Err(e) => Loaded::Unreadable(say::echo(&e.to_string())),
        };
        *self.failure.lock().expect("failure") = match &loaded {
            Loaded::Broken(_) | Loaded::Unreadable(_) => Some(loaded.clone()),
            _ => None,
        };
        loaded
    }

    /// The set a check uses: the file's, or none, with the reason logged.
    async fn for_check(&self, inv: &Invocation<'_>) -> Option<Arc<TrustSet>> {
        match self.load(inv).await {
            Loaded::Set(set) => Some(set),
            Loaded::Missing => {
                self.log(&say::log_no_trust_set(&self.config.store.path));
                None
            }
            Loaded::Broken(why) => {
                self.log(&say::log_broken(&self.config.store.path, &why));
                None
            }
            Loaded::Unreadable(why) => {
                self.log(&say::log_broken(
                    &self.config.store.path,
                    &format!("it cannot be read: {why}"),
                ));
                None
            }
        }
    }

    /// The set a read or a write uses, or the refusal for a file that does not parse or
    /// cannot be read.
    async fn for_change(&self, inv: &Invocation<'_>) -> Result<Arc<TrustSet>> {
        self.change_set(self.load(inv).await)
    }

    /// What [`State::for_change`] answers for what was loaded.
    fn change_set(&self, loaded: Loaded) -> Result<Arc<TrustSet>> {
        match loaded {
            Loaded::Set(set) => Ok(set),
            Loaded::Missing => Ok(Arc::new(TrustSet::empty())),
            Loaded::Broken(why) => {
                self.log(&say::log_broken(&self.config.store.path, &why));
                Err(Error::Endpoint(say::file_broken()))
            }
            Loaded::Unreadable(why) => {
                self.log(&say::log_unreadable(&self.config.store.path, &why));
                Err(Error::Endpoint(say::file_unreadable()))
            }
        }
    }

    /// Write the whole file through the store, under the version it was read at, then cut
    /// [`SET_THREAD`]. The rendered text is parsed first: a change the next read would refuse
    /// whole (a signer past [`set::MAX_SIGNERS`], a file past [`set::MAX_FILE`]) is never
    /// written.
    async fn write(&self, inv: &Invocation<'_>, set: &TrustSet, read_at: &str) -> Result<()> {
        let text = set.render();
        if let Err(e) = TrustSet::parse(text.as_bytes()) {
            inv.nothing_written();
            self.log(&format!(
                "A change to the trust set at {} was not written, because the file would not \
                 parse: {}",
                self.config.store.path, e.detail
            ));
            return Err(invalid("content", say::would_not_parse(&e.detail)));
        }
        let write = Request::new(Verb::Sink, self.config.store.set.clone())
            .with_arg("content", ArgRef::Inline(text.into_bytes()))
            .with_arg("if-version", ArgRef::Inline(read_at.as_bytes().to_vec()));
        match through(inv, write).await {
            Ok(_) => {}
            Err(Error::Conflict(_)) => return Err(Error::Conflict(say::write_conflict())),
            Err(e) => {
                self.log(&format!(
                    "The trust set could not be written: {}",
                    say::echo(&e.to_string())
                ));
                return Err(e);
            }
        }
        // Every write cuts the set's thread, so work cached under it alone recomputes. Core
        // gives an endpoint no cut of its own; a dispatched Sink cuts its target, so this
        // asks for one on the thread's own name (see `SetView`).
        let announce = Request::new(Verb::Sink, Iri::parse(SET_THREAD).expect("a constant"));
        if let Err(e) = inv.issue(announce).await {
            self.log(&format!(
                "The trust set was written, but its thread could not be cut: {}",
                say::echo(&e.to_string())
            ));
        }
        Ok(())
    }

    /// Whether one of `entry`'s sources matches `checked`. A `dir:` entry whose directory
    /// does not exist matches nothing, and is logged.
    fn source_matches(&self, entry: &Signer, checked: &Source) -> bool {
        let canonical = &*self.config.canonical;
        for e in &entry.normalized {
            if let (Source::Dir(path), Source::Dir(_)) = (e, checked) {
                if canonical(path).is_none() {
                    self.log(&say::log_missing_dir(&entry.id, path));
                    continue;
                }
            }
            if source::matches(e, checked, canonical) {
                return true;
            }
        }
        false
    }

    /// Ask `urn:sign:verify`, in the mode that always completes the signature math, with the
    /// decoy template for a key it cannot use. `key_id` is `None` for an absent id: then only
    /// the decoy is passed. Every outcome but a `valid` verdict is false, and its cause logged.
    async fn verify(
        &self,
        inv: &Invocation<'_>,
        message: Vec<u8>,
        sig: Vec<u8>,
        key_id: Option<&str>,
    ) -> bool {
        let mut request = Request::new(Verb::Source, Iri::parse(VERIFY).expect("a constant IRI"))
            .with_arg("in", ArgRef::Inline(message))
            .with_arg("sig", ArgRef::Inline(sig))
            .with_arg("mode", ArgRef::Inline(b"complete".to_vec()))
            .with_arg("format", ArgRef::Inline(b"json".to_vec()))
            .with_arg("decoy", ArgRef::Inline(DECOY_TEMPLATE.as_bytes().to_vec()));
        if let Some(id) = key_id {
            request = request.with_arg(
                "key",
                ArgRef::Inline(format!("{KEY_PREFIX}{id}").into_bytes()),
            );
        }
        // Under the authority the host delegated to this binding, never the caller's.
        match inv.issue_granted(request).await {
            Ok(answer) => {
                let verdict = (answer.bytes.len() <= MAX_VERDICT)
                    .then(|| serde_json::from_slice::<serde_json::Value>(&answer.bytes).ok())
                    .flatten();
                let valid = verdict
                    .as_ref()
                    .and_then(|v| v.get("outcome"))
                    .and_then(|o| o.as_str())
                    == Some("valid");
                if !valid {
                    // The verdict's text holds the sender's own `sig:algorithm`, so it is
                    // cleaned and bounded before the log reads it: one line, 128 characters.
                    let text = verdict
                        .as_ref()
                        .and_then(|v| v.get("text"))
                        .and_then(|t| t.as_str())
                        .map(say::echo)
                        .unwrap_or_else(|| say::echo(&String::from_utf8_lossy(&answer.bytes)));
                    self.log(&format!("urn:sign:verify did not answer valid: {text}"));
                }
                valid
            }
            Err(e) => {
                self.log(&format!(
                    "urn:sign:verify refused: {}",
                    say::echo(&e.to_string())
                ));
                false
            }
        }
    }
}

fn text(media: &str, body: impl Into<Vec<u8>>) -> Representation {
    Representation::new(ReprType::new(media).with_param("charset", "utf-8"), body)
}

fn invalid(name: &str, detail: String) -> Error {
    Error::InvalidArgument {
        name: name.to_string(),
        detail,
    }
}

fn denied(sentence: String) -> Error {
    Error::Denied(sentence.into())
}

/// The second line of a capability the kernel already enforced before dispatch.
fn require(inv: &Invocation<'_>, cap: &str) -> Result<()> {
    if inv.capability.allows(cap) {
        Ok(())
    } else {
        Err(Error::Denied(ikigai_core::Denial::lacking(
            format!("This needs the {cap} capability."),
            vec![cap.to_string()],
        )))
    }
}

/// An optional inline argument, refused before it is read when it is over `max` bytes.
fn arg<'a>(inv: &'a Invocation<'_>, name: &str, max: usize) -> Result<Option<&'a [u8]>> {
    match inv.optional_arg(name)? {
        Some(bytes) if bytes.len() > max => Err(invalid(
            name,
            format!("The {name} argument is more than {max} bytes."),
        )),
        other => Ok(other),
    }
}

/// An optional inline UTF-8 argument, bounded.
fn arg_str<'a>(inv: &'a Invocation<'_>, name: &str, max: usize) -> Result<Option<&'a str>> {
    match arg(inv, name, max)? {
        None => Ok(None),
        Some(bytes) => std::str::from_utf8(bytes)
            .map(Some)
            .map_err(|_| invalid(name, format!("The {name} argument is not text."))),
    }
}

/// Refuse any argument outside `allowed`, before anything is read.
fn only(inv: &Invocation<'_>, allowed: &[&str], what: &str) -> Result<()> {
    for name in inv.request.args.keys() {
        if !allowed.contains(&name.as_str()) {
            return Err(invalid(
                name,
                format!(
                    "{} is not an argument of {what}, which takes {}.",
                    say::echo(name),
                    allowed.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// A required argument for the check, missing: `InvalidArgument` on it.
fn needed<T>(value: Option<T>, name: &str, kind: Kind) -> Result<T> {
    value.ok_or_else(|| {
        invalid(
            name,
            format!(
                "The check for {} needs the {name} argument.",
                kind.with_article()
            ),
        )
    })
}

// ---------------------------------------------------------------------------------------
// The check.
// ---------------------------------------------------------------------------------------

/// `urn:iki:trust:check:kind:{kind}`, for one kind.
struct Check(Arc<State>, Kind);

#[async_trait]
impl Endpoint for Check {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        match self.1 {
            Kind::Application => self.application(inv).await,
            kind => self.statement(inv, kind).await,
        }
    }

    fn name(&self) -> &str {
        "check"
    }

    fn describe(&self) -> Description {
        let input = |name: &str, summary: &str| ArgSpec::new(name).summary(summary).optional();
        Description::new("check")
            .title("Check a signature against this host's trust set")
            .summary(
                "Answers whether this host accepts signed work: a bundle, a script or an \
                 arrangement through its signed statement, or an application document through \
                 its signature. It answers the accepted record, or refuses with one sentence. \
                 Before a signature verifies, every refusal about the trust set is the same \
                 sentence, and the reason goes to the host's log.",
            )
            .verb(Verb::Source)
            .input(input("name", "the name the work is being loaded under"))
            .input(input("statement", "the signed statement's bytes"))
            .input(input("sig", "the statement's signature graph"))
            .input(input(
                "source",
                "where the content was fetched from: dir:, url: or git:",
            ))
            .input(input(
                "digest",
                "the content digest computed from the fetched bytes",
            ))
            .input(input("description", "a bundle's description bytes"))
            .input(input(
                "form",
                "an arrangement's written form: outline, sexpr, turtle or jsonld",
            ))
            .input(input("signer", "an application document's signer id"))
            .input(input(
                "algorithm",
                "an application document's signature algorithm",
            ))
            .input(input("value", "an application document's signature value"))
            .input(input("in", "an application document's signed bytes"))
            .output("application/json")
    }
}

impl Check {
    /// Bundles, scripts and arrangements: the steps of "Verification", in order.
    async fn statement(&self, inv: &Invocation<'_>, kind: Kind) -> Result<Representation> {
        let state = &self.0;
        let mut allowed = vec!["name", "statement", "sig", "source", "digest"];
        match kind {
            Kind::Bundle => allowed.push("description"),
            Kind::Arrangement => allowed.push("form"),
            _ => {}
        }
        only(
            inv,
            &allowed,
            &format!("the check for {}", kind.with_article()),
        )?;
        let name = needed(arg_str(inv, "name", MAX_NAME)?, "name", kind)?;
        if !statement::is_name(kind, name) {
            return Err(invalid("name", say::bad_name(name, kind)));
        }
        // Step 1: a signature, usable as text.
        let sig = match inv.optional_arg("sig")? {
            None | Some([]) => return Err(denied(say::missing_signature(name))),
            Some(sig) if sig.len() > MAX_SIG || std::str::from_utf8(sig).is_err() => {
                return Err(invalid("sig", say::sig_unusable(name)))
            }
            Some(sig) => sig,
        };
        // Step 2: parse the statement.
        let bytes = arg(inv, "statement", statement::MAX_STATEMENT).map_err(|_| {
            invalid(
                "statement",
                say::malformed_statement(name, "it is too large"),
            )
        })?;
        let bytes = needed(bytes, "statement", kind)?;
        let st = match statement::parse(bytes) {
            Ok(st) => st,
            Err(StatementError::Malformed(what)) => {
                return Err(invalid("statement", say::malformed_statement(name, &what)))
            }
            Err(StatementError::BadName(bad)) => {
                return Err(invalid("name", say::bad_name(&bad, kind)))
            }
        };
        // Step 3: the domain line is for this kind.
        if st.kind != kind {
            return Err(invalid("statement", say::other_kind(name, st.kind, kind)));
        }
        // The rest of the caller's own input, before the trust set is consulted.
        let source_text = needed(arg_str(inv, "source", source::MAX_SOURCE)?, "source", kind)?;
        let checked = source::parse(source_text, Side::Checked)
            .map_err(|_| invalid("source", say::bad_source(name)))?;
        let digest = needed(arg_str(inv, "digest", MAX_SMALL)?, "digest", kind)?;
        let description = match kind {
            Kind::Bundle => Some(needed(
                arg(inv, "description", MAX_DESCRIPTION)?,
                "description",
                kind,
            )?),
            _ => None,
        };
        let form = match kind {
            Kind::Arrangement => Some(needed(arg_str(inv, "form", MAX_SMALL)?, "form", kind)?),
            _ => None,
        };

        // Steps 4 and 5: one verification, real or decoy, and one sentence for every failure.
        let set = state.for_check(inv).await;
        let entry: Option<Signer> = set
            .as_deref()
            .and_then(|s| s.signers.get(&st.signer).cloned());
        let valid = state
            .verify(
                inv,
                bytes.to_vec(),
                sig.to_vec(),
                entry.as_ref().map(|e| e.id.as_str()),
            )
            .await;
        let entry = match (entry, valid) {
            (Some(entry), true) => entry,
            (None, _) => {
                state.log(&format!(
                    "{} is not in the trust set, so {} was refused.",
                    st.signer,
                    say::echo(name)
                ));
                return Err(denied(say::not_accepted(&st.signer)));
            }
            (Some(_), false) => return Err(denied(say::not_accepted(&st.signer))),
        };

        // Step 6: kind, source and publisher, now that the signature verified.
        if !entry.kinds.contains(&kind) {
            return Err(denied(say::untrusted_kind(&entry.id, name)));
        }
        if !state.source_matches(&entry, &checked) {
            return Err(denied(say::untrusted_source(&entry.id, source_text, name)));
        }
        if st.publisher != entry.publisher {
            return Err(denied(say::publisher_mismatch(name, &entry.id)));
        }
        // Step 7: the name asked for.
        if st.name != name {
            return Err(invalid("name", say::name_mismatch(name)));
        }
        // Step 8: the content, compared as written.
        if digest != st.digest {
            return Err(invalid(
                "digest",
                say::digest_mismatch(name, source_text, digest, &st.digest),
            ));
        }
        let mut description_digest = None;
        if let (Some(bytes), Some(claimed)) = (description, &st.description) {
            let actual = format!("blake3:{}", hex(ContentId::of(bytes).as_bytes()));
            if actual != *claimed {
                return Err(invalid(
                    "description",
                    say::description_mismatch(name, &actual, claimed),
                ));
            }
            description_digest = Some(actual);
        }
        if let (Some(given), Some(signed)) = (form, &st.form) {
            if given != signed {
                return Err(invalid("form", say::form_mismatch(name)));
            }
        }
        // Step 9: the record. The operator's capabilities are stripped from the declared
        // ceiling, as the design strips them from every statement's.
        let declared: Vec<&String> = st
            .ceiling
            .iter()
            .filter(|scope| !set::is_operator_scope(scope) && !scope.ends_with(':'))
            .collect();
        let record = serde_json::json!({
            "kind": kind.word(),
            "name": st.name,
            "digest": st.digest,
            "statement": id::sha256_name(bytes),
            "signer": entry.id,
            "publisher": entry.publisher,
            "ceiling": declared,
            "description": description_digest,
            "form": st.form,
            "signer-ceiling": entry.ceiling,
            "replaces": entry.replaces,
        });
        Ok(json(record, &checked))
    }

    /// Application documents: core's signed bytes, the graph built here, one verify.
    async fn application(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let state = &self.0;
        let kind = Kind::Application;
        only(
            inv,
            &["name", "signer", "algorithm", "value", "in", "source"],
            "the check for an application document",
        )?;
        let name = needed(arg_str(inv, "name", MAX_NAME)?, "name", kind)?;
        if !statement::is_application_name(name) {
            return Err(invalid("name", say::bad_name(name, kind)));
        }
        let signed = arg(inv, "in", MAX_SMALL)
            .map_err(|_| invalid("in", say::not_application_form(name)))?;
        let signed = needed(signed, "in", kind)?;
        if !is_application_form(signed, name) {
            return Err(invalid("in", say::not_application_form(name)));
        }
        let signer = needed(arg_str(inv, "signer", MAX_SMALL)?, "signer", kind)?;
        let value = match inv.optional_arg("value")? {
            None | Some([]) => return Err(denied(say::missing_signature(name))),
            // 88 characters of padded standard base64 that decode to 64 bytes, or nothing
            // else: before the trust set is read, the same for every id. The graph is built
            // as text, and the base64 alphabet holds no quote, backslash or line break.
            Some(v) if is_ed25519_value(v) => std::str::from_utf8(v).expect("ASCII"),
            Some(_) => return Err(invalid("value", say::value_not_ed25519(name))),
        };
        let algorithm = needed(arg_str(inv, "algorithm", MAX_SMALL)?, "algorithm", kind)?;
        let source_text = needed(arg_str(inv, "source", source::MAX_SOURCE)?, "source", kind)?;
        let checked = source::parse(source_text, Side::Checked)
            .map_err(|_| invalid("source", say::bad_source(name)))?;
        // Only ed25519 maps to ikigai-sign's Ed25519; any other answers at once, before the
        // trust set is consulted, the same for every id.
        if algorithm != "ed25519" {
            state.log(&format!(
                "The application check for {} named the algorithm {}, which is not ed25519.",
                say::echo(name),
                say::echo(algorithm)
            ));
            return Err(denied(say::not_accepted(signer)));
        }
        let graph = application_graph(value, signed);

        // Step 4. An entry not trusted for application is treated as absent and gets the
        // decoy (review finding 1): its key need not be Ed25519, and a key ikigai-sign cannot
        // use for this graph would answer in a different time than the decoy does.
        let set = state.for_check(inv).await;
        let entry = set
            .as_deref()
            .and_then(|s| s.signers.get(signer))
            .filter(|e| e.kinds.contains(&kind))
            .cloned();
        let valid = state
            .verify(
                inv,
                signed.to_vec(),
                graph.into_bytes(),
                entry.as_ref().map(|e| e.id.as_str()),
            )
            .await;
        let entry = match (entry, valid) {
            (Some(entry), true) => entry,
            (None, _) => {
                state.log(&format!(
                    "{} is not in the trust set for application documents, so {} was refused.",
                    say::echo(signer),
                    say::echo(name)
                ));
                return Err(denied(say::not_accepted(signer)));
            }
            (Some(_), false) => return Err(denied(say::not_accepted(signer))),
        };
        if !state.source_matches(&entry, &checked) {
            return Err(denied(say::untrusted_source(&entry.id, source_text, name)));
        }
        Ok(json(
            serde_json::json!({
                "kind": kind.word(),
                "name": name,
                "signer": entry.id,
                "publisher": entry.publisher,
            }),
            &checked,
        ))
    }
}

/// Whether `value` is the padded standard base64 (RFC 4648) of 64 bytes: 88 characters of
/// `A`-`Z`, `a`-`z`, `0`-`9`, `+` and `/`, the last two `==`. The 86th character carries
/// the last four bits of the 64th byte, so its two low bits must be zero, or the text would
/// not be the one canonical encoding of 64 bytes.
fn is_ed25519_value(value: &[u8]) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let Some(body) = value.strip_suffix(b"==") else {
        return false;
    };
    value.len() == 88
        && body.iter().all(|c| ALPHABET.contains(c))
        && ALPHABET
            .iter()
            .position(|c| *c == body[85])
            .is_some_and(|six| six & 0b11 == 0)
}

/// `"ikigai-application-v1\n" ‖ name ‖ "\n" ‖ b3: and 64 lowercase hex digits`, and nothing
/// after.
fn is_application_form(signed: &[u8], name: &str) -> bool {
    let Ok(text) = std::str::from_utf8(signed) else {
        return false;
    };
    text.strip_prefix(APPLICATION_DOMAIN)
        .and_then(|rest| rest.strip_prefix(name))
        .and_then(|rest| rest.strip_prefix('\n'))
        .is_some_and(|digest| id::is_tagged_hex(digest, "b3:"))
}

/// ikigai-sign's signature graph for an application document, built from the caller's
/// arguments only: one node, named as ikigai-sign names its own, the algorithm mapped, the
/// value unchanged, and no `sig:signer`. The same bytes for every signer id.
pub fn application_graph(value: &str, signed: &[u8]) -> String {
    let node = format!("urn:sign:sha256:{}", hex(&Sha256::digest(value.as_bytes())));
    let hash = format!("sha256:{}", hex(&Sha256::digest(signed)));
    format!(
        "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
         @prefix sig: <https://ikigai-rs.dev/ns/sign#> .\n\
         <{node}> rdf:type sig:Signature .\n\
         <{node}> sig:algorithm \"Ed25519\" .\n\
         <{node}> sig:value {} .\n\
         <{node}> sig:contentHash \"{hash}\" .\n",
        turtle_literal(value)
    )
}

/// The check's answer. It is cacheable under [`SET_THREAD`], except for a `dir:` source: the
/// design canonicalizes a `dir:` path on each check, so a link retargeted outside the entry
/// is seen at once, and no thread is cut when a link changes.
fn json(value: serde_json::Value, checked: &Source) -> Representation {
    let answer = text("application/json", value.to_string().into_bytes()).depends_on(SET_THREAD);
    match checked {
        Source::Dir(_) => answer,
        _ => answer.cacheable(),
    }
}

// ---------------------------------------------------------------------------------------
// The set and its views.
// ---------------------------------------------------------------------------------------

/// The text face of a list of signers: the version, then one id per line.
fn list(version: &str, ids: impl Iterator<Item = String>) -> Representation {
    let mut out = format!("version {version}\n");
    for id in ids {
        out.push_str(&format!("signer {id}\n"));
    }
    text("text/plain", out).cacheable().depends_on(SET_THREAD)
}

fn read_description(name: &str, title: &str, summary: &str) -> Description {
    Description::new(name)
        .title(title)
        .summary(summary)
        .verb(Verb::Source)
        .action(ActionSpec::new(Verb::Source).requires(CAP_READ))
        .output("text/plain")
}

/// `urn:iki:trust:signer`.
struct SetView(Arc<State>);

#[async_trait]
impl Endpoint for SetView {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        require(inv, CAP_READ)?;
        match inv.request.verb {
            Verb::Source => {
                // The only name that reads the store directly; every other asks this one.
                let set = self.0.change_set(self.0.read_store(inv).await)?;
                Ok(list(&set.version, set.signers.keys().cloned()))
            }
            // A notice that the file changed: it writes nothing here, and the kernel cuts
            // this name's thread because a Sink was dispatched on it. A write through the
            // names sends it; a host's watcher may send it or cut the thread itself.
            Verb::Sink => {
                only(inv, &[], "a notice that the trust set changed")?;
                Ok(text("text/plain", "The trust set will be read again.\n"))
            }
            _ => Err(invalid(
                "verb",
                "The trust set is read, or told that its file changed.".into(),
            )),
        }
    }
    fn name(&self) -> &str {
        "signer"
    }
    fn describe(&self) -> Description {
        read_description(
            "signer",
            "The trust set",
            "The signers this host trusts: the set's version, then one signer id per line. A \
             Sink, with no argument, says the file changed: it writes nothing, and the next \
             read reads the file again.",
        )
        .verb(Verb::Sink)
        .action(ActionSpec::new(Verb::Sink).requires(CAP_READ))
    }
}

/// `urn:iki:trust:signer:kind:{kind}`.
struct KindView(Arc<State>);

#[async_trait]
impl Endpoint for KindView {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        require(inv, CAP_READ)?;
        let word = inv.bindings.get("kind").unwrap_or_default();
        let kind = Kind::from_word(word)
            .ok_or_else(|| Error::NotFound(format!("There is no kind {}.", say::echo(word))))?;
        let set = self.0.for_change(inv).await?;
        Ok(list(&set.version, set.for_kind(kind).map(|s| s.id.clone())))
    }
    fn name(&self) -> &str {
        "signer-kind"
    }
    fn describe(&self) -> Description {
        read_description(
            "signer-kind",
            "The signers trusted for one kind",
            "The set's version, then one signer id per line, for one kind of work.",
        )
    }
}

/// The `{id}` binding, which must be a signer id or names nothing.
fn bound_id(inv: &Invocation<'_>) -> Result<String> {
    let id = inv.bindings.get("id").unwrap_or_default();
    if id::is_signer_id(id) {
        Ok(id.to_string())
    } else {
        Err(Error::NotFound(say::not_present(id)))
    }
}

/// `urn:iki:trust:signer:id:{id}`: Source, Sink (add or update) and Delete.
struct SignerAtom(Arc<State>);

#[async_trait]
impl Endpoint for SignerAtom {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let id = bound_id(inv)?;
        match inv.request.verb {
            Verb::Source => {
                require(inv, CAP_READ)?;
                let set = self.0.for_change(inv).await?;
                let signer = set
                    .signers
                    .get(&id)
                    .ok_or_else(|| Error::NotFound(say::not_present(&id)))?;
                Ok(text("application/toml", signer.render_table(""))
                    .cacheable()
                    .depends_on(SET_THREAD))
            }
            Verb::Sink => {
                require(inv, CAP_WRITE)?;
                require(inv, CAP_READ)?;
                self.sink(inv, &id).await
            }
            Verb::Delete => {
                require(inv, CAP_DELETE)?;
                require(inv, CAP_READ)?;
                only(inv, &["if-version"], "a removal")?;
                let if_version = arg_str(inv, "if-version", MAX_SMALL)?;
                let mut set = TrustSet::clone(&*self.0.for_change(inv).await?);
                let read_at = set.version.clone();
                if !set.signers.contains_key(&id) {
                    inv.nothing_written();
                    return Err(Error::NotFound(say::not_present(&id)));
                }
                if if_version.is_some_and(|v| v != read_at) {
                    inv.nothing_written();
                    return Err(Error::Conflict(say::write_conflict()));
                }
                set.signers.remove(&id);
                self.0.write(inv, &set, &read_at).await?;
                self.0.log(&format!("{id} was removed from the trust set."));
                Ok(text("text/plain", format!("removed {id}\n")))
            }
            _ => Err(Error::InvalidArgument {
                name: "verb".into(),
                detail: "A signer is read, written or removed.".into(),
            }),
        }
    }

    fn name(&self) -> &str {
        "signer-id"
    }

    fn describe(&self) -> Description {
        Description::new("signer-id")
            .title("One signer in the trust set")
            .summary(
                "One signer entry: its key, publisher, kinds, sources, ceiling and replaces, as \
                 TOML. A Sink adds it, or with if-version changes it; a Delete removes it.",
            )
            .verb(Verb::Source)
            .verb(Verb::Sink)
            .verb(Verb::Delete)
            .action(ActionSpec::new(Verb::Source).requires(CAP_READ))
            .action(
                ActionSpec::new(Verb::Sink)
                    .requires(CAP_WRITE)
                    .requires(CAP_READ)
                    .input(
                        ArgSpec::new("content")
                            .summary("the entry, as the fields of one TOML signer table"),
                    )
                    .input(
                        ArgSpec::new("if-version")
                            .summary("the set's version the change was made from")
                            .optional(),
                    ),
            )
            .action(
                ActionSpec::new(Verb::Delete)
                    .requires(CAP_DELETE)
                    .requires(CAP_READ)
                    .input(
                        ArgSpec::new("if-version")
                            .summary("the set's version the removal was decided from")
                            .optional(),
                    ),
            )
            .output("application/toml")
    }
}

impl SignerAtom {
    async fn sink(&self, inv: &Invocation<'_>, id: &str) -> Result<Representation> {
        only(inv, &["content", "if-version"], "a signer write")?;
        let entry_text = arg_str(inv, "content", MAX_ENTRY)?
            .ok_or_else(|| Error::MissingArgument("content".into()))?;
        let if_version = arg_str(inv, "if-version", MAX_SMALL)?;
        let signer = Signer::parse_entry(entry_text).map_err(|e: SetError| {
            inv.nothing_written();
            match e.sentence {
                Some(sentence) => invalid(e.field, sentence),
                None => invalid(e.field, say::bad_entry(e.field, &e.detail)),
            }
        })?;
        if signer.id != id {
            inv.nothing_written();
            return Err(invalid("id", say::id_mismatch(id, &signer.id)));
        }
        let mut set = TrustSet::clone(
            &*self
                .0
                .for_change(inv)
                .await
                .inspect_err(|_| inv.nothing_written())?,
        );
        let read_at = set.version.clone();
        if if_version.is_some_and(|v| v != read_at) {
            inv.nothing_written();
            return Err(Error::Conflict(say::write_conflict()));
        }
        if set.signers.contains_key(id) && if_version.is_none() {
            inv.nothing_written();
            return Err(Error::Conflict(say::already_present(id)));
        }
        set.signers.insert(id.to_string(), signer.clone());
        self.0.write(inv, &set, &read_at).await?;
        self.0.log(&format!("{id} was written to the trust set."));
        Ok(text("application/toml", signer.render_table("")))
    }
}

/// `urn:iki:trust:key:signer:{id}`.
struct KeyView(Arc<State>);

#[async_trait]
impl Endpoint for KeyView {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        require(inv, CAP_READ)?;
        let id = bound_id(inv)?;
        let set = self.0.for_change(inv).await?;
        let signer = set
            .signers
            .get(&id)
            .ok_or_else(|| Error::NotFound(say::not_present(&id)))?;
        Ok(text(
            "application/x-pem-file",
            signer.key.trim().to_string() + "\n",
        )
        .cacheable()
        .depends_on(SET_THREAD))
    }
    fn name(&self) -> &str {
        "key-signer"
    }
    fn describe(&self) -> Description {
        read_description(
            "key-signer",
            "A trusted signer's public key",
            "The signer's public key as SPKI PEM, to pass to urn:sign:verify as its key.",
        )
        .output("application/x-pem-file")
    }
}

/// `urn:iki:trust:decoy:algorithm:{algorithm}`, one for each of [`DECOY_ALGORITHMS`].
struct Decoy(Arc<State>);

#[async_trait]
impl Endpoint for Decoy {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        require(inv, CAP_READ)?;
        let algorithm = inv.bindings.get("algorithm").unwrap_or_default();
        if !DECOY_ALGORITHMS.contains(&algorithm) {
            return Err(Error::NotFound(format!(
                "This host has no decoy key for {}.",
                say::echo(algorithm)
            )));
        }
        // The decoy stands where a signer's key would, so it is read as a key is: through the
        // trust set, under its thread. A known id's key and an unknown id's decoy then cost the
        // same reads on the first check after a change, and neither is left in the cache when
        // the other is not.
        let _ = self.0.load(inv).await;
        let at = Iri::parse(format!("{}{algorithm}", self.0.config.store.decoy))
            .map_err(|e| Error::Endpoint(format!("the decoy store's name is not an IRI: {e}")))?;
        let answer = through(inv, Request::new(Verb::Source, at)).await?;
        Ok(text("application/x-pem-file", answer.bytes)
            .cacheable()
            .depends_on(SET_THREAD))
    }
    fn name(&self) -> &str {
        "decoy-algorithm"
    }
    fn describe(&self) -> Description {
        read_description(
            "decoy-algorithm",
            "The decoy public key",
            "A public key this host never trusts, whose private half was discarded; the \
             check verifies against it for a signer that is not in the trust set.",
        )
        .output("application/x-pem-file")
    }
}

/// `urn:iki:trust:statement:digest:{digest}`: write-once, content-addressed.
struct StatementAtom(Arc<State>);

#[async_trait]
impl Endpoint for StatementAtom {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let digest = inv.bindings.get("digest").unwrap_or_default();
        if !id::is_tagged_hex(digest, "sha256-") {
            return Err(Error::NotFound(format!(
                "There is no statement {}.",
                say::echo(digest)
            )));
        }
        let at =
            Iri::parse(format!("{}{digest}", self.0.config.store.statements)).map_err(|e| {
                Error::Endpoint(format!("the statement store's name is not an IRI: {e}"))
            })?;
        match inv.request.verb {
            Verb::Source => {
                let answer = through(inv, Request::new(Verb::Source, at)).await?;
                Ok(text("text/plain", answer.bytes).cacheable())
            }
            Verb::Sink => {
                require(inv, CAP_STATEMENT_WRITE)?;
                only(inv, &["content"], "a statement write")?;
                let bytes = arg(inv, "content", statement::MAX_STATEMENT)?
                    .ok_or_else(|| Error::MissingArgument("content".into()))?;
                if id::sha256_name(bytes) != digest {
                    inv.nothing_written();
                    return Err(invalid(
                        "content",
                        format!(
                            "These bytes are not the statement {digest}: their digest differs."
                        ),
                    ));
                }
                if through(inv, Request::new(Verb::Source, at.clone()))
                    .await
                    .is_ok()
                {
                    inv.nothing_written();
                    return Ok(text("text/plain", bytes.to_vec()));
                }
                through(
                    inv,
                    Request::new(Verb::Sink, at)
                        .with_arg("content", ArgRef::Inline(bytes.to_vec())),
                )
                .await?;
                Ok(text("text/plain", bytes.to_vec()))
            }
            _ => Err(invalid(
                "verb",
                "A statement is read or written once.".into(),
            )),
        }
    }
    fn name(&self) -> &str {
        "statement-digest"
    }
    fn describe(&self) -> Description {
        Description::new("statement-digest")
            .title("A signed statement")
            .summary("One statement, named by the SHA-256 of its bytes. Written once.")
            .verb(Verb::Source)
            .verb(Verb::Sink)
            .action(ActionSpec::new(Verb::Source))
            .action(
                ActionSpec::new(Verb::Sink)
                    .requires(CAP_STATEMENT_WRITE)
                    .input(ArgSpec::new("content").summary("the statement's bytes")),
            )
            .output("text/plain")
    }
}
