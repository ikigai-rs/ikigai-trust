//! The host a test builds: an in-memory store, `urn:sign:verify` and a kernel.
//!
//! `urn:sign:verify` is either the published ikigai-sign 0.7.2 ([`Rig::real`]), for every
//! algorithm, or a stand-in ([`Rig::new`]) that follows the same contract (`mode=complete`,
//! `decoy={template}`, `format=json`, and `key` optional when a decoy is given) for Ed25519
//! only, does real Ed25519 math with `ed25519-dalek`, and counts the verifications it
//! completes, which the published crate does not expose. Keys are generated in each test,
//! never committed.
#![allow(
    dead_code,
    reason = "each test binary uses a different part of this module, and a helper one binary \
              does not use would otherwise warn there"
)]

use async_trait::async_trait;
use base64::Engine as _;
use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, DecodePublicKey, EncodePublicKey};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use ikigai_core::{
    ArgRef, Capability, Error, Exact, Fallback, FnEndpoint, Invocation, Iri, Kernel, ReprType,
    Representation, Request, Result, UriTemplate, Verb,
};
use ikigai_trust::space::{CAP_DELETE, CAP_READ, CAP_WRITE, SET_THREAD};
use ikigai_trust::{Config, Store, Trust};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub const SET: &str = "urn:test:store:trust-set";
pub const DECOY: &str = "urn:test:store:trust-decoy:";
/// A name outside the trust space whose answer depends on `urn:iki:trust:signer` alone.
pub const DEPENDENT: &str = "urn:test:dependent";
/// Where a test's private keys are bound, for `urn:sign:sign`.
pub const PRIVATE: &str = "urn:test:private:";
pub const STATEMENTS: &str = "urn:test:store:statement:";

/// What the stand-in saw on one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub args: BTreeMap<String, Vec<u8>>,
}

#[derive(Default)]
pub struct Host {
    pub file: Mutex<Option<Vec<u8>>>,
    pub statements: Mutex<BTreeMap<String, Vec<u8>>>,
    /// The decoys, by algorithm (`ed25519`, `es256`, `ml-dsa-65`, `ed25519+ml-dsa-65`).
    pub decoys: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Private keys a test signs with, by the name after [`PRIVATE`].
    pub private: Mutex<BTreeMap<String, Vec<u8>>>,
    /// How many times the dependent endpoint computed.
    pub dependent: Mutex<u32>,
    /// How many times the store's Source answered.
    pub store_reads: Mutex<u32>,
    /// When set, the store's Source answers this error text instead of the file.
    pub fail_reads: Mutex<Option<String>>,
    /// Each `if-version` the store's Sink was given.
    pub if_versions: Mutex<Vec<String>>,
    /// When set, the stand-in `urn:sign:verify` answers this error instead of a verdict.
    pub verify_error: Mutex<Option<Error>>,
    /// When set, the stand-in `urn:sign:verify` answers these bytes as its verdict.
    pub verify_body: Mutex<Option<Vec<u8>>>,
    /// How many times each decoy was read from the store.
    pub decoy_reads: Mutex<BTreeMap<String, u32>>,
    pub log: Mutex<Vec<String>>,
    pub verifies: Mutex<Vec<Seen>>,
    pub verifications: Mutex<u32>,
}

pub struct Rig {
    pub host: Arc<Host>,
    pub kernel: Kernel,
    pub trust: Trust,
}

/// How a rig is built.
pub struct Options {
    pub canonical: ikigai_trust::space::Canonical,
    /// The published `urn:sign:verify`, not the stand-in.
    pub real: bool,
    /// The store enforces what `space()` says: Source needs `urn:cap:trust:read`, and Sink
    /// `urn:cap:trust:write` or `urn:cap:trust:delete`.
    pub enforcing: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            canonical: Arc::new(ikigai_trust::source::std_canonical),
            real: false,
            enforcing: false,
        }
    }
}

pub fn root() -> Capability {
    Capability::root()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A fresh Ed25519 key, from the operating system's randomness.
pub fn key() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("randomness");
    SigningKey::from_bytes(&seed)
}

pub fn pem(key: &SigningKey) -> String {
    key.verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .expect("a PEM")
}

pub fn id(key: &SigningKey) -> String {
    ikigai_trust::id::read_public_key(&pem(key))
        .expect("a key")
        .id
}

/// ikigai-sign's signature graph over `message`, with `sig:signer` as ikigai-sign writes it.
pub fn sign(key: &SigningKey, message: &[u8]) -> String {
    let value = base64::engine::general_purpose::STANDARD.encode(key.sign(message).to_bytes());
    let signer = base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes());
    let node = format!("urn:sign:sha256:{}", sha256_hex(value.as_bytes()));
    format!(
        "@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .\n\
         @prefix sig: <https://ikigai-rs.dev/ns/sign#> .\n\
         <{node}> rdf:type sig:Signature .\n\
         <{node}> sig:algorithm \"Ed25519\" .\n\
         <{node}> sig:signer \"{signer}\" .\n\
         <{node}> sig:value \"{value}\" .\n\
         <{node}> sig:contentHash \"sha256:{}\" .\n",
        sha256_hex(message)
    )
}

/// The value of one `sig:` field in a graph.
fn field(graph: &str, name: &str) -> Option<String> {
    let marker = format!("sig:{name} \"");
    let line = graph.lines().find(|l| l.contains(&marker))?;
    let start = line.find(&marker)? + marker.len();
    let rest = &line[start..];
    Some(rest[..rest.find('"')?].to_string())
}

fn arg(inv: &Invocation<'_>, name: &str) -> Option<Vec<u8>> {
    inv.optional_arg(name).ok().flatten().map(<[u8]>::to_vec)
}

struct StandInVerify(Arc<Host>);

#[async_trait]
impl ikigai_core::Endpoint for StandInVerify {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let host = &self.0;
        let args = inv
            .request
            .args
            .iter()
            .filter_map(|(k, v)| match v {
                ArgRef::Inline(b) => Some((k.clone(), b.clone())),
                _ => None,
            })
            .collect();
        host.verifies.lock().unwrap().push(Seen { args });
        if let Some(e) = host.verify_error.lock().unwrap().clone() {
            return Err(e);
        }
        let message = arg(inv, "in").ok_or(Error::MissingArgument("in".into()))?;
        let graph = String::from_utf8(arg(inv, "sig").unwrap_or_default())
            .map_err(|_| Error::Endpoint("not text".into()))?;
        let complete = arg(inv, "mode").as_deref() == Some(b"complete");
        let algorithm = field(&graph, "algorithm").unwrap_or_default();
        let key_iri = match (arg(inv, "key"), arg(inv, "decoy")) {
            (Some(k), _) => String::from_utf8(k).unwrap(),
            (None, Some(d)) if complete => format!("{}ed25519", String::from_utf8(d).unwrap()),
            _ => return Err(Error::MissingArgument("key".into())),
        };
        let pem = inv
            .issue(Request::new(Verb::Source, Iri::parse(key_iri).unwrap()))
            .await?;
        let verifying = VerifyingKey::from_public_key_pem(std::str::from_utf8(&pem.bytes).unwrap())
            .map_err(|e| Error::Endpoint(format!("key: {e}")))?;
        let value = field(&graph, "value")
            .and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok())
            .and_then(|v| <[u8; 64]>::try_from(v).ok());
        let math = |bytes: [u8; 64]| {
            *host.verifications.lock().unwrap() += 1;
            verifying
                .verify_strict(&message, &ed25519_dalek::Signature::from_bytes(&bytes))
                .is_ok()
        };
        let hash_ok =
            field(&graph, "contentHash") == Some(format!("sha256:{}", sha256_hex(&message)));
        let signer_ok = field(&graph, "signer").is_none_or(|s| {
            s == base64::engine::general_purpose::STANDARD.encode(verifying.to_bytes())
        });
        // The complete mode: the math always runs, on a stand-in value when it does not decode.
        let verified = match value {
            Some(v) if complete || (hash_ok && signer_ok) => math(v),
            None if complete => {
                math([0u8; 64]);
                false
            }
            _ => false,
        };
        let valid = verified && hash_ok && signer_ok && algorithm == "Ed25519";
        let body = if valid {
            r#"{"outcome":"valid","text":"valid: signed by the key"}"#
        } else {
            r#"{"outcome":"invalid","text":"invalid: does not verify"}"#
        };
        let body = host
            .verify_body
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| body.as_bytes().to_vec());
        Ok(Representation::new(ReprType::new("application/json"), body).cacheable())
    }
    fn name(&self) -> &str {
        "verify"
    }
}

impl Rig {
    pub fn new() -> Rig {
        Rig::build(Options::default())
    }

    /// A rig with the published ikigai-sign 0.7.2, and a decoy for each algorithm.
    pub fn real() -> Rig {
        Rig::build(Options {
            real: true,
            ..Options::default()
        })
    }

    pub fn with_canonical(canonical: ikigai_trust::space::Canonical) -> Rig {
        Rig::build(Options {
            canonical,
            ..Options::default()
        })
    }

    pub fn build(options: Options) -> Rig {
        let host = Arc::new(Host::default());
        {
            let mut decoys = host.decoys.lock().unwrap();
            for algorithm in Algorithm::ALL {
                decoys.insert(
                    algorithm.decoy().to_string(),
                    TestKey::new(algorithm).public.into_bytes(),
                );
            }
        }
        let log_host = host.clone();
        let config = Config {
            store: Store {
                set: Iri::parse(SET).unwrap(),
                decoy: DECOY.into(),
                statements: STATEMENTS.into(),
                path: "/home/operator/.config/ikigai/trust-set.toml".into(),
            },
            canonical: options.canonical,
            log: Arc::new(move |line| log_host.log.lock().unwrap().push(line.to_string())),
        };
        let (space, trust) = ikigai_trust::space(config);
        let file = host.clone();
        let decoy = host.clone();
        let statements = host.clone();
        let private = host.clone();
        let dependent = host.clone();
        let enforcing = options.enforcing;
        let space = space
            .bind(
                Exact::new(SET),
                FnEndpoint::new("set-file", move |inv| {
                    if enforcing {
                        enforce(inv)?;
                    }
                    if inv.request.verb == Verb::Source {
                        *file.store_reads.lock().unwrap() += 1;
                        if let Some(text) = file.fail_reads.lock().unwrap().clone() {
                            return Err(Error::Endpoint(text));
                        }
                    }
                    if let Some(v) = inv.optional_str("if-version")? {
                        file.if_versions.lock().unwrap().push(v.to_string());
                    }
                    store(&file.file, inv)
                }),
            )
            .bind(
                UriTemplate::parse("urn:test:store:trust-decoy:{algorithm}").unwrap(),
                FnEndpoint::new("decoy-file", move |inv| {
                    let algorithm = inv.bindings.get("algorithm").unwrap_or_default();
                    *decoy
                        .decoy_reads
                        .lock()
                        .unwrap()
                        .entry(algorithm.to_string())
                        .or_default() += 1;
                    decoy
                        .decoys
                        .lock()
                        .unwrap()
                        .get(algorithm)
                        .map(|b| {
                            Representation::new(ReprType::new("application/x-pem-file"), b.clone())
                                .cacheable()
                        })
                        .ok_or(Error::NotFound("no decoy".into()))
                }),
            )
            .bind(
                UriTemplate::parse("urn:test:store:statement:{digest}").unwrap(),
                FnEndpoint::new("statement-file", move |inv| {
                    let digest = inv.bindings.get("digest").unwrap().to_string();
                    let mut map = statements.statements.lock().unwrap();
                    match inv.request.verb {
                        Verb::Sink => {
                            map.insert(digest, inv.inline_arg("content")?.to_vec());
                            Ok(Representation::new(ReprType::new("text/plain"), Vec::new()))
                        }
                        _ => map
                            .get(&digest)
                            .map(|b| Representation::new(ReprType::new("text/plain"), b.clone()))
                            .ok_or(Error::NotFound("no statement".into())),
                    }
                }),
            )
            .bind(
                UriTemplate::parse("urn:test:private:{name}").unwrap(),
                FnEndpoint::new("private-key", move |inv| {
                    let name = inv.bindings.get("name").unwrap_or_default();
                    private
                        .private
                        .lock()
                        .unwrap()
                        .get(name)
                        .map(|b| {
                            Representation::new(ReprType::new("application/x-pem-file"), b.clone())
                        })
                        .ok_or(Error::NotFound("no key".into()))
                }),
            )
            .bind(
                Exact::new(DEPENDENT),
                FnEndpoint::new("dependent", move |_inv| {
                    let mut n = dependent.dependent.lock().unwrap();
                    *n += 1;
                    Ok(
                        Representation::new(
                            ReprType::new("text/plain"),
                            n.to_string().into_bytes(),
                        )
                        .cacheable()
                        .depends_on(SET_THREAD),
                    )
                }),
            );
        let root_space: Arc<dyn ikigai_core::Space> = if options.real {
            Arc::new(Fallback::new(vec![
                Arc::new(space),
                Arc::new(ikigai_sign::space()),
            ]))
        } else {
            Arc::new(space.bind(Exact::new("urn:sign:verify"), StandInVerify(host.clone())))
        };
        let kernel = Kernel::new(root_space).with_grants(
            &Capability::root(),
            [("urn:iki:trust:check:", vec![CAP_READ])],
        );
        Rig {
            host,
            kernel,
            trust,
        }
    }

    /// Sign `message` with `key` through the published `urn:sign:sign`: the signature graph.
    pub fn sign_with(&self, key: &TestKey, message: &[u8]) -> String {
        let name = sha256_hex(key.private.as_bytes());
        self.host
            .private
            .lock()
            .unwrap()
            .insert(name.clone(), key.private.clone().into_bytes());
        let request = Request::new(Verb::Source, Iri::parse("urn:sign:sign").unwrap())
            .with_arg("in", ArgRef::Inline(message.to_vec()))
            .with_arg(
                "key",
                ArgRef::Inline(format!("{PRIVATE}{name}").into_bytes()),
            );
        let graph = self.issue(request).expect("urn:sign:sign");
        String::from_utf8(graph.bytes).unwrap()
    }

    /// How many times the dependent endpoint computed.
    pub fn dependent(&self) -> u32 {
        let answer = self
            .issue(Request::new(Verb::Source, Iri::parse(DEPENDENT).unwrap()))
            .unwrap();
        String::from_utf8(answer.bytes).unwrap().parse().unwrap()
    }

    pub fn write_file(&self, text: &str) {
        *self.host.file.lock().unwrap() = Some(text.as_bytes().to_vec());
        self.kernel.cut(SET);
    }

    pub fn log(&self) -> Vec<String> {
        self.host.log.lock().unwrap().clone()
    }

    pub fn issue(&self, request: Request) -> Result<Representation> {
        futures::executor::block_on(self.kernel.issue(request, &root()))
    }

    pub fn check(&self, kind: &str, args: &[(&str, &[u8])]) -> Result<serde_json::Value> {
        let mut request = Request::new(
            Verb::Source,
            Iri::parse(format!("urn:iki:trust:check:kind:{kind}")).unwrap(),
        );
        for (name, value) in args {
            request = request.with_arg(*name, ArgRef::Inline(value.to_vec()));
        }
        self.issue(request)
            .map(|answer| serde_json::from_slice(&answer.bytes).expect("a JSON record"))
    }

    pub fn verifies(&self) -> Vec<Seen> {
        self.host.verifies.lock().unwrap().clone()
    }

    pub fn verifications(&self) -> u32 {
        *self.host.verifications.lock().unwrap()
    }
}

/// What `space()`'s doc says the store needs: Source `urn:cap:trust:read`, Sink
/// `urn:cap:trust:write` or `urn:cap:trust:delete`.
fn enforce(inv: &Invocation<'_>) -> Result<()> {
    let ok = match inv.request.verb {
        Verb::Sink => inv.capability.allows(CAP_WRITE) || inv.capability.allows(CAP_DELETE),
        _ => inv.capability.allows(CAP_READ),
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Denied(
            "the store needs the trust capabilities".into(),
        ))
    }
}

/// The in-memory file: Source answers it or NotFound; Sink replaces it under `if-version`.
fn store(cell: &Mutex<Option<Vec<u8>>>, inv: &Invocation<'_>) -> Result<Representation> {
    let mut file = cell.lock().unwrap();
    match inv.request.verb {
        Verb::Sink => {
            let current = format!("sha256-{}", sha256_hex(file.as_deref().unwrap_or_default()));
            if let Some(v) = inv.optional_str("if-version")? {
                if v != current {
                    return Err(Error::Conflict("changed".into()));
                }
            }
            *file = Some(inv.inline_arg("content")?.to_vec());
            Ok(Representation::new(ReprType::new("text/plain"), Vec::new()))
        }
        _ => file
            .clone()
            .map(|b| Representation::new(ReprType::new("application/toml"), b).cacheable())
            .ok_or(Error::NotFound("no file".into())),
    }
}

/// One `[[signer]]` table.
pub fn entry(key: &str, publisher: &str, kinds: &[&str], sources: &[&str]) -> String {
    let list = |items: &[&str]| {
        items
            .iter()
            .map(|i| format!("{i:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "[[signer]]\npublisher = \"urn:iki:publisher:name:{publisher}\"\nkinds = [{}]\nsources = [{}]\nceiling = []\nkey = \"\"\"\n{key}\"\"\"\n",
        list(kinds),
        list(sources)
    )
}

pub fn file(entries: &[String]) -> String {
    format!("format = 1\n\n{}", entries.join("\n"))
}

/// A statement for `kind`.
pub fn statement(kind: &str, name: &str, publisher: &str, signer: &str, digest: &str) -> String {
    let mut s = format!(
        "ikigai-signed/1 {kind}\ndigest {digest}\nname {name}\npublisher urn:iki:publisher:name:{publisher}\nsigner {signer}\n"
    );
    match kind {
        "bundle" => s.push_str(&format!("description blake3:{}\n", "1".repeat(64))),
        "arrangement" => s.push_str("form turtle\n"),
        _ => {}
    }
    s
}

pub fn script_digest() -> String {
    format!("sha256:{}", "a".repeat(64))
}

/// An algorithm ikigai-sign verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Ed25519,
    Es256,
    MlDsa65,
    Hybrid,
}

impl Algorithm {
    pub const ALL: [Algorithm; 4] = [
        Algorithm::Ed25519,
        Algorithm::Es256,
        Algorithm::MlDsa65,
        Algorithm::Hybrid,
    ];

    /// The decoy's segment.
    pub fn decoy(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "ed25519",
            Algorithm::Es256 => "es256",
            Algorithm::MlDsa65 => "ml-dsa-65",
            Algorithm::Hybrid => "ed25519+ml-dsa-65",
        }
    }
}

/// A key generated in the test: its private half as PKCS8 PEM (two blocks for the hybrid),
/// as ikigai-sign's `urn:sign:sign` reads it, and its public half as SPKI PEM.
#[derive(Clone)]
pub struct TestKey {
    pub algorithm: Algorithm,
    pub private: String,
    pub public: String,
}

fn random32() -> [u8; 32] {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("randomness");
    seed
}

fn pem_block(label: &str, der: &[u8]) -> String {
    spki::der::pem::encode_string(label, spki::der::pem::LineEnding::LF, der).expect("PEM")
}

impl TestKey {
    pub fn new(algorithm: Algorithm) -> TestKey {
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        match algorithm {
            Algorithm::Ed25519 => {
                let k = key();
                TestKey {
                    algorithm,
                    private: k.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
                    public: pem(&k),
                }
            }
            Algorithm::Es256 => {
                use p256::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
                let k = loop {
                    if let Ok(k) = p256::SecretKey::from_slice(&random32()) {
                        break k;
                    }
                };
                TestKey {
                    algorithm,
                    private: k.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
                    public: k.public_key().to_public_key_pem(LineEnding::LF).unwrap(),
                }
            }
            Algorithm::MlDsa65 => {
                use ml_dsa::pkcs8::spki::EncodePublicKey as _;
                use ml_dsa::pkcs8::EncodePrivateKey as _;
                use ml_dsa::Keypair as _;
                let seed: ml_dsa::Seed = random32().into();
                let k = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
                TestKey {
                    algorithm,
                    private: pem_block("PRIVATE KEY", k.to_pkcs8_der().unwrap().as_bytes()),
                    public: pem_block(
                        "PUBLIC KEY",
                        k.verifying_key().to_public_key_der().unwrap().as_bytes(),
                    ),
                }
            }
            Algorithm::Hybrid => {
                let ed = TestKey::new(Algorithm::Ed25519);
                let ml = TestKey::new(Algorithm::MlDsa65);
                TestKey {
                    algorithm,
                    private: format!("{}{}", ed.private, ml.private),
                    public: format!("{}{}", ed.public, ml.public),
                }
            }
        }
    }

    pub fn id(&self) -> String {
        ikigai_trust::id::read_public_key(&self.public)
            .expect("a key")
            .id
    }
}
