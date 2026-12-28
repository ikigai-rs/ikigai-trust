//! The host a test builds: an in-memory store, a stand-in `urn:sign:verify` and a kernel.
//!
//! The stand-in follows the contract of ikigai-sign's open pull request 40 (ledger #5318),
//! which is not merged or published: `mode=complete`, `decoy={template}`, `format=json`, and
//! `key` optional when a decoy is given. It does real Ed25519 math with `ed25519-dalek` and
//! counts the verifications it completes. Keys are generated in each test, never committed.
#![allow(dead_code)]

use async_trait::async_trait;
use base64::Engine as _;
use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, DecodePublicKey, EncodePublicKey};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use ikigai_core::{
    ArgRef, Capability, Error, Exact, FnEndpoint, Invocation, Iri, Kernel, ReprType,
    Representation, Request, Result, UriTemplate, Verb,
};
use ikigai_trust::space::CAP_READ;
use ikigai_trust::{Config, Store, Trust};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub const SET: &str = "urn:test:store:trust-set";
pub const DECOY: &str = "urn:test:store:trust-decoy";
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
    pub decoy: Mutex<Vec<u8>>,
    pub log: Mutex<Vec<String>>,
    pub verifies: Mutex<Vec<Seen>>,
    pub verifications: Mutex<u32>,
}

pub struct Rig {
    pub host: Arc<Host>,
    pub kernel: Kernel,
    pub trust: Trust,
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
        Ok(
            Representation::new(ReprType::new("application/json"), body.as_bytes().to_vec())
                .cacheable(),
        )
    }
    fn name(&self) -> &str {
        "verify"
    }
}

impl Rig {
    pub fn new() -> Rig {
        Rig::with_canonical(Arc::new(ikigai_trust::source::std_canonical))
    }

    pub fn with_canonical(canonical: ikigai_trust::space::Canonical) -> Rig {
        let host = Arc::new(Host::default());
        *host.decoy.lock().unwrap() = pem(&key()).into_bytes();
        let log_host = host.clone();
        let config = Config {
            store: Store {
                set: Iri::parse(SET).unwrap(),
                decoy: Iri::parse(DECOY).unwrap(),
                statements: STATEMENTS.into(),
                path: "/home/operator/.config/ikigai/trust-set.toml".into(),
            },
            canonical,
            log: Arc::new(move |line| log_host.log.lock().unwrap().push(line.to_string())),
        };
        let (space, trust) = ikigai_trust::space(config);
        let file = host.clone();
        let decoy = host.clone();
        let statements = host.clone();
        let space = space
            .bind(
                Exact::new(SET),
                FnEndpoint::new("set-file", move |inv| store(&file.file, inv)),
            )
            .bind(
                Exact::new(DECOY),
                FnEndpoint::new("decoy-file", move |_inv| {
                    Ok(Representation::new(
                        ReprType::new("application/x-pem-file"),
                        decoy.decoy.lock().unwrap().clone(),
                    ))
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
            .bind(Exact::new("urn:sign:verify"), StandInVerify(host.clone()));
        let kernel = Kernel::new(Arc::new(space)).with_grants(
            &Capability::root(),
            [("urn:iki:trust:check:", vec![CAP_READ])],
        );
        Rig {
            host,
            kernel,
            trust,
        }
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
