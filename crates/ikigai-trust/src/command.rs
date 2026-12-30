//! The host's `trust` commands (follow-on item 4): `trust id`, `add`, `rotate`, `remove` and
//! `list`. Each writes and reads through the names under `urn:iki:trust:`, never the file,
//! so the kernel enforces the capability and records the change. A host's command line calls
//! these and prints what they answer, one line per item.

use crate::id;
use crate::set::Kind;
use crate::space::SIGNER_PREFIX;
use ikigai_core::{ArgRef, Capability, Error, Iri, Kernel, Request, Verb};

/// What a new signer is trusted for, as an operator gives it.
#[derive(Debug, Clone, Default)]
pub struct Entry {
    /// The key's SPKI PEM text.
    pub key: String,
    /// The publisher IRI the key speaks for.
    pub publisher: String,
    /// The kinds it is trusted for.
    pub kinds: Vec<Kind>,
    /// The sources it is trusted for, as written.
    pub sources: Vec<String>,
    /// The scopes its work may ever hold here. Empty unless the operator widens it.
    pub ceiling: Vec<String>,
}

/// `trust id <key file>`: a key's signer id, one line. Needs no trust set.
pub fn trust_id(pem: &str) -> Result<String, String> {
    id::read_public_key(pem)
        .map(|key| format!("{}\n", key.id))
        .map_err(|e| format!("This key cannot be read: {e}."))
}

/// `trust add`: add a new signer. Answers one line naming it.
pub async fn add(kernel: &Kernel, cap: &Capability, entry: &Entry) -> Result<String, String> {
    let id = id::read_public_key(&entry.key)
        .map_err(|e| format!("This key cannot be read: {e}."))?
        .id;
    write(kernel, cap, &id, &render(entry, None)).await?;
    Ok(format!(
        "Added {id}, which speaks for {}.\n",
        entry.publisher
    ))
}

/// `trust rotate <old id> <new key file>`: add the new key as its own entry, trusted for
/// exactly what the old entry is, with `replaces` naming the old one. The old entry stays
/// until it is removed.
pub async fn rotate(
    kernel: &Kernel,
    cap: &Capability,
    old: &str,
    new_key: &str,
) -> Result<String, String> {
    let current = issue(kernel, cap, Request::new(Verb::Source, signer(old)?)).await?;
    let table: toml::Table = toml::from_str(&current)
        .map_err(|e| format!("The entry for {old} could not be read: {e}."))?;
    let strings = |field: &str| -> Vec<String> {
        table
            .get(field)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let entry = Entry {
        key: new_key.to_string(),
        publisher: table
            .get("publisher")
            .and_then(|p| p.as_str())
            .unwrap_or_default()
            .to_string(),
        kinds: strings("kinds")
            .iter()
            .filter_map(|k| Kind::from_word(k))
            .collect(),
        sources: strings("sources"),
        ceiling: strings("ceiling"),
    };
    let id = id::read_public_key(new_key)
        .map_err(|e| format!("This key cannot be read: {e}."))?
        .id;
    write(kernel, cap, &id, &render(&entry, Some(old))).await?;
    Ok(format!(
        "Added {id} to replace {old}. Both are trusted until {old} is removed; remove it once \
         its work has been signed again.\n"
    ))
}

/// `trust remove <id>`: remove a signer. What it alone vouched for is the host's to unload.
pub async fn remove(kernel: &Kernel, cap: &Capability, id: &str) -> Result<String, String> {
    issue(kernel, cap, Request::new(Verb::Delete, signer(id)?)).await?;
    Ok(format!(
        "Removed {id}. Work this host loaded on its signature alone is no longer accepted.\n"
    ))
}

/// `trust list`: every signer, one per line, with its publisher and kinds in words.
pub async fn list(kernel: &Kernel, cap: &Capability) -> Result<String, String> {
    let set = issue(
        kernel,
        cap,
        Request::new(
            Verb::Source,
            Iri::parse(crate::space::SET_THREAD).expect("constant"),
        ),
    )
    .await?;
    let ids: Vec<&str> = set
        .lines()
        .filter_map(|l| l.strip_prefix("signer "))
        .collect();
    if ids.is_empty() {
        return Ok("This host trusts no signers.\n".into());
    }
    let mut out = String::new();
    for id in ids {
        let entry = issue(kernel, cap, Request::new(Verb::Source, signer(id)?)).await?;
        let table: toml::Table = toml::from_str(&entry)
            .map_err(|e| format!("The entry for {id} could not be read: {e}."))?;
        let publisher = table
            .get("publisher")
            .and_then(|p| p.as_str())
            .unwrap_or("");
        let kinds: Vec<&str> = table
            .get("kinds")
            .and_then(|k| k.as_array())
            .map(|a| a.iter().filter_map(|k| k.as_str()).collect())
            .unwrap_or_default();
        let replaces = table
            .get("replaces")
            .and_then(|r| r.as_str())
            .map(|r| format!(", replacing {r}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "{id}, speaks for {publisher}, trusted for {}{replaces}\n",
            words(&kinds)
        ));
    }
    Ok(out)
}

/// `a`, `a and b`, `a, b and c`.
fn words(items: &[&str]) -> String {
    match items {
        [] => "nothing".into(),
        [one] => one.to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn signer(id: &str) -> Result<Iri, String> {
    if !id::is_signer_id(id) {
        return Err(format!(
            "{} is not a signer id: it is sha256- and 64 lowercase hex digits.",
            crate::sentence::echo(id)
        ));
    }
    Iri::parse(format!("{SIGNER_PREFIX}{id}")).map_err(|e| e.to_string())
}

async fn write(kernel: &Kernel, cap: &Capability, id: &str, entry: &str) -> Result<(), String> {
    let request = Request::new(Verb::Sink, signer(id)?)
        .with_arg("content", ArgRef::Inline(entry.as_bytes().to_vec()));
    issue(kernel, cap, request).await.map(|_| ())
}

async fn issue(kernel: &Kernel, cap: &Capability, request: Request) -> Result<String, String> {
    match kernel.issue(request, cap).await {
        Ok(answer) => String::from_utf8(answer.bytes).map_err(|_| "The answer is not text.".into()),
        Err(e) => Err(message(e)),
    }
}

/// The sentence a refusal carries, without its class's prefix.
pub fn message(e: Error) -> String {
    match e {
        Error::Denied(d) => d.into_message(),
        Error::InvalidArgument { detail, .. } => detail,
        Error::NotFound(s) | Error::Conflict(s) | Error::Endpoint(s) => s,
        other => other.to_string(),
    }
}

/// One entry as the fields of a TOML table.
fn render(entry: &Entry, replaces: Option<&str>) -> String {
    let q = |s: &str| toml::Value::String(s.to_string()).to_string();
    let list = |items: &[String]| {
        format!(
            "[{}]",
            items.iter().map(|i| q(i)).collect::<Vec<_>>().join(", ")
        )
    };
    let kinds: Vec<String> = entry.kinds.iter().map(|k| k.word().to_string()).collect();
    let mut out = format!(
        "publisher = {}\nkinds = {}\nsources = {}\nceiling = {}\nkey = {}\n",
        q(&entry.publisher),
        list(&kinds),
        list(&entry.sources),
        list(&entry.ceiling),
        q(entry.key.trim())
    );
    if let Some(old) = replaces {
        out.push_str(&format!("replaces = {}\n", q(old)));
    }
    out
}
