# ikigai-trust

Whose signatures an [ikigai](https://github.com/ikigai-rs) host accepts, and for what.

Work reaches a host from outside in several forms: a WebAssembly bundle, a script, an arrangement
of screens, an application document. Each needs the same answer: does this host accept this
signer, for this kind of work, from this source? The trust set is one file where the host's
operator says so, and one check that every loader asks, so there is one list to keep and one
verification path to review.

What it is to serve:

- **the trust set**: `trust-set.toml` in the host's config home. Each entry holds a signer's key,
  the name it speaks for, the kinds of work and the sources it is trusted for, and the most its
  work may ever be allowed to do. That last part is empty until the operator fills it in;
- **a check** for each kind of work, `urn:iki:trust:check:kind:{kind}`, which answers yes, or
  refuses with one sentence that does not say which part failed. The detail goes to the host's log;
- **a signer's id**, computed from the key itself, so a key cannot name itself something else;
- **commands** to add, rotate, remove and list signers.

What a signature never does: publish anything, run anything, or give a permission. A signed bundle
runs only when an operator names it. A file that holds a program arrives as a draft, and a person
publishes it.

The design, with its decisions, is
[`docs/design/trust-set.md`](https://github.com/ikigai-rs/ikigai-runtime/blob/main/docs/design/trust-set.md)
in ikigai-runtime.

Status: built, not published. The crate serves every name below. The check asks
`urn:sign:verify` in the mode that always completes the signature math, which ikigai-sign's
open pull request 40 adds; until a release of ikigai-sign has that mode, every check on a host
is refused, never accepted.

## The names

| Name | What it is | Needs |
|---|---|---|
| `urn:iki:trust:signer` | The set's version, then one signer id per line | `urn:cap:trust:read` |
| `urn:iki:trust:signer:kind:{kind}` | The same, for one kind | `urn:cap:trust:read` |
| `urn:iki:trust:signer:id:{id}` | One entry as TOML. Sink adds it (or with `if-version` changes it); Delete removes it | read; `urn:cap:trust:write`; `urn:cap:trust:delete` |
| `urn:iki:trust:key:signer:{id}` | The signer's key as SPKI PEM | `urn:cap:trust:read` |
| `urn:iki:trust:decoy:algorithm:ed25519` | The decoy key, never trusted | `urn:cap:trust:read` |
| `urn:iki:trust:statement:digest:{digest}` | A stored statement, written once | nothing to read; `urn:cap:trust:statement:write` to write |
| `urn:iki:trust:check:kind:{kind}` | The check, for `bundle`, `script`, `arrangement` and `application` | nothing |

Every answer depends on the golden thread `urn:iki:trust:signer`, and on the store's own name.
A write through the names cuts the store's thread; a host that watches the file for hand edits
cuts either one.

## The file

```toml
# <config home>/trust-set.toml
format = 1

[[signer]]
id = "sha256-…"                           # optional; checked against the key
publisher = "urn:iki:publisher:name:acme"
kinds = ["bundle", "script"]
sources = ["git:https://github.com/acme/components", "dir:/srv/bundles"]
ceiling = []
key = """
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA…
-----END PUBLIC KEY-----
"""
```

The file is read whole or refused whole. A file that is missing, unreadable, over 1 MiB, of an
unknown `format`, with an unknown field, two entries with one id, an id that is not its key's,
a key that cannot be read, a source the design refuses, an operator capability in a `ceiling`,
or an `application` entry whose key is not Ed25519, accepts nothing new. The log names the file
and the first problem; a caller sees only the one not-accepted sentence. The last set that
parsed stays available to the host (`Trust::last_good`) for work it already loaded. A write
through the names never writes over a file that does not parse. A file written through the
names is rendered again, so comments written by hand are not kept.

## Mounting it

```rust,ignore
use std::sync::Arc;
use ikigai_core::{Capability, Iri, Kernel};

let (trust_space, trust) = ikigai_trust::space(ikigai_trust::Config {
    store: ikigai_trust::Store {
        set: Iri::parse("urn:host:file:trust-set.toml")?,      // a name the host binds
        decoy: Iri::parse("urn:host:file:trust-decoy.pem")?,
        statements: "urn:host:file:trust-statement:".into(),
        path: "<config home>/trust-set.toml".into(),
    },
    canonical: Arc::new(ikigai_trust::source::std_canonical),
    log: Arc::new(|line| eprintln!("{line}")),
});
// Mount trust_space, ikigai_sign::space() and the store's names in one kernel, then:
let kernel = kernel.with_grants(&Capability::root(), [("urn:iki:trust:check:", ["urn:cap:trust:read"])]);
```

The crate reaches nothing by itself. The store's names are the host's:

- `set`: Source answers the file's bytes, or `NotFound` when there is none. Sink replaces the
  whole file atomically with the inline argument `content`, and answers `Conflict` when the
  inline argument `if-version` is not `sha256-` and the hex SHA-256 of the bytes it holds.
- `decoy`: Source answers the decoy's public half. The host creates it once, on its first
  start, and discards the private half; this crate never holds a private key.
- `statements`: each statement under this prefix and its digest; Source and Sink as for `set`.

Core gives a grant only to an exact binding, so the check is bound once per kind, and the host
grants the prefix `urn:iki:trust:check:` `urn:cap:trust:read` and what its store needs to be
read. Every other name reaches the store under its caller's capability.

A `dir:` source is compared after canonicalization. `source::std_canonical` follows symbolic
links on a host with a file system; a wasm32 host supplies its own.

## The check

Arguments for `bundle`, `script` and `arrangement`: `name`, `statement`, `sig`, `source`,
`digest`, and `description` for a bundle or `form` for an arrangement. For `application`:
`name`, `signer`, `algorithm`, `value`, `in` and `source`. Any other argument is refused by
name before the trust set is read. An accepted check answers a JSON record: the kind, the
name, the digests, the signer id, the publisher, the declared ceiling and the signer's ceiling.

Before a signature verifies, every refusal that consults the trust set is one sentence:
"This host does not accept work signed by {id}." The check asks `urn:sign:verify` with
`mode=complete`, `format=json` and `decoy=urn:iki:trust:decoy:algorithm:`, and passes `key`
only for an id in the trust set, so a known and an unknown id cost one completed signature
verification each (Decision 8, option (c)). Only a verdict whose `outcome` is `valid` is
accepted; every other verdict and every error is the not-accepted sentence, with the cause in
the log. In the application check an entry not trusted for `application` is treated as absent.

What is not evened out: the decoy is served for Ed25519 only in format 1, so a graph that
names another algorithm resolves a decoy that is not there; and ikigai-sign's own residue
(key resolutions and parses, which its pull request lists).

## Commands

`command::trust_id`, `add`, `rotate`, `remove` and `list` are the host's `trust id`, `trust
add`, `trust rotate`, `trust remove` and `trust list`. Each but `trust id` reads and writes
through the names above, so the kernel checks the capability and records the change.
`trust id <key file>` needs no trust set. Their output is plain sentences, one item per line.

## License

MIT OR Apache-2.0.
