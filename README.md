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
`urn:sign:verify` in the mode that always completes the signature math, which ikigai-sign
0.7.2 has; the tests run the check against that release for all four algorithms.

## The names

| Name | What it is | Needs |
|---|---|---|
| `urn:iki:trust:signer` | The set's version, then one signer id per line. A Sink with no argument says the file changed: it writes nothing, and the kernel cuts the thread | `urn:cap:trust:read` |
| `urn:iki:trust:signer:kind:{kind}` | The same, for one kind | `urn:cap:trust:read` |
| `urn:iki:trust:signer:id:{id}` | One entry as TOML. Sink adds it (or with `if-version` changes it); Delete removes it | read; write and read; delete and read |
| `urn:iki:trust:key:signer:{id}` | The signer's key as SPKI PEM | `urn:cap:trust:read` |
| `urn:iki:trust:decoy:algorithm:{algorithm}` | The decoy key for `ed25519`, `es256`, `ml-dsa-65` or `ed25519+ml-dsa-65`, never trusted | `urn:cap:trust:read` |
| `urn:iki:trust:statement:digest:{digest}` | A stored statement, written once | nothing to read; `urn:cap:trust:statement:write` to write |
| `urn:iki:trust:check:kind:{kind}` | The check, for `bundle`, `script`, `arrangement` and `application` | nothing |

Every answer depends on the golden thread `urn:iki:trust:signer`, and on the store's own name.
Every write through the names cuts both: the store's when the kernel dispatches the store's
Sink, and `urn:iki:trust:signer` because the write then sends a Sink to that name.

**A host must watch the file.** An edit made by hand is not seen until something cuts
`urn:iki:trust:signer` (or sends it a Sink), so a signer removed by hand stays accepted until
then. That one cut is enough even when the store's answers are cacheable, because each read of
the store carries a new `read` argument, so the kernel never answers it from its cache. A file
that loads is read from the store once per cut, through `urn:iki:trust:signer`, and parsed once
per version (its digest). The decoys hang from the same thread as the keys, so after a change a
known id's key and an unknown id's decoy are both read afresh.

## The file

```toml
# <config home>/trust-set.toml
format = 1

[[signer]]
id = "sha256-…"                           # optional; checked against the key
publisher = "urn:iki:principal:name:acme"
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
parsed stays available to the host (`Trust::last_good`) for work it already loaded; a file
that is missing is the empty set, so after the file is deleted that is the empty set. A write
through the names never writes over a file that does not parse, and never writes a file that
would not parse: an add that would make 1,025 signers or more than 1 MiB is refused and the
file is left as it was. A file written through the names is rendered again, so comments written
by hand are not kept.

A ceiling scope is refused when it is, is under, or covers one of the operator's capabilities
(`urn:cap:trust:write`, `urn:cap:trust:delete`, `urn:cap:bundle:install`), plainly or through
a trailing `*`, which ikigai-script reads as a prefix: so `urn:cap:trust:*`, `urn:cap:*` and
`urn:cap:trust:w*` are refused. A scope ending in `:` is refused. The check's record strips the
same scopes from a statement's declared ceiling.

An Ed25519 key of small order, or one not in its canonical encoding, is refused, so one key has
one id.

## Mounting it

```rust,ignore
use std::sync::Arc;
use ikigai_core::{Capability, Iri, Kernel};

let (trust_space, trust) = ikigai_trust::space(ikigai_trust::Config {
    store: ikigai_trust::Store {
        set: Iri::parse("urn:host:file:trust-set.toml")?,      // a name the host binds
        decoy: "urn:host:file:trust-decoy:".into(),             // + the algorithm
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

- `set`: Source answers the file's bytes, or `NotFound` when there is none. It is read with an
  inline argument `read` whose value changes on every read, so the kernel never answers it
  from its cache; the store ignores it. Sink replaces the whole file atomically with the
  inline argument `content`, and answers `Conflict` when the inline argument `if-version` is
  not `sha256-` and the hex SHA-256 of the bytes it holds. Its Source should need
  `urn:cap:trust:read`, and its Sink `urn:cap:trust:write` or `urn:cap:trust:delete`.
- `decoy`: a prefix; Source of the prefix followed by `ed25519`, `es256`, `ml-dsa-65` or
  `ed25519+ml-dsa-65` answers that algorithm's decoy public key as SPKI PEM (the hybrid's is
  its two `PUBLIC KEY` blocks). The host creates each once, on its first start, and discards
  the private half; this crate never holds a private key.
- `statements`: each statement under this prefix and its digest; Source and Sink as for `set`.

Core gives a grant only to an exact binding, so the check is bound once per kind, and the host
grants the prefix `urn:iki:trust:check:` `urn:cap:trust:read` and what its store needs to be
read. Every other name reaches the store under its caller's capability.

A `dir:` source is compared after canonicalization, on every check: an answer for a `dir:`
source is not cached, so a link retargeted outside the entry is refused on the next check.
`source::std_canonical` follows symbolic links on a host with a file system; a wasm32 host
supplies its own. An entry whose directory does not exist matches nothing, and the log says so.
A source holds no space or control character, so a `dir:` path with a space is refused, in an
entry and on a check.

A `url:` or `git:` host goes through IDNA with the URL Standard's deny list, so a character
that maps to `/`, `?`, `#`, `:` or `@` (such as U+FF0F) is refused, not mapped. An IPv6 host is
parsed as an address, and only a port may follow its `]`. A `git:` repository URL with a query
is refused, in an entry and on a check.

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

A decoy is served for each of the four algorithms ikigai-sign verifies (Decision 8 (c)). With
ikigai-sign 0.7.2 a missing decoy would no longer skip a verification, because ikigai-sign then
verifies against its built-in stand-in key; what a missing decoy still cost was that fallback,
about 30 µs for ML-DSA-65 and 24 µs for the hybrid as the review measured it, and serving one
per algorithm removes nearly all of it. What is not evened out is ikigai-sign's own residue:
key resolutions and parses, which its README lists under "What the mode does not even out".
Every line the check logs passes through the same cleaning as a sentence: control and format
characters removed and cut at 128 characters, so a sender cannot write a second log line.

## Commands

`command::trust_id`, `add`, `rotate`, `remove` and `list` are the host's `trust id`, `trust
add`, `trust rotate`, `trust remove` and `trust list`. Each but `trust id` reads and writes
through the names above, so the kernel checks the capability and records the change.
`trust id <key file>` needs no trust set. Their output is plain sentences, one item per line.

## License

MIT OR Apache-2.0.
