# Changelog

Every change a host using this crate would notice goes here, newest first, under the release that
carries it.

## Unreleased

- The trust set, as `docs/design/trust-set.md` in ikigai-runtime says (follow-on items 1 to
  4): `trust-set.toml` read whole or refused whole, each signer's id computed from its key,
  the names under `urn:iki:trust:` with their capabilities, the check for bundles, scripts,
  arrangements and application documents with the design's refusal sentences, and the `trust`
  commands. Two review findings are settled: the application check treats an entry not
  trusted for `application` as absent, so it gets the decoy; and a Sink that would trust a
  key that is not Ed25519 for `application` is refused with its own sentence. The check uses
  the complete-work mode of `urn:sign:verify` in ikigai-sign 0.7.2, and serves a decoy for each
  of its four algorithms. A host's store is read with a changing `read` argument, the decoy is
  a name prefix with the algorithm appended, a write through the names also cuts
  `urn:iki:trust:signer` (by a Sink on that name, which writes nothing), and Sink and Delete of
  a signer need `urn:cap:trust:read` as well. A missing file is the empty set for
  `Trust::last_good`; a write that would leave a file the next read refuses is not written; a
  ceiling that covers an operator capability through `*`, or ends with `:`, is refused; an
  Ed25519 key of small order or in a non-canonical encoding is refused; a host that maps to
  `/`, `?`, `#`, `:` or `@` under IDNA, an IPv6 host with text after `]`, a `git:` URL with a
  query and a `url:` entry that normalizes to a trailing `/` are refused; a `dir:` answer is
  not cached.

- The repository: a workspace with one empty crate, CI, the agent rules and the accessibility
  statement. No name under `urn:iki:trust:` is served yet.

- Third round (ledger #5317): the store is read once per cut through `urn:iki:trust:signer`; publishers are `urn:iki:principal:name:`; an application `value` must be the padded base64 of 64 bytes; the signer Sink takes `content`.
