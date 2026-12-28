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
  key that is not Ed25519 for `application` is refused with its own sentence. The check needs
  the complete-work mode of `urn:sign:verify`, which ikigai-sign has not released yet.

- The repository: a workspace with one empty crate, CI, the agent rules and the accessibility
  statement. No name under `urn:iki:trust:` is served yet.
