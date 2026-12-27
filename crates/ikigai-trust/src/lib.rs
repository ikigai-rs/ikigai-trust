//! The trust set: whose signatures a host accepts, and for what, under `urn:iki:trust:`.
//!
//! A scaffold. This crate will read one file, `trust-set.toml` in the host's config home, and
//! answer one question for every loader: does this host accept this signer for this kind of work
//! from this source? The kinds are bundles, scripts, data-only UI arrangements and application
//! documents. It asks `urn:sign:verify` through the kernel, so it links no signature library, and
//! it depends on ikigai-core only. The design is ikigai-runtime's `docs/design/trust-set.md`.
#![forbid(unsafe_code)]
