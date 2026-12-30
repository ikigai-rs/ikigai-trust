//! The trust set: whose signatures a host accepts, and for what, under `urn:iki:trust:`.
//!
//! One file, `trust-set.toml` in the host's config home, says which signers the host trusts,
//! for which kinds of work and from which sources. One check, `urn:iki:trust:check:kind:{kind}`,
//! answers every loader: bundles, scripts and data-only arrangements through a signed
//! statement, and application documents through core's signature. It verifies by asking
//! `urn:sign:verify` through the kernel, so it links no signature library, and it depends on
//! ikigai-core only among ikigai's crates. The design is ikigai-runtime's
//! `docs/design/trust-set.md`.
//!
//! - [`id`]: a signer's id, computed from its key.
//! - [`source`]: how a source is normalized and matched.
//! - [`set`]: the file, read whole or refused whole.
//! - [`statement`]: the signed statement's grammar.
//! - [`mod@space`]: the names, the check and their capabilities.
//! - [`command`]: the host's `trust` commands, which write through the names.
//! - [`sentence`]: every sentence a caller or the log reads.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod command;
pub mod id;
pub mod sentence;
pub mod set;
pub mod source;
pub mod space;
pub mod statement;

pub use set::{Kind, Signer, TrustSet};
pub use space::{space, Config, Store, Trust};
