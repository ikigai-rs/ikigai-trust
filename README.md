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

Status: scaffold. Nothing is built and nothing is published.

## License

MIT OR Apache-2.0.
