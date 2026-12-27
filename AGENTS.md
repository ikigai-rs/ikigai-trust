# Working in this repository

`ikigai-trust` is a scaffold today: the trust set, under `urn:iki:trust:`. These rules are for
every agent and every person working here. `CLAUDE.md` is a link to this file.

- **The design is decided.** Read
  [`docs/design/trust-set.md`](https://github.com/ikigai-rs/ikigai-runtime/blob/main/docs/design/trust-set.md)
  in ikigai-runtime before any change. Where the code and that document differ, say so in the pull
  request; never pick one silently.
- **Fail closed.** A missing, unreadable or malformed trust file accepts nothing new. Never accept
  part of a broken file.
- **A refusal does not say why.** The caller gets the design's one sentence. The log gets the
  reason. A new refusal, or a new difference in what a caller can observe or time, is a design
  change.
- **A signature never publishes, runs or grants anything.** A signer's ceiling can only narrow.
- **It depends on ikigai-core only and builds for wasm32.** Signatures are checked by asking
  `urn:sign:verify` through the kernel. No signature, key-format or digest code is written here:
  it comes from a shared home or a vetted crate.
- **It reaches nothing by itself.** A read or a write goes to a name the host binds, so the kernel
  records it.
- **Names are singular, the type first, every partition by a named key**:
  `urn:iki:trust:signer:id:{id}`, never a plural and never an unkeyed segment.
- **Each action declares the capabilities it enforces**, no more and no fewer.
- **Bound the size and the depth of what a caller sends before parsing it.**
- Never commit a private key, not even for a test: generate it in the test.
- **Read [ACCESSIBILITY.md](ACCESSIBILITY.md) before any change to output people read.** A change
  that adds such output adds it to that file.
- Security reports go through GitHub private vulnerability reporting, never a public issue.
- Every change lands through a pull request with green CI.
- Never invent testing, tool results or conformance evidence.
- Use American spelling in everything you write: code comments, docs, commit messages and pull
  requests.
