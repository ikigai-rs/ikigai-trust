# Accessibility

How this repository approaches accessibility: what it emits that people read, the standard we
aim at, the evidence that exists today and what it does not cover, the barriers we know about,
and how to report one. It is a working agreement for contributors, maintainers and coding agents.
It is not a conformance claim, an Accessibility Conformance Report or a VPAT, and it is not legal
advice.

Adapted from the [ACCESSIBILITY.md template](https://github.com/mgifford/ACCESSIBILITY.md)
(MIT).

## Project information

| Field | Value |
|---|---|
| Project | ikigai-trust: a Rust library that says whose signatures a host accepts, under urn:iki:trust: |
| Published at | not published |
| Owner | the maintainers of this repository |
| Report a barrier | [a GitHub issue](https://github.com/ikigai-rs/ikigai-trust/issues/new) |
| Private channel | [private vulnerability reporting](https://github.com/ikigai-rs/ikigai-trust/security/advisories/new), for anything security-sensitive |
| Target | WCAG 2.2 Level AA, for any page or terminal that presents this output |
| Status | Evaluation in progress. No conformance claim. |
| Last reviewed | 2026-12-29 |
| Next review | when a sentence, a face or a command's output changes |

## Commitment

People will read what this crate emits in a terminal, on a host's page, or read aloud by a
screen reader, and an agent will read it as data. An answer that carries its meaning only in
layout, color or a symbol keeps a listener out of what it says. So every sentence this crate
emits will be plain words, the tests will pin those sentences exactly, and this file will say
what has not been tested.

## Scope

### In scope

Everything below is in `crates/ikigai-trust/src/sentence.rs` unless named otherwise, and is
pinned by the tests in `crates/ikigai-trust/tests/design.rs`.

- **The refusal sentences**, one per condition in the design's refusal table, the one for an
  application's signature value that is not the base64 text of 64 bytes included
  (`value_not_ed25519`, test `an_application_value_must_be_the_base64_of_64_bytes` in
  `tests/round3.rs`), plus three this crate adds: a change refused because the
  file does not parse; a change refused because the file could not be read
  (`file_unreadable`, test `a_store_error_is_not_called_a_parse_error` in `tests/round2.rs`);
  and a change not written because the file would then be refused whole (`would_not_parse`,
  tests `an_add_past_the_signer_bound_is_not_written` and
  `an_add_past_the_size_bound_is_not_written`). Test:
  `refusal_sentences_name_the_refused_input_and_carry_no_markdown`, and each numbered design
  test compares the whole sentence.
- **The log lines** that give an operator the reason: no trust set at a path, a file refused
  whole and why, a file that could not be read, an unknown signer, a verdict that was not
  valid, and a `dir:` entry whose directory does not exist. Tests 1, 2, 7 and 17, and in
  `tests/round2.rs` `an_entry_whose_directory_does_not_exist_is_logged`. Every log line that
  repeats a sender's or a store's text passes it through the same cleaning as a sentence, so
  it stays one line (`a_verdict_text_is_logged_on_one_bounded_line`).
- **The answer to a Sink of `urn:iki:trust:signer`**: one sentence, "The trust set will be read
  again."
- **Text faces**: `urn:iki:trust:signer` and `…:signer:kind:{kind}` answer `version` and one
  `signer {id}` per line; one signer is its TOML table; a key is PEM. The check answers JSON.
- **Command output** (`src/command.rs`): `trust id` prints the id alone; `add`, `rotate` and
  `remove` print one sentence; `list` prints one signer per line, its kinds joined in words
  ("bundle and script"). Tests `rotation_accepts_both_keys_until_the_old_is_removed`,
  `trust_id_prints_the_id_from_the_key_alone`.
- **Each endpoint's description** (`src/space.rs`), which a client shows as help.
- Sender text in a sentence (a name, a source, an id) has control and format characters
  removed, bidirectional overrides included, and is cut at 128 characters with an ellipsis.

### Not currently in scope

Any page. A host that shows its trust set on a page owns that page's accessibility. The name an
operator gives a signer is shown as written.

## The rules that output follows

When output arrives, it follows the rules ikigai's other libraries follow: one sentence per
refusal that names what was wrong and what to do; no meaning carried by color, symbols or
alignment alone; a list is one name per line, so it reads the same aloud as on a screen; no
terminal control characters from untrusted input; American English.

## Conformance status

No conformance claim. The sentences are pinned by tests; no person has read them with
assistive technology.

## Evidence

| Check | Result | Evidence |
|---|---|---|
| Refusal sentences pinned by tests | Pass | `tests/design.rs`: every numbered test compares the whole sentence; `refusal_sentences_name_the_refused_input_and_carry_no_markdown` checks each names its input, has no backtick and ends with a period |
| No meaning in color, symbols or alignment | Pass | the sentences and faces are plain text with no color or terminal control; `list` joins kinds in words. Checked by reading `src/sentence.rs` and `src/command.rs` |
| Sender text cannot inject control or bidirectional characters | Pass | `sentence::echo`, pinned in `refusal_sentences_name_the_refused_input_and_carry_no_markdown`; in the log, `a_verdict_text_is_logged_on_one_bounded_line` and `a_store_error_is_not_called_a_parse_error` |
| Text faces read by a screen reader | Blocked | no screen-reader session has been run |
| Command output in a real terminal | Blocked | the commands are functions; no host binary prints them yet |

## Known limitations

- A signer id is 71 characters of hex. Read aloud it is long, and a list of signers repeats
  it once per line. The publisher name beside it is the part a person recognizes.
- The check's accepted answer is JSON, for programs; a host that shows it to a person
  renders it.

## Contributor requirements

A pull request that adds output people read lists it under "In scope" above, pins it in a test,
and fills the pull request's `## Accessibility` section with a result for every check: Pass, Fail
or Blocked, with its evidence.

## Reporting a barrier

[Open an issue](https://github.com/ikigai-rs/ikigai-trust/issues/new) and put "accessibility"
in its title. Useful details: what you were trying to do, what happened and what you expected,
whether you found a way around it, and your tools and any assistive technology, if you are
comfortable sharing them. You never need to disclose a disability.

Anything security-sensitive, or anything you would rather not post publicly, goes through
[private vulnerability reporting](https://github.com/ikigai-rs/ikigai-trust/security/advisories/new).
If neither route works for you, say so in whichever you can reach and we will find another.

## Ownership and review

The maintainers of this repository own this file and review it whenever the crate first emits
output people read.

### Change history

- 2026-12-27: first version, for the scaffold.
- 2026-12-27: the trust set's sentences, faces, commands and descriptions are in scope.
- 2026-12-29: two refusal sentences, two log lines and the answer to a Sink of
  `urn:iki:trust:signer` added; log lines cleaned as sentences are.

## References

- [WCAG 2.2](https://www.w3.org/TR/WCAG22/)
- [ikigai-cli's ACCESSIBILITY.md](https://github.com/ikigai-rs/ikigai-cli/blob/main/ACCESSIBILITY.md), the model this file follows
