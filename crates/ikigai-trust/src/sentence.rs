//! Every sentence a caller or the log reads, in one place, so the tests pin each one
//! (the design's "Refusals and their sentences"). Plain words: no backticks or other Markdown,
//! and sender text is cleaned by [`echo`] before it is repeated.

use crate::set::Kind;

/// The most characters of sender text a sentence repeats.
pub const ECHO_CHARS: usize = 128;

/// Sender text, safe to repeat: every control and format character (Unicode Cc and Cf,
/// bidirectional overrides included) removed, and cut to [`ECHO_CHARS`] characters, the cut
/// marked with an ellipsis.
pub fn echo(text: &str) -> String {
    let clean: Vec<char> = text.chars().filter(|c| !is_cc_or_cf(*c)).collect();
    if clean.len() > ECHO_CHARS {
        let mut out: String = clean[..ECHO_CHARS - 1].iter().collect();
        out.push('…');
        out
    } else {
        clean.into_iter().collect()
    }
}

/// Unicode general category Cc or Cf. Cf has no test in std, so its ranges are listed
/// (Unicode 15.1).
fn is_cc_or_cf(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2
        | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
        | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

/// Steps 4 and 5, every outcome that is not a valid verdict, and an application check whose
/// algorithm is not ed25519: one sentence for all.
pub fn not_accepted(presented_id: &str) -> String {
    format!(
        "This host does not accept work signed by {}.",
        echo(presented_id)
    )
}

/// No signature.
pub fn missing_signature(name: &str) -> String {
    format!(
        "{} has no signature, so it cannot be accepted on a signature.",
        echo(name)
    )
}

/// The application check's `in` is not core's signed form.
pub fn not_application_form(name: &str) -> String {
    format!(
        "The signed bytes for {} are not an application document's signed form, so they cannot \
         be checked.",
        echo(name)
    )
}

/// A signature too large or not text.
pub fn sig_unusable(name: &str) -> String {
    format!(
        "The signature for {} is too large or is not text, so it cannot be checked.",
        echo(name)
    )
}

/// A malformed statement.
pub fn malformed_statement(name: &str, what: &str) -> String {
    format!(
        "The statement for {} is not a valid signed statement: {}.",
        echo(name),
        what
    )
}

/// A statement for another kind.
pub fn other_kind(name: &str, other: Kind, kind: Kind) -> String {
    format!(
        "{} was signed as {}, not as {}, so it cannot be accepted as {}.",
        echo(name),
        other.with_article(),
        kind.with_article(),
        kind.with_article()
    )
}

/// After verification: not trusted for this kind.
pub fn untrusted_kind(id: &str, name: &str) -> String {
    format!(
        "{} is not trusted here for this kind of work, so {} is refused.",
        echo(id),
        echo(name)
    )
}

/// After verification: not trusted for this source.
pub fn untrusted_source(id: &str, source: &str, name: &str) -> String {
    format!(
        "{} is not trusted here for work fetched from {}, so {} is refused.",
        echo(id),
        echo(source),
        echo(name)
    )
}

/// After verification: the publisher is not the signer's.
pub fn publisher_mismatch(name: &str, id: &str) -> String {
    format!(
        "{} names a publisher that {} does not speak for here, so it is refused.",
        echo(name),
        echo(id)
    )
}

/// The statement is for another name.
pub fn name_mismatch(requested: &str) -> String {
    let n = echo(requested);
    format!("The package for {n} is signed for another name, so it cannot be loaded as {n}.")
}

/// The content digest is not the signed one.
pub fn digest_mismatch(name: &str, source: &str, actual: &str, claimed: &str) -> String {
    format!(
        "{} from {} hashes to {}, not the {} its statement signs.",
        echo(name),
        echo(source),
        echo(actual),
        echo(claimed)
    )
}

/// A name that fails its kind's grammar.
pub fn bad_name(name: &str, kind: Kind) -> String {
    format!(
        "{} is not a valid name for {}.",
        echo(name),
        kind.with_article()
    )
}

/// An arrangement signed as one form and served as another.
pub fn form_mismatch(name: &str) -> String {
    format!(
        "{} was signed as one written form and served as another, so it cannot be loaded.",
        echo(name)
    )
}

/// A bundle description that is not the signed one.
pub fn description_mismatch(name: &str, actual: &str, claimed: &str) -> String {
    format!(
        "The description for {} hashes to {}, not the {} its statement signs.",
        echo(name),
        echo(actual),
        echo(claimed)
    )
}

/// A source that is never accepted.
pub fn bad_source(name: &str) -> String {
    format!(
        "{} was fetched from a source this host never accepts: only https without a user name \
         or password.",
        echo(name)
    )
}

/// A write that lost a race.
pub fn write_conflict() -> String {
    "The trust set changed while this change was being made. Read it again and retry.".into()
}

/// Adding a signer already present.
pub fn already_present(id: &str) -> String {
    format!(
        "{} is already in the trust set. To change it, write it again with its current version.",
        echo(id)
    )
}

/// An entry whose id is not its key's.
pub fn id_mismatch(stated: &str, computed: &str) -> String {
    format!(
        "The id {} does not match its key, whose id is {}.",
        echo(stated),
        echo(computed)
    )
}

/// A signer that is not present.
pub fn not_present(id: &str) -> String {
    format!("{} is not in this host's trust set.", echo(id))
}

/// Settles review finding 2: a Sink that adds or changes an entry trusted for application
/// documents with a key that is not Ed25519, the entry a file is refused whole for.
pub fn application_key_not_ed25519(id: &str, algorithm: &str) -> String {
    format!(
        "{} cannot be trusted for application documents, which are signed only with Ed25519, \
         and its key is {}.",
        echo(id),
        echo(algorithm)
    )
}

/// An application check whose `value` is not the padded standard base64 of 64 bytes.
pub fn value_not_ed25519(name: &str) -> String {
    format!(
        "The signature value for {} is not the base64 text of an Ed25519 signature, so it \
         cannot be checked.",
        echo(name)
    )
}

/// A Sink whose entry is not a valid entry, naming the field.
pub fn bad_entry(field: &str, what: &str) -> String {
    format!(
        "The signer entry is not valid in its {} field: {}.",
        field,
        what.trim_end_matches('.')
    )
}

/// A change refused because the file on disk does not parse: never written over.
pub fn file_broken() -> String {
    "The trust set file does not parse, so it cannot be changed through this name. Fix the file, \
     then retry."
        .into()
}

/// The log line when there is no trust set.
pub fn log_no_trust_set(path: &str) -> String {
    format!(
        "This host trusts no signers, so it accepts nothing on a signature alone. There is no \
         trust set at {path}. Add a signer to accept signed work."
    )
}

/// The log line when the trust set does not parse.
pub fn log_broken(path: &str, why: &str) -> String {
    format!(
        "The trust set at {path} is refused whole, so no new work is accepted on a signature: \
         {why}."
    )
}

/// A change refused because the store answered an error other than `NotFound`: the file
/// may be fine, so this is not the sentence for a file that does not parse.
pub fn file_unreadable() -> String {
    "The trust set file could not be read, so it cannot be changed through this name. The \
     host's log says why."
        .into()
}

/// A write refused because the file it would write would not be read back, such as one
/// signer too many: never written, so the set in force is kept.
pub fn would_not_parse(why: &str) -> String {
    format!(
        "This change was not written, because the trust set would then be refused whole: {}.",
        echo(why.trim_end_matches('.'))
    )
}

/// The log line when the store cannot be read for a change.
pub fn log_unreadable(path: &str, why: &str) -> String {
    format!(
        "The trust set at {path} could not be read, so it was not changed: {}.",
        echo(why.trim_end_matches('.'))
    )
}

/// The log line for a `dir:` entry whose directory does not exist: it matches nothing.
pub fn log_missing_dir(id: &str, path: &str) -> String {
    format!(
        "The trust set's source dir:{} for {} does not exist, so it matches nothing.",
        echo(path),
        echo(id)
    )
}
