//! ledger #5317, third round: one test, or more, for each numbered finding. Each names its
//! number. The PR says which fail on a524a1a, the head the round reviewed, and, for the two
//! rules of number 3 that the code already kept, which change to the code makes them fail.

mod support;

use ikigai_core::{Capability, Error, Iri, Request, Verb};
use ikigai_trust::sentence as say;
use ikigai_trust::space::{CAP_WRITE, SET_THREAD};
use support::*;

const SRC: &str = "url:https://example.org/scripts";
const FETCHED: &str = "url:https://example.org/scripts/report";

fn denied(e: &Error) -> String {
    match e {
        Error::Denied(d) => d.message().to_string(),
        other => panic!("expected Denied, got {other:?}"),
    }
}

fn check_script(rig: &Rig, st: &str, sig: &str, source: &str) -> Result<serde_json::Value, Error> {
    rig.check(
        "script",
        &[
            ("name", b"report"),
            ("statement", st.as_bytes()),
            ("sig", sig.as_bytes()),
            ("source", source.as_bytes()),
            ("digest", script_digest().as_bytes()),
        ],
    )
}

fn script_statement(signer: &str) -> String {
    statement("script", "report", "acme", signer, &script_digest())
}

fn store_reads(rig: &Rig) -> u32 {
    *rig.host.store_reads.lock().unwrap()
}

/// A signed statement for a key that is not in the set.
fn stranger() -> (String, String) {
    let k = key();
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    (st, sig)
}

// ---------------------------------------------------------------------------------------
// Number 1 (the second round's number 3): one store read per cut, and no cache growth.
// ---------------------------------------------------------------------------------------

#[test]
fn after_a_warm_decoy_a_known_and_an_unknown_id_cost_the_same_store_reads() {
    let rig = Rig::new();
    let keys: Vec<_> = (0..50).map(|_| key()).collect();
    let entries: Vec<String> = keys
        .iter()
        .map(|k| entry(&pem(k), "acme", &["script"], &[SRC]))
        .collect();
    let known = &keys[7];
    let known_st = script_statement(&id(known));
    let known_sig = sign(known, known_st.as_bytes());
    let (first_st, first_sig) = stranger();
    let (other_st, other_sig) = stranger();

    rig.write_file(&file(&entries));
    // One unknown id first: it warms the decoy, which every unknown id shares.
    let _ = check_script(&rig, &first_st, &first_sig, FETCHED).unwrap_err();
    let mut costs = Vec::new();
    for (st, sig) in [(&known_st, &known_sig), (&other_st, &other_sig)] {
        let (parses, reads) = (rig.trust.parses(), store_reads(&rig));
        let _ = check_script(&rig, st, sig, FETCHED);
        costs.push((rig.trust.parses() - parses, store_reads(&rig) - reads));
    }
    assert_eq!(costs[0], costs[1], "known, unknown: (parses, store reads)");
    assert_eq!(costs[0], (0, 0), "the store is read once per cut");
}

#[test]
fn refused_checks_do_not_fill_the_cache() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    let (st, sig) = stranger();
    let _ = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
    let before = rig.kernel.cache_len();
    for _ in 0..200 {
        let e = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
        assert!(matches!(e, Error::Denied(_)), "{e:?}");
    }
    let added = rig.kernel.cache_len() - before;
    assert!(added <= 1, "200 refused checks added {added} cache entries");
}

#[test]
fn a_hand_edit_is_seen_through_the_cached_view() {
    // The view is cached: a cut of the set's thread alone must still reach the store.
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    check_script(&rig, &st, &sig, FETCHED).expect("accepted");
    *rig.host.file.lock().unwrap() = Some(b"format = 1\n[[signer]]\n".to_vec());
    rig.kernel.cut(SET_THREAD);
    let e = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
    assert_eq!(denied(&e), say::not_accepted(&id(&k)));
}

// ---------------------------------------------------------------------------------------
// Number 3: the two rules that make the check fail closed.
// ---------------------------------------------------------------------------------------

#[test]
fn a_verify_error_for_a_known_signer_is_refused() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    *rig.host.verify_error.lock().unwrap() = Some(Error::Endpoint(
        "the key cannot be parsed\nThe trust set at / is refused whole".into(),
    ));
    let before = rig.log().len();
    let e = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
    assert_eq!(denied(&e), say::not_accepted(&id(&k)));
    // The error's text reaches the log on one line.
    let new = rig.log()[before..].to_vec();
    assert!(
        new.iter().any(|l| l.contains("the key cannot be parsed")),
        "{new:?}"
    );
    for line in new {
        assert!(!line.contains('\n'), "{line:?}");
    }
}

#[test]
fn a_verdict_that_is_not_valid_is_refused() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    check_script(&rig, &st, &sig, FETCHED).expect("a valid verdict is accepted");
    for body in [
        r#"{"text":"valid: signed by the key"}"#,
        r#"{"outcome":"maybe","text":"valid"}"#,
        r#"{"outcome":"Valid","text":"valid"}"#,
        r#"{"outcome":"valid ","text":"valid"}"#,
        r#"{"outcome":true,"text":"valid"}"#,
        r#"{"outcome":1}"#,
        r#"{"outcome":["valid"]}"#,
        r#"{"outcome":{"valid":true}}"#,
        r#"{"outcome":null}"#,
        r#""valid""#,
        "valid",
        "",
    ] {
        *rig.host.verify_body.lock().unwrap() = Some(body.as_bytes().to_vec());
        // A new file version, so no earlier answer is reused.
        rig.write_file(&format!(
            "# {body:?}\n{}",
            file(&[entry(&pem(&k), "acme", &["script"], &[SRC])])
        ));
        let e = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
        assert_eq!(denied(&e), say::not_accepted(&id(&k)), "{body}");
    }
}

#[test]
fn a_notice_on_the_set_without_read_is_denied() {
    let rig = Rig::new();
    let cap = Capability::scoped([CAP_WRITE]);
    let request = Request::new(Verb::Sink, Iri::parse(SET_THREAD).unwrap());
    let e = futures::executor::block_on(rig.kernel.issue(request, &cap)).unwrap_err();
    assert!(matches!(e, Error::Denied(_)), "{e:?}");
}

// ---------------------------------------------------------------------------------------
// Number 4: a file put back with the same bytes is the good set again.
// ---------------------------------------------------------------------------------------

#[test]
fn last_good_is_set_when_the_same_bytes_come_back() {
    let rig = Rig::new();
    let k = key();
    let text = file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]);
    rig.write_file(&text);
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    check_script(&rig, &st, &sig, FETCHED).unwrap();
    *rig.host.file.lock().unwrap() = None;
    rig.kernel.cut(SET);
    let _ = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
    assert_eq!(rig.trust.last_good().unwrap().signers.len(), 0);
    rig.write_file(&text);
    check_script(&rig, &st, &sig, FETCHED).expect("accepted again");
    assert_eq!(
        rig.trust.last_good().unwrap().signers.len(),
        1,
        "the check accepts the signer, so the last good set holds it"
    );
}

// ---------------------------------------------------------------------------------------
// Number 2: the design as changed on 2026-12-27.
// ---------------------------------------------------------------------------------------

/// The design's own example entry, with a key generated here.
fn design_example(key_pem: &str) -> String {
    format!(
        "format = 1\n\n[[signer]]\npublisher = \"urn:iki:principal:name:acme\"\nkinds = \
         [\"bundle\", \"script\"]\nsources = [\"url:https://example.org/scripts\"]\nceiling = \
         []\nkey = \"\"\"\n{key_pem}\"\"\"\n"
    )
}

#[test]
fn a_publisher_is_a_principal_name() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&design_example(&pem(&k)));
    let st = script_statement(&id(&k));
    assert!(st.contains("publisher urn:iki:principal:name:acme\n"));
    let sig = sign(&k, st.as_bytes());
    let record = check_script(&rig, &st, &sig, FETCHED).expect("the design's example loads");
    assert_eq!(record["publisher"], "urn:iki:principal:name:acme");
    // The older spelling is not accepted beside it, in the file or in the statement.
    rig.write_file(
        &design_example(&pem(&k)).replace("urn:iki:principal:name:", "urn:iki:publisher:name:"),
    );
    let e = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
    assert_eq!(denied(&e), say::not_accepted(&id(&k)));
    rig.write_file(&design_example(&pem(&k)));
    let old = st.replace("urn:iki:principal:name:", "urn:iki:publisher:name:");
    let sig = sign(&k, old.as_bytes());
    let e = check_script(&rig, &old, &sig, FETCHED).unwrap_err();
    assert!(
        matches!(e, Error::InvalidArgument { ref name, .. } if name == "statement"),
        "{e:?}"
    );
}

#[test]
fn an_application_value_must_be_the_base64_of_64_bytes() {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["application"], &[SRC])]));
    let name = "notes";
    let signed = format!("ikigai-application-v1\n{name}\nb3:{}", "c".repeat(64));
    let b64 = base64::engine::general_purpose::STANDARD;
    let good = b64.encode(k.sign(signed.as_bytes()).to_bytes());
    assert_eq!(good.len(), 88);
    let check = |value: &[u8]| {
        rig.check(
            "application",
            &[
                ("name", name.as_bytes()),
                ("signer", id(&k).as_bytes()),
                ("algorithm", b"ed25519"),
                ("value", value),
                ("in", signed.as_bytes()),
                ("source", FETCHED.as_bytes()),
            ],
        )
    };
    check(good.as_bytes()).expect("the padded base64 of 64 bytes");
    let mut last_bits = good.clone().into_bytes();
    // The 86th character with a low bit set: not the canonical encoding of 64 bytes.
    last_bits[85] = if last_bits[85] == b'B' { b'C' } else { b'B' };
    let bad: Vec<Vec<u8>> = vec![
        good.trim_end_matches('=').as_bytes().to_vec(),
        format!("{good}=").into_bytes(),
        good[..84].to_string().into_bytes(),
        b64.encode([7u8; 63]).into_bytes(),
        b64.encode([7u8; 65]).into_bytes(),
        // The URL-safe alphabet, on bytes whose text always holds its two own characters: a
        // random signature may hold neither `+` nor `/`, and would then stay valid.
        base64::engine::general_purpose::URL_SAFE
            .encode([0xfbu8; 64])
            .into_bytes(),
        format!("{}\" .\n<x> <y> \"z", &good[..80]).into_bytes(),
        format!(" {}", &good[1..]).into_bytes(),
        last_bits,
        vec![0xff; 88],
        "A".repeat(4096).into_bytes(),
    ];
    for value in bad {
        let reads = store_reads(&rig);
        let verifies = rig.verifies().len();
        let e = check(&value).unwrap_err();
        assert_eq!(
            e,
            Error::InvalidArgument {
                name: "value".into(),
                detail: say::value_not_ed25519(name),
            },
            "{:?}",
            String::from_utf8_lossy(&value)
        );
        assert_eq!(store_reads(&rig), reads, "the trust set is not read");
        assert_eq!(rig.verifies().len(), verifies, "nothing is verified");
    }
}

// ---------------------------------------------------------------------------------------
// Number 5: small ones.
// ---------------------------------------------------------------------------------------

#[test]
fn a_dot_git_segment_is_not_the_repository() {
    use ikigai_trust::source::{self, Side};
    let entry = source::parse("git:https://h.example/a", Side::Entry).unwrap();
    let canonical = |p: &str| Some(p.to_string());
    for (checked, expected) in [
        ("git:https://h.example/a.git", true),
        ("git:https://h.example/a", true),
        ("git:https://h.example/a/.git", false),
    ] {
        let matched = source::parse(checked, Side::Checked)
            .map(|c| source::matches(&entry, &c, &canonical))
            .unwrap_or(false);
        assert_eq!(matched, expected, "{checked}");
    }
}

#[test]
fn a_scope_ending_in_a_colon_is_stripped_from_the_record() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    let st = script_statement(&id(&k)) + "ceiling urn:cap:a:\nceiling urn:cap:b\n";
    let sig = sign(&k, st.as_bytes());
    let record = match check_script(&rig, &st, &sig, FETCHED) {
        Ok(record) => record,
        // A statement grammar that refuses such a line is as good: it never reaches a record.
        Err(Error::InvalidArgument { name, .. }) if name == "statement" => return,
        Err(e) => panic!("{e:?}"),
    };
    let ceiling = record["ceiling"].to_string();
    assert!(!ceiling.contains("urn:cap:a:"), "{ceiling}");
}

#[test]
fn a_stated_id_is_cleaned_before_it_is_logged() {
    let rig = Rig::new();
    let k = key();
    let text = file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]).replace(
        "[[signer]]\n",
        "[[signer]]\nid = \"sha256-x\\nforged line\"\n",
    );
    rig.write_file(&text);
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    let _ = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
    assert!(
        rig.log().iter().any(|l| l.contains("does not match")),
        "{:?}",
        rig.log()
    );
    for line in rig.log() {
        assert!(!line.contains('\n'), "{line:?}");
    }
}

#[test]
fn a_signer_is_written_from_content() {
    let rig = Rig::new();
    let k = key();
    let text = entry(&pem(&k), "acme", &["script"], &[SRC]).replace("[[signer]]\n", "");
    let at = Iri::parse(format!("urn:iki:trust:signer:id:{}", id(&k))).unwrap();
    rig.issue(Request::new(Verb::Sink, at.clone()).with_arg(
        "content",
        ikigai_core::ArgRef::Inline(text.clone().into_bytes()),
    ))
    .expect("content");
    let e = rig
        .issue(
            Request::new(Verb::Sink, at)
                .with_arg("entry", ikigai_core::ArgRef::Inline(text.into_bytes())),
        )
        .unwrap_err();
    assert!(
        matches!(e, Error::InvalidArgument { ref name, .. } if name == "entry"),
        "{e:?}"
    );
}
