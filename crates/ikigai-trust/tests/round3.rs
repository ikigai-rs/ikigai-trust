//! Ledger #5317, third round: one test, or more, for each numbered finding. Each names its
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
fn a_hand_edit_is_still_read_once_after_a_cut_of_the_thread() {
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
    assert!(rig.kernel.cache_len() <= before + 1);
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
