//! ledger #5317, second round: one test, or more, for each numbered finding. Each names its
//! number. Every one of these fails on 678d574, the head the round reviewed (the PR says how
//! that was run, and which needed an API this round adds).

mod support;

use ikigai_core::{ArgRef, Capability, Error, Iri, Request, Verb};
use ikigai_trust::command;
use ikigai_trust::id;
use ikigai_trust::sentence as say;
use ikigai_trust::set::{Kind, TrustSet};
use ikigai_trust::space::{CAP_DELETE, CAP_READ, CAP_WRITE, SET_THREAD};
use ikigai_trust::statement::{self, StatementError};
use support::*;

const SRC: &str = "url:https://example.org/scripts";
const FETCHED: &str = "url:https://example.org/scripts/report";

fn denied(e: &Error) -> String {
    match e {
        Error::Denied(d) => d.message().to_string(),
        other => panic!("expected Denied, got {other:?}"),
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    futures::executor::block_on(f)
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

fn signer_iri(id: &str) -> Iri {
    Iri::parse(format!("urn:iki:trust:signer:id:{id}")).unwrap()
}

fn new_entry(public: &str, kinds: Vec<Kind>, sources: Vec<String>) -> command::Entry {
    command::Entry {
        key: public.to_string(),
        publisher: "urn:iki:principal:name:acme".into(),
        kinds,
        sources,
        ceiling: vec![],
    }
}

// ---------------------------------------------------------------------------------------
// The published ikigai-sign 0.7.2, all four algorithms (numbers 8 and 15).
// ---------------------------------------------------------------------------------------

#[test]
fn every_algorithm_against_the_published_verify() {
    for algorithm in Algorithm::ALL {
        let rig = Rig::real();
        let k = TestKey::new(algorithm);
        let other = TestKey::new(algorithm);
        let stranger = TestKey::new(algorithm);
        rig.write_file(&file(&[entry(&k.public, "acme", &["script"], &[SRC])]));
        let st = script_statement(&k.id());
        let sig = rig.sign_with(&k, st.as_bytes());
        let what = format!("{algorithm:?}");

        // A good signature is accepted.
        let record = check_script(&rig, &st, &sig, FETCHED).expect(&what);
        assert_eq!(record["signer"], k.id(), "{what}");

        // Tampered: the signature is over other bytes.
        let tampered = rig.sign_with(&k, b"other bytes");
        let e = check_script(&rig, &st, &tampered, FETCHED).unwrap_err();
        assert_eq!(denied(&e), say::not_accepted(&k.id()), "{what}");

        // Wrong signer: the statement names k, another key signed it.
        let wrong = rig.sign_with(&other, st.as_bytes());
        let e = check_script(&rig, &st, &wrong, FETCHED).unwrap_err();
        assert_eq!(denied(&e), say::not_accepted(&k.id()), "{what}");

        // Unknown signer: its own statement, its own signature, the decoy.
        let unknown = script_statement(&stranger.id());
        let unknown_sig = rig.sign_with(&stranger, unknown.as_bytes());
        let e = check_script(&rig, &unknown, &unknown_sig, FETCHED).unwrap_err();
        assert_eq!(denied(&e), say::not_accepted(&stranger.id()), "{what}");
        // Number 8: the decoy read is the graph's own algorithm's.
        assert!(
            rig.host.decoy_reads.lock().unwrap().get(algorithm.decoy()) >= Some(&1),
            "{what}: the {} decoy was not read",
            algorithm.decoy()
        );

        // No decoy: the host has none for this algorithm. Still the one sentence.
        rig.host.decoys.lock().unwrap().remove(algorithm.decoy());
        let fresh = Rig::real();
        fresh.write_file(&file(&[entry(&k.public, "acme", &["script"], &[SRC])]));
        fresh.host.decoys.lock().unwrap().remove(algorithm.decoy());
        let e = check_script(&fresh, &unknown, &unknown_sig, FETCHED).unwrap_err();
        assert_eq!(denied(&e), say::not_accepted(&stranger.id()), "{what}");
        // Number 15: the logged cause of a verify error.
        assert!(
            fresh
                .log()
                .iter()
                .any(|l| l.starts_with("urn:sign:verify refused: ")),
            "{what}: {:?}",
            fresh.log()
        );
    }
}

#[test]
fn a_decoy_is_served_for_each_algorithm() {
    let rig = Rig::new();
    for algorithm in Algorithm::ALL {
        let answer = rig
            .issue(Request::new(
                Verb::Source,
                Iri::parse(format!(
                    "urn:iki:trust:decoy:algorithm:{}",
                    algorithm.decoy()
                ))
                .unwrap(),
            ))
            .unwrap_or_else(|e| panic!("{algorithm:?}: {e:?}"));
        let read = id::read_public_key(std::str::from_utf8(&answer.bytes).unwrap()).unwrap();
        assert_eq!(
            read.algorithm.sign_name().to_ascii_lowercase(),
            algorithm.decoy()
        );
    }
    let none = rig.issue(Request::new(
        Verb::Source,
        Iri::parse("urn:iki:trust:decoy:algorithm:rsa").unwrap(),
    ));
    assert!(matches!(none, Err(Error::NotFound(_))), "{none:?}");
}

// ---------------------------------------------------------------------------------------
// Number 1: a package from another host.
// ---------------------------------------------------------------------------------------

#[test]
fn a_fullwidth_slash_does_not_reach_another_host() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(
        &pem(&k),
        "acme",
        &["script"],
        &[
            "url:https://example.org/scripts",
            "git:https://example.org/acme",
        ],
    )]));
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    // The file loads: both entries are accepted, so the refusals below are the source's own.
    check_script(&rig, &st, &sig, "url:https://example.org/scripts/report").expect("url");
    check_script(&rig, &st, &sig, "git:https://example.org/acme").expect("git");
    for c in ['\u{FF0F}', '\u{FF1F}', '\u{FF03}', '\u{FF1A}', '\u{FF20}'] {
        for source in [
            format!("url:https://example.org{c}s.evil.example/report"),
            format!("git:https://example.org{c}s.evil.example/report"),
        ] {
            let e = check_script(&rig, &st, &sig, &source).unwrap_err();
            assert!(
                matches!(e, Error::InvalidArgument { ref name, .. } if name == "source"),
                "{source:?}: {e:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------
// Number 2: a removal can be missed.
// ---------------------------------------------------------------------------------------

#[test]
fn a_hand_edit_announced_only_on_the_set_thread_is_seen() {
    let rig = Rig::new();
    let k = key();
    let keep = key();
    rig.write_file(&file(&[
        entry(&pem(&k), "acme", &["script"], &[SRC]),
        entry(&pem(&keep), "acme", &["script"], &[SRC]),
    ]));
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    check_script(&rig, &st, &sig, FETCHED).expect("accepted before the edit");
    // The operator removes k by hand. The host's watcher cuts the set's thread, and only it:
    // the store's own name is not cut, and its answer is cacheable.
    *rig.host.file.lock().unwrap() =
        Some(file(&[entry(&pem(&keep), "acme", &["script"], &[SRC])]).into_bytes());
    rig.kernel.cut(SET_THREAD);
    let e = check_script(&rig, &st, &sig, FETCHED).unwrap_err();
    assert_eq!(denied(&e), say::not_accepted(&id(&k)));
}

#[test]
fn a_remove_cuts_work_that_depends_on_the_set_thread() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    let first = rig.dependent();
    assert_eq!(rig.dependent(), first, "the dependent answer is cached");
    block_on(command::remove(&rig.kernel, &root(), &id(&k))).unwrap();
    assert_eq!(
        rig.dependent(),
        first + 1,
        "a remove did not cut {SET_THREAD}"
    );
    let again = rig.dependent();
    block_on(command::add(
        &rig.kernel,
        &root(),
        &new_entry(&pem(&key()), vec![Kind::Script], vec![SRC.into()]),
    ))
    .unwrap();
    assert_eq!(
        rig.dependent(),
        again + 1,
        "an add did not cut {SET_THREAD}"
    );
}

// ---------------------------------------------------------------------------------------
// Number 3: one parse per file version, whichever id is asked for.
// ---------------------------------------------------------------------------------------

#[test]
fn a_known_and_an_unknown_id_cost_the_same_reads_after_a_change() {
    let rig = Rig::new();
    let keys: Vec<_> = (0..50).map(|_| key()).collect();
    let entries: Vec<String> = keys
        .iter()
        .map(|k| entry(&pem(k), "acme", &["script"], &[SRC]))
        .collect();
    let known = &keys[7];
    let stranger = key();
    let known_st = script_statement(&id(known));
    let known_sig = sign(known, known_st.as_bytes());
    let unknown_st = script_statement(&id(&stranger));
    let unknown_sig = sign(&stranger, unknown_st.as_bytes());

    let mut costs = Vec::new();
    for (n, (st, sig)) in [(&known_st, &known_sig), (&unknown_st, &unknown_sig)]
        .into_iter()
        .enumerate()
    {
        // A new version of the file: the same signers, one comment apart.
        rig.write_file(&format!("# version {n}\n{}", file(&entries)));
        let (parses, reads) = (rig.trust.parses(), *rig.host.store_reads.lock().unwrap());
        let _ = check_script(&rig, st, sig, FETCHED);
        costs.push((
            rig.trust.parses() - parses,
            *rig.host.store_reads.lock().unwrap() - reads,
        ));
    }
    assert_eq!(costs[0], costs[1], "known, unknown: (parses, store reads)");
    assert_eq!(costs[0].0, 1, "the file is parsed once per version");
}

// ---------------------------------------------------------------------------------------
// Number 4: operator capabilities.
// ---------------------------------------------------------------------------------------

fn with_ceiling(scope: &str) -> String {
    let k = key();
    format!(
        "format = 1\n\n[[signer]]\npublisher = \"urn:iki:principal:name:acme\"\nkinds = [\"script\"]\nceiling = [{scope:?}]\nkey = \"\"\"\n{}\"\"\"\n",
        pem(&k)
    )
}

#[test]
fn a_ceiling_that_covers_an_operator_capability_is_refused() {
    for scope in [
        "urn:cap:trust:*",
        "urn:cap:*",
        "urn:cap:trust:w*",
        "urn:cap:bundle:*",
        "urn:cap:bundle:i*",
        "urn:cap:trust:write",
        "urn:cap:trust:delete:x",
        "urn:cap:trust",
        "urn:cap:trust:",
        "urn:cap:fs:",
    ] {
        assert!(
            TrustSet::parse(with_ceiling(scope).as_bytes()).is_err(),
            "{scope} loaded"
        );
    }
    for scope in [
        "urn:cap:fs:read:/data",
        "urn:cap:trust:read",
        "urn:cap:fs:*",
    ] {
        TrustSet::parse(with_ceiling(scope).as_bytes()).unwrap_or_else(|e| panic!("{scope}: {e}"));
    }
}

#[test]
fn the_record_strips_operator_capabilities_from_the_statement_ceiling() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    // Ceiling lines go after the signer line, in ascending order.
    let st = script_statement(&id(&k)).trim_end().to_string()
        + "\nceiling urn:cap:bundle:install\nceiling urn:cap:fs:read:/data\nceiling urn:cap:trust:*\nceiling urn:cap:trust:write\n";
    let sig = sign(&k, st.as_bytes());
    let record = check_script(&rig, &st, &sig, FETCHED).unwrap();
    assert_eq!(
        record["ceiling"],
        serde_json::json!(["urn:cap:fs:read:/data"])
    );
}

// ---------------------------------------------------------------------------------------
// Number 5: one add can disable the whole set.
// ---------------------------------------------------------------------------------------

#[test]
fn an_add_past_the_signer_bound_is_not_written() {
    let rig = Rig::new();
    let entries: Vec<String> = (0..ikigai_trust::set::MAX_SIGNERS)
        .map(|_| entry(&pem(&key()), "acme", &["script"], &[SRC]))
        .collect();
    rig.write_file(&file(&entries));
    let before = rig.host.file.lock().unwrap().clone();
    let e = block_on(command::add(
        &rig.kernel,
        &root(),
        &new_entry(&pem(&key()), vec![Kind::Script], vec![SRC.into()]),
    ))
    .unwrap_err();
    assert!(e.starts_with("This change was not written"), "{e}");
    assert_eq!(
        *rig.host.file.lock().unwrap(),
        before,
        "the file was written"
    );
    let list = block_on(command::list(&rig.kernel, &root())).unwrap();
    assert_eq!(list.lines().count(), ikigai_trust::set::MAX_SIGNERS);
}

#[test]
fn an_add_past_the_size_bound_is_not_written() {
    let rig = Rig::new();
    let sources = |n: usize, count: usize| -> Vec<String> {
        (0..count)
            .map(|i| format!("url:https://example.org/{n}/{i}/{}", "a".repeat(1900)))
            .collect()
    };
    // Seven signers by hand, each with 64 long sources: about 900 KB.
    let entries: Vec<String> = (0..7)
        .map(|n| {
            let list = sources(n, 64);
            let refs: Vec<&str> = list.iter().map(String::as_str).collect();
            entry(&pem(&key()), "acme", &["script"], &refs)
        })
        .collect();
    rig.write_file(&file(&entries));
    // Add signers through the names, each about 14 KB, until the next would not fit.
    let mut added = 0;
    loop {
        let entry = new_entry(&pem(&key()), vec![Kind::Script], sources(100 + added, 7));
        match block_on(command::add(&rig.kernel, &root(), &entry)) {
            Ok(_) => added += 1,
            Err(e) => {
                assert!(e.starts_with("This change was not written"), "{e}");
                break;
            }
        }
        assert!(added < 40, "never refused");
    }
    let bytes = rig.host.file.lock().unwrap().clone().unwrap();
    assert!(bytes.len() <= ikigai_trust::set::MAX_FILE);
    let set = TrustSet::parse(&bytes).expect("the written file parses");
    assert_eq!(set.signers.len(), 7 + added);
}

// ---------------------------------------------------------------------------------------
// Number 6: each action under exactly what it declares.
// ---------------------------------------------------------------------------------------

fn enforcing() -> Rig {
    Rig::build(Options {
        enforcing: true,
        ..Options::default()
    })
}

#[test]
fn each_action_works_under_exactly_what_it_declares() {
    let rig = enforcing();
    let k = key();
    let write = Capability::scoped([CAP_WRITE, CAP_READ]);
    let delete = Capability::scoped([CAP_DELETE, CAP_READ]);
    let read = Capability::scoped([CAP_READ]);
    block_on(command::add(
        &rig.kernel,
        &write,
        &new_entry(&pem(&k), vec![Kind::Script], vec![SRC.into()]),
    ))
    .expect("an add under write and read");
    let list = block_on(command::list(&rig.kernel, &read)).expect("a list under read");
    assert!(list.contains(&id(&k)));
    block_on(command::remove(&rig.kernel, &delete, &id(&k)))
        .expect("a remove under delete and read");
    // Less than declared is refused before the action runs: Denied, never "does not parse".
    for (cap, verb) in [
        (Capability::scoped([CAP_WRITE]), Verb::Sink),
        (Capability::scoped([CAP_DELETE]), Verb::Delete),
    ] {
        let mut request = Request::new(verb, signer_iri(&id(&k)));
        if verb == Verb::Sink {
            request = request.with_arg("content", ArgRef::Inline(b"x".to_vec()));
        }
        let e = block_on(rig.kernel.issue(request, &cap)).unwrap_err();
        assert!(matches!(e, Error::Denied(_)), "{verb:?}: {e:?}");
    }
}

#[test]
fn a_store_error_is_not_called_a_parse_error() {
    let rig = Rig::new();
    *rig.host.fail_reads.lock().unwrap() = Some("the disk is gone\nforged line".into());
    let e = block_on(command::add(
        &rig.kernel,
        &root(),
        &new_entry(&pem(&key()), vec![Kind::Script], vec![SRC.into()]),
    ))
    .unwrap_err();
    assert_eq!(e, say::file_unreadable());
    assert_ne!(e, say::file_broken());
    // Number 7: the store's error text reaches the log on one line.
    for line in rig.log() {
        assert!(!line.contains('\n'), "{line:?}");
    }
    assert!(
        rig.log()
            .iter()
            .any(|l| l.contains("the disk is goneforged line")),
        "{:?}",
        rig.log()
    );
}

// ---------------------------------------------------------------------------------------
// Number 7: a sender cannot forge a log line.
// ---------------------------------------------------------------------------------------

#[test]
fn a_verdict_text_is_logged_on_one_bounded_line() {
    let rig = Rig::real();
    let k = TestKey::new(Algorithm::Ed25519);
    rig.write_file(&file(&[entry(&k.public, "acme", &["script"], &[SRC])]));
    let st = script_statement(&k.id());
    let sig = rig.sign_with(&k, st.as_bytes());
    for forged in [
        "Ed25519\\nThe trust set at / is refused whole".to_string(),
        "x".repeat(15_000),
    ] {
        let graph = sig.replace("\"Ed25519\"", &format!("\"{forged}\""));
        assert_ne!(graph, sig);
        let before = rig.log().len();
        let e = check_script(&rig, &st, &graph, FETCHED).unwrap_err();
        assert_eq!(denied(&e), say::not_accepted(&k.id()));
        let new: Vec<String> = rig.log()[before..].to_vec();
        assert!(!new.is_empty());
        for line in new {
            assert!(!line.contains('\n'), "{line:?}");
            assert!(
                line.chars().count() < 400,
                "{} characters",
                line.chars().count()
            );
        }
    }
}

// ---------------------------------------------------------------------------------------
// Numbers 11 and 13: `dir:` sources.
// ---------------------------------------------------------------------------------------

#[cfg(unix)]
fn scratch(name: &str) -> std::path::PathBuf {
    let mut seed = [0u8; 8];
    getrandom::getrandom(&mut seed).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "ikigai-trust-{name}-{}",
        seed.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(dir).unwrap()
}

#[cfg(unix)]
#[test]
fn a_dir_answer_is_not_cached_so_a_retargeted_link_is_seen() {
    let root_dir = scratch("dir");
    let inside = root_dir.join("entry");
    let outside = root_dir.join("outside");
    std::fs::create_dir_all(inside.join("real")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let link = inside.join("link");
    std::os::unix::fs::symlink(inside.join("real"), &link).unwrap();

    let rig = Rig::new();
    let k = key();
    let entry_source = format!("dir:{}", inside.display());
    rig.write_file(&file(&[entry(
        &pem(&k),
        "acme",
        &["script"],
        &[&entry_source],
    )]));
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    let checked = format!("dir:{}", link.display());
    check_script(&rig, &st, &sig, &checked).expect("inside the entry");

    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let e = check_script(&rig, &st, &sig, &checked).unwrap_err();
    assert!(matches!(e, Error::Denied(_)), "{e:?}");
    std::fs::remove_dir_all(root_dir).ok();
}

#[test]
fn an_entry_whose_directory_does_not_exist_is_logged() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(
        &pem(&k),
        "acme",
        &["script"],
        &["dir:/nonexistent/ikigai-trust/entry"],
    )]));
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    let _ = check_script(&rig, &st, &sig, "dir:/");
    assert!(
        rig.log()
            .iter()
            .any(|l| l.contains("dir:/nonexistent/ikigai-trust/entry")
                && l.contains("does not exist")),
        "{:?}",
        rig.log()
    );
}

// ---------------------------------------------------------------------------------------
// Number 12: a deleted file is the empty set.
// ---------------------------------------------------------------------------------------

#[test]
fn last_good_is_empty_after_the_file_is_deleted() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    let st = script_statement(&id(&k));
    let sig = sign(&k, st.as_bytes());
    check_script(&rig, &st, &sig, FETCHED).unwrap();
    assert_eq!(rig.trust.last_good().unwrap().signers.len(), 1);
    // A file that does not parse keeps the last good set.
    rig.write_file("format = 1\n[[signer]]\n");
    let _ = check_script(&rig, &st, &sig, FETCHED);
    assert_eq!(rig.trust.last_good().unwrap().signers.len(), 1);
    // A missing file is the empty set.
    *rig.host.file.lock().unwrap() = None;
    rig.kernel.cut(SET);
    let _ = check_script(&rig, &st, &sig, FETCHED);
    assert_eq!(rig.trust.last_good(), Some(TrustSet::empty()));
}

// ---------------------------------------------------------------------------------------
// Number 15: the rest of what the review broke and the tests missed.
// ---------------------------------------------------------------------------------------

#[test]
fn a_write_passes_the_version_it_read_as_if_version() {
    let rig = Rig::new();
    let k = key();
    let text = file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]);
    rig.write_file(&text);
    block_on(command::remove(&rig.kernel, &root(), &id(&k))).unwrap();
    assert_eq!(
        *rig.host.if_versions.lock().unwrap(),
        vec![format!("sha256-{}", sha256_hex(text.as_bytes()))]
    );
    // A stale if-version from the caller is Conflict, and nothing is written.
    let k2 = key();
    block_on(command::add(
        &rig.kernel,
        &root(),
        &new_entry(&pem(&k2), vec![Kind::Script], vec![SRC.into()]),
    ))
    .unwrap();
    let before = rig.host.file.lock().unwrap().clone();
    let e = rig
        .issue(
            Request::new(Verb::Delete, signer_iri(&id(&k2)))
                .with_arg("if-version", ArgRef::Inline(b"sha256-0".to_vec())),
        )
        .unwrap_err();
    assert!(matches!(e, Error::Conflict(_)), "{e:?}");
    assert_eq!(*rig.host.file.lock().unwrap(), before);
}

#[test]
fn the_file_is_refused_whole_for_each_rule() {
    let k = key();
    let k2 = key();
    let good = file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]);
    TrustSet::parse(good.as_bytes()).expect("the good file");
    let other_id = id(&k2);
    let cases: Vec<(&str, String)> = vec![
        (
            "an id that is not its key's",
            good.replace(
                "[[signer]]\n",
                &format!("[[signer]]\nid = \"{other_id}\"\n"),
            ),
        ),
        (
            "two entries with one id",
            file(&[
                entry(&pem(&k), "acme", &["script"], &[SRC]),
                entry(&pem(&k), "acme", &["bundle"], &[SRC]),
            ]),
        ),
        (
            "an unknown field",
            good.replace("[[signer]]\n", "[[signer]]\ncomment = \"x\"\n"),
        ),
        (
            "an unknown top-level field",
            good.replace("format = 1\n", "format = 1\nowner = \"x\"\n"),
        ),
        ("format 2", good.replace("format = 1", "format = 2")),
        ("no format", good.replace("format = 1\n", "")),
        (
            "an operator capability",
            good.replace("ceiling = []", "ceiling = [\"urn:cap:trust:write\"]"),
        ),
        (
            "over 1 MiB",
            format!("{good}#{}\n", "x".repeat(ikigai_trust::set::MAX_FILE)),
        ),
    ];
    for (what, text) in cases {
        assert!(TrustSet::parse(text.as_bytes()).is_err(), "{what} loaded");
    }
    // The id may be given, and then it is the key's.
    let stated = good.replace(
        "[[signer]]\n",
        &format!("[[signer]]\nid = \"{}\"\n", id(&k)),
    );
    TrustSet::parse(stated.as_bytes()).expect("a stated id that matches");
}

fn statement_error(text: &str) -> Option<StatementError> {
    statement::parse(text.as_bytes()).err()
}

#[test]
fn the_statement_grammar_refuses_each_deviation() {
    let signer = format!("sha256-{}", "a".repeat(64));
    let good = statement("script", "report", "acme", &signer, &script_digest());
    assert!(statement_error(&good).is_none());
    let with_ceiling = |lines: &[&str]| -> String {
        let mut s = good.clone();
        for l in lines {
            s.push_str(&format!("ceiling {l}\n"));
        }
        s
    };
    assert!(statement_error(&with_ceiling(&["urn:cap:a", "urn:cap:b"])).is_none());
    let arrangement = statement("arrangement", "report", "acme", &signer, &script_digest());
    let cases: Vec<(&str, String)> = vec![
        (
            "ceiling out of order",
            with_ceiling(&["urn:cap:b", "urn:cap:a"]),
        ),
        (
            "a duplicate ceiling",
            with_ceiling(&["urn:cap:a", "urn:cap:a"]),
        ),
        ("a carriage return", good.replace('\n', "\r\n")),
        ("a byte-order mark", format!("\u{FEFF}{good}")),
        ("an extra field", format!("{good}extra x\n")),
        (
            "a ceiling in an arrangement",
            arrangement.replace("form turtle\n", "ceiling urn:cap:a\nform turtle\n"),
        ),
    ];
    for (what, text) in cases {
        assert!(statement_error(&text).is_some(), "{what} parsed");
    }
}

#[test]
fn a_hybrid_key_has_one_id_in_either_block_order() {
    let ed = TestKey::new(Algorithm::Ed25519);
    let ml = TestKey::new(Algorithm::MlDsa65);
    let one = id::read_public_key(&format!("{}{}", ed.public, ml.public)).unwrap();
    let two = id::read_public_key(&format!("{}{}", ml.public, ed.public)).unwrap();
    assert_eq!(one.id, two.id);
    assert_eq!(one.algorithm, id::Algorithm::Ed25519MlDsa65);
    // The raw key is the Ed25519 key's 32 bytes, then the ML-DSA-65 key's.
    let ed_raw = id::read_public_key(&ed.public).unwrap().raw;
    let ml_raw = id::read_public_key(&ml.public).unwrap().raw;
    assert_eq!(one.raw, [ed_raw, ml_raw].concat());
}

#[test]
fn the_algorithm_is_in_the_id() {
    for algorithm in Algorithm::ALL {
        let k = TestKey::new(algorithm);
        let read = id::read_public_key(&k.public).unwrap();
        let mut preimage = b"ikigai-signer-id/1\n".to_vec();
        preimage.extend_from_slice(read.algorithm.sign_name().as_bytes());
        preimage.push(b'\n');
        preimage.extend_from_slice(&read.raw);
        assert_eq!(
            read.id,
            format!("sha256-{}", sha256_hex(&preimage)),
            "{algorithm:?}"
        );
        // The same bytes under another algorithm's name are another id.
        let other = if read.algorithm == id::Algorithm::Es256 {
            id::Algorithm::Ed25519
        } else {
            id::Algorithm::Es256
        };
        assert_ne!(read.id, id::id_of(other, &read.raw), "{algorithm:?}");
    }
}

/// Number 3, timed: the first check after a change, a known id against an unknown one, with
/// the published ikigai-sign. After each change one other unknown id is checked first, so
/// the decoy every unknown id shares is warm, as it is on a live host. Run with
/// `cargo test --release --test round2 -- --ignored --nocapture time_first_check`.
#[test]
#[ignore = "a measurement, not an assertion: run it by hand in release mode"]
fn time_first_check_after_a_change() {
    for signers in [200, 1000] {
        let rig = Rig::real();
        let keys: Vec<TestKey> = (0..signers)
            .map(|_| TestKey::new(Algorithm::Ed25519))
            .collect();
        let entries: Vec<String> = keys
            .iter()
            .map(|k| entry(&k.public, "acme", &["script"], &[SRC]))
            .collect();
        let stranger = TestKey::new(Algorithm::Ed25519);
        let known_st = script_statement(&keys[signers / 2].id());
        let known_sig = rig.sign_with(&keys[signers / 2], known_st.as_bytes());
        let unknown_st = script_statement(&stranger.id());
        let unknown_sig = rig.sign_with(&stranger, unknown_st.as_bytes());
        let warmer = TestKey::new(Algorithm::Ed25519);
        let warm_st = script_statement(&warmer.id());
        let warm_sig = rig.sign_with(&warmer, warm_st.as_bytes());
        let mut known = Vec::new();
        let mut unknown = Vec::new();
        for n in 0..201 {
            for (which, times, st, sig) in [
                ("known", &mut known, &known_st, &known_sig),
                ("unknown", &mut unknown, &unknown_st, &unknown_sig),
            ] {
                // A new version for every check, so neither finds the file parsed.
                rig.write_file(&format!("# {n} {which}\n{}", file(&entries)));
                let _ = check_script(&rig, &warm_st, &warm_sig, FETCHED);
                let start = std::time::Instant::now();
                let _ = check_script(&rig, st, sig, FETCHED);
                times.push(start.elapsed().as_micros());
            }
        }
        known.sort();
        unknown.sort();
        println!(
            "{signers} signers: known {} us, unknown {} us (medians of 201)",
            known[100], unknown[100]
        );
    }
}
