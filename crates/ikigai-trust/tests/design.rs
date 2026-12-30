//! The design's tests 1 to 8, 12 to 17, 19 and 20 (`docs/design/trust-set.md` in
//! ikigai-runtime, "Tests that would prove it"), and the two review findings.

mod support;

use ikigai_core::{ArgRef, Error, Iri, Request, Verb};
use ikigai_trust::command;
use ikigai_trust::sentence as say;
use ikigai_trust::set::Kind;
use support::*;

/// A signed script package for `key`, from `source`, under `name`.
fn script_package(key: &ed25519_dalek::SigningKey, name: &str) -> (String, String) {
    let st = statement("script", name, "acme", &id(key), &script_digest());
    let sig = sign(key, st.as_bytes());
    (st, sig)
}

fn check_script(
    rig: &Rig,
    st: &str,
    sig: &str,
    name: &str,
    source: &str,
    digest: &str,
) -> Result<serde_json::Value, Error> {
    rig.check(
        "script",
        &[
            ("name", name.as_bytes()),
            ("statement", st.as_bytes()),
            ("sig", sig.as_bytes()),
            ("source", source.as_bytes()),
            ("digest", digest.as_bytes()),
        ],
    )
}

fn denied(e: &Error) -> String {
    match e {
        Error::Denied(d) => d.message().to_string(),
        other => panic!("expected Denied, got {other:?}"),
    }
}

fn invalid_on(e: &Error) -> (String, String) {
    match e {
        Error::InvalidArgument { name, detail } => (name.clone(), detail.clone()),
        other => panic!("expected InvalidArgument, got {other:?}"),
    }
}

const SRC: &str = "url:https://example.org/scripts";
const FETCHED: &str = "url:https://example.org/scripts/report";

fn acme_rig(kinds: &[&str]) -> (Rig, ed25519_dalek::SigningKey) {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", kinds, &[SRC])]));
    (rig, k)
}

/// Each statement kind's arguments for a package signed by `k`.
fn package_args(kind: &str, k: &ed25519_dalek::SigningKey) -> Vec<(String, Vec<u8>)> {
    let description = b"world endpoint\n".to_vec();
    let digest = match kind {
        "bundle" => format!("blake3:{}", "b".repeat(64)),
        _ => script_digest(),
    };
    let mut st = statement(kind, "report", "acme", &id(k), &digest);
    if kind == "bundle" {
        let d = ikigai_core::ContentId::of(&description)
            .to_string()
            .replace("b3:", "blake3:");
        st = st.replace(&format!("blake3:{}", "1".repeat(64)), &d);
    }
    let sig = sign(k, st.as_bytes());
    let mut args = vec![
        ("name".to_string(), b"report".to_vec()),
        ("statement".to_string(), st.into_bytes()),
        ("sig".to_string(), sig.into_bytes()),
        ("source".to_string(), FETCHED.as_bytes().to_vec()),
        ("digest".to_string(), digest.into_bytes()),
    ];
    match kind {
        "bundle" => args.push(("description".into(), description)),
        "arrangement" => args.push(("form".into(), b"turtle".to_vec())),
        _ => {}
    }
    args
}

fn check_args(
    rig: &Rig,
    kind: &str,
    args: &[(String, Vec<u8>)],
) -> Result<serde_json::Value, Error> {
    let borrowed: Vec<(&str, &[u8])> = args
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_slice()))
        .collect();
    rig.check(kind, &borrowed)
}

/// An application document's arguments.
fn application_args(
    k: &ed25519_dalek::SigningKey,
    signer: &str,
    name: &str,
) -> Vec<(String, Vec<u8>)> {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let signed = format!("ikigai-application-v1\n{name}\nb3:{}", "c".repeat(64));
    let value =
        base64::engine::general_purpose::STANDARD.encode(k.sign(signed.as_bytes()).to_bytes());
    vec![
        ("name".into(), name.as_bytes().to_vec()),
        ("signer".into(), signer.as_bytes().to_vec()),
        ("algorithm".into(), b"ed25519".to_vec()),
        ("value".into(), value.into_bytes()),
        ("in".into(), signed.into_bytes()),
        ("source".into(), FETCHED.as_bytes().to_vec()),
    ]
}

#[test]
fn every_kind_accepts_a_trusted_package() {
    let (rig, k) = acme_rig(&["bundle", "script", "arrangement", "application"]);
    for kind in ["bundle", "script", "arrangement"] {
        let record = check_args(&rig, kind, &package_args(kind, &k)).expect(kind);
        assert_eq!(record["kind"], kind);
        assert_eq!(record["signer"], id(&k));
        assert_eq!(record["publisher"], "urn:iki:principal:name:acme");
    }
    let record = check_args(&rig, "application", &application_args(&k, &id(&k), "notes")).unwrap();
    assert_eq!(record["name"], "notes");
    assert_eq!(record["signer"], id(&k));
}

// 1.
#[test]
fn no_trust_set_refuses_every_signed_only_kind() {
    let rig = Rig::new();
    let k = key();
    let (with_set, _) = acme_rig(&["script"]);
    for kind in ["bundle", "script", "arrangement"] {
        let err = check_args(&rig, kind, &package_args(kind, &k)).unwrap_err();
        assert_eq!(denied(&err), say::not_accepted(&id(&k)), "{kind}");
        // The same answer an unknown signer gets from a host that has a trust set.
        let unknown = check_args(&with_set, kind, &package_args(kind, &k)).unwrap_err();
        assert_eq!(err, unknown, "{kind}");
        assert!(!denied(&err).contains("trust-set.toml"));
    }
    let err = check_args(&rig, "application", &application_args(&k, &id(&k), "notes")).unwrap_err();
    assert_eq!(denied(&err), say::not_accepted(&id(&k)));
    // The log, not the answer, names the path.
    assert!(rig
        .log()
        .iter()
        .any(|l| l == &say::log_no_trust_set("/home/operator/.config/ikigai/trust-set.toml")));
}

// 2.
#[test]
fn an_unreadable_trust_set_is_no_trust_set() {
    let (rig, k) = acme_rig(&["script"]);
    let (st, sig) = script_package(&k, "report");
    check_script(&rig, &st, &sig, "report", FETCHED, &script_digest())
        .expect("the good set accepts");
    let good = rig.trust.last_good().expect("a good set was read");
    assert!(good.signers.contains_key(&id(&k)));

    // One good entry and one broken one: the whole file is refused.
    let broken = file(&[
        entry(&pem(&k), "acme", &["script"], &[SRC]),
        entry(
            "-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----\n",
            "globex",
            &["script"],
            &[SRC],
        ),
    ]);
    rig.write_file(&broken);
    let err = check_script(&rig, &st, &sig, "report", FETCHED, &script_digest()).unwrap_err();
    assert_eq!(denied(&err), say::not_accepted(&id(&k)));
    assert!(rig
        .log()
        .iter()
        .any(|l| l.contains("is refused whole") && l.contains("signer 2")));
    // What was loaded under the last good set keeps it: it is not replaced by the broken file.
    assert_eq!(rig.trust.last_good(), Some(good));
    // And a change through the names never writes over the broken file.
    let other = key();
    let entry_text = format!(
        "publisher = \"urn:iki:principal:name:acme\"\nkinds = [\"script\"]\nkey = {:?}\n",
        pem(&other)
    );
    let err = rig
        .issue(
            Request::new(
                Verb::Sink,
                Iri::parse(format!("urn:iki:trust:signer:id:{}", id(&other))).unwrap(),
            )
            .with_arg("content", ArgRef::Inline(entry_text.into_bytes())),
        )
        .unwrap_err();
    assert_eq!(err, Error::Endpoint(say::file_broken()));
    assert_eq!(
        rig.host.file.lock().unwrap().as_deref(),
        Some(broken.as_bytes())
    );
}

// 3.
#[test]
fn a_statement_for_one_kind_is_refused_as_another() {
    let (rig, k) = acme_rig(&["script", "bundle"]);
    let (st, sig) = script_package(&k, "report");
    let err = rig
        .check(
            "bundle",
            &[
                ("name", b"report"),
                ("statement", st.as_bytes()),
                ("sig", sig.as_bytes()),
                ("source", FETCHED.as_bytes()),
                ("digest", script_digest().as_bytes()),
                ("description", b"x"),
            ],
        )
        .unwrap_err();
    assert_eq!(
        invalid_on(&err),
        (
            "statement".into(),
            say::other_kind("report", Kind::Script, Kind::Bundle)
        )
    );
    // The same statement with its domain line edited to say bundle no longer verifies.
    let edited = st.replace(
        "ikigai-signed/1 script\ndigest sha256:",
        "ikigai-signed/1 bundle\ndigest blake3:",
    ) + &format!(
        "description {}\n",
        ikigai_core::ContentId::of(b"x")
            .to_string()
            .replace("b3:", "blake3:")
    );
    let err = rig
        .check(
            "bundle",
            &[
                ("name", b"report"),
                ("statement", edited.as_bytes()),
                ("sig", sig.as_bytes()),
                ("source", FETCHED.as_bytes()),
                ("digest", format!("blake3:{}", "a".repeat(64)).as_bytes()),
                ("description", b"x"),
            ],
        )
        .unwrap_err();
    assert_eq!(denied(&err), say::not_accepted(&id(&k)));
}

// 4. Decision 8 option (c). Against the stand-in, which counts the verifications it completes;
// the published ikigai-sign 0.7.2 does not expose a count. `tests/round2.rs` runs the check
// against the published crate for all four algorithms.
#[test]
fn an_unknown_signer_costs_the_same_verification_work_as_a_known_one() {
    let (rig, known) = acme_rig(&["script"]);
    let unknown = key();
    let mut answers = Vec::new();
    for (who, signer_line) in [("known", id(&known)), ("unknown", id(&unknown))] {
        for junk in ["wrong", "not base64!", ""] {
            let st = statement("script", "report", "acme", &signer_line, &script_digest());
            // A signature by neither key, then with its value replaced by junk.
            let mut sig = sign(&key(), st.as_bytes());
            if !junk.is_empty() {
                let at = sig.find("sig:value \"").unwrap() + 11;
                let end = at + sig[at..].find('"').unwrap();
                let replacement = if junk == "wrong" {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD.encode([7u8; 64])
                } else {
                    junk.to_string()
                };
                sig.replace_range(at..end, &replacement);
            }
            let before = rig.verifications();
            let err =
                check_script(&rig, &st, &sig, "report", FETCHED, &script_digest()).unwrap_err();
            let seen = rig.verifies().last().cloned().unwrap();
            assert_eq!(
                seen.args.get("mode").map(Vec::as_slice),
                Some(&b"complete"[..])
            );
            assert_eq!(
                seen.args.get("decoy").map(Vec::as_slice),
                Some(ikigai_trust::space::DECOY_TEMPLATE.as_bytes())
            );
            assert_eq!(
                seen.args.get("format").map(Vec::as_slice),
                Some(&b"json"[..])
            );
            assert_eq!(seen.args.contains_key("key"), who == "known");
            answers.push((
                who,
                junk,
                err,
                signer_line.clone(),
                rig.verifications() - before,
            ));
        }
    }
    for (who, junk, err, signer, work) in &answers {
        assert_eq!(denied(err), say::not_accepted(signer), "{who} {junk}");
        assert_eq!(*work, 1, "{who} {junk}: one completed verification");
    }
}

// 5.
#[test]
fn a_signer_is_trusted_only_for_its_kinds_and_sources() {
    let tmp = std::env::temp_dir().join(format!("ikigai-trust-5-{}", std::process::id()));
    for d in ["arrangements/sub/report", "arrangements-staging", "x"] {
        std::fs::create_dir_all(tmp.join(d)).unwrap();
    }
    let tmp = std::fs::canonicalize(&tmp).unwrap();
    let t = tmp.to_str().unwrap();
    let rig = Rig::new();
    let k = key();
    let sources = [
        "git:https://github.com/acme/ui-configs".to_string(),
        "git:https://github.com/acme/pinned#refs/heads/main".to_string(),
        "url:https://example.org".to_string(),
        format!("dir:{t}/arrangements"),
    ];
    let sources: Vec<&str> = sources.iter().map(String::as_str).collect();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &sources)]));
    let (st, sig) = script_package(&k, "report");
    let accepted = [
        "git:https://github.com/acme/ui-configs#refs/heads/dev".to_string(),
        "git:https://GitHub.com/acme/ui-configs.git#refs/heads/main".to_string(),
        "git:https://github.com/acme/pinned#refs/heads/main".to_string(),
        "url:https://example.org/a/report".to_string(),
        "url:https://EXAMPLE.org:443/a/./report?x=1".to_string(),
        format!("dir:{t}/arrangements/sub/report"),
        format!("dir:{t}/arrangements/sub/../sub"),
    ];
    for source in &accepted {
        check_script(&rig, &st, &sig, "report", source, &script_digest())
            .unwrap_or_else(|e| panic!("{source}: {e:?}"));
    }
    let refused = [
        "git:https://github.com/acme/ui-configs-evil#refs/heads/main".to_string(),
        "git:https://github.com/acme/pinned#refs/heads/dev".to_string(),
        "url:https://example.org.evil.example/".to_string(),
        // The final URL after a redirect, outside the signer's sources.
        "url:https://cdn.example.net/report".to_string(),
        format!("dir:{t}/arrangements-staging"),
        format!("dir:{t}/arrangements/../x"),
    ];
    for source in &refused {
        let err = check_script(&rig, &st, &sig, "report", source, &script_digest()).unwrap_err();
        assert_eq!(
            denied(&err),
            say::untrusted_source(&id(&k), source, "report"),
            "{source}"
        );
    }
    for source in [
        "url:https://user@example.org/a",
        "url:https://u:p@example.org/a",
        "url:http://example.org/a",
    ] {
        let err = check_script(&rig, &st, &sig, "report", source, &script_digest()).unwrap_err();
        assert_eq!(
            invalid_on(&err),
            ("source".into(), say::bad_source("report")),
            "{source}"
        );
    }
    // A kind the entry is not trusted for, after the signature verified.
    let err = check_args(&rig, "arrangement", &{
        let mut a = package_args("arrangement", &k);
        a[3].1 = b"url:https://example.org/a".to_vec();
        a
    })
    .unwrap_err();
    assert_eq!(denied(&err), say::untrusted_kind(&id(&k), "report"));
    std::fs::remove_dir_all(&tmp).ok();
}

// 6.
#[test]
fn the_publisher_must_be_the_signers() {
    let (rig, k) = acme_rig(&["script"]);
    let st = statement("script", "report", "globex", &id(&k), &script_digest());
    let sig = sign(&k, st.as_bytes());
    let err = check_script(&rig, &st, &sig, "report", FETCHED, &script_digest()).unwrap_err();
    assert_eq!(denied(&err), say::publisher_mismatch("report", &id(&k)));
}

// 7.
#[test]
fn an_invalid_verdict_is_refused_though_verify_answered_ok() {
    let (rig, k) = acme_rig(&["script"]);
    let (st, sig) = script_package(&k, "report");
    let tampered = st.replace("name report", "name rep0rt");
    let err = check_script(&rig, &tampered, &sig, "rep0rt", FETCHED, &script_digest()).unwrap_err();
    assert_eq!(denied(&err), say::not_accepted(&id(&k)));
    // urn:sign:verify answered Ok, with an invalid verdict.
    let answer = rig
        .issue(
            Request::new(Verb::Source, Iri::parse("urn:sign:verify").unwrap())
                .with_arg("in", ArgRef::Inline(tampered.into_bytes()))
                .with_arg("sig", ArgRef::Inline(sig.into_bytes()))
                .with_arg("mode", ArgRef::Inline(b"complete".to_vec()))
                .with_arg("format", ArgRef::Inline(b"json".to_vec()))
                .with_arg(
                    "key",
                    ArgRef::Inline(format!("urn:iki:trust:key:signer:{}", id(&k)).into_bytes()),
                ),
        )
        .expect("verify answers Ok");
    assert!(String::from_utf8(answer.bytes)
        .unwrap()
        .contains("\"invalid\""));
    assert!(rig.log().iter().any(|l| l.contains("did not answer valid")));
}

// 8.
#[test]
fn the_content_digest_must_match_the_statement() {
    let (rig, k) = acme_rig(&["script"]);
    let (st, sig) = script_package(&k, "report");
    let upper = script_digest().to_uppercase().replace("SHA256:", "sha256:");
    for wrong in [format!("sha256:{}", "f".repeat(64)), upper] {
        let err = check_script(&rig, &st, &sig, "report", FETCHED, &wrong).unwrap_err();
        assert_eq!(
            invalid_on(&err),
            (
                "digest".into(),
                say::digest_mismatch("report", FETCHED, &wrong, &script_digest())
            )
        );
    }
    // A bundle whose description is not the signed one.
    let (rig, k) = acme_rig(&["bundle"]);
    let mut args = package_args("bundle", &k);
    args[5].1 = b"world app\n".to_vec();
    let (name, detail) = invalid_on(&check_args(&rig, "bundle", &args).unwrap_err());
    assert_eq!(name, "description");
    assert!(detail.starts_with("The description for report hashes to blake3:"));
}

// 8.
#[test]
fn a_package_signed_for_one_name_is_refused_under_another() {
    let (rig, k) = acme_rig(&["script"]);
    let (st, sig) = script_package(&k, "debug-panel");
    let err = check_script(&rig, &st, &sig, "login", FETCHED, &script_digest()).unwrap_err();
    assert_eq!(
        invalid_on(&err),
        ("name".into(), say::name_mismatch("login"))
    );
}

fn new_entry(k: &ed25519_dalek::SigningKey) -> command::Entry {
    command::Entry {
        key: pem(k),
        publisher: "urn:iki:principal:name:acme".into(),
        kinds: vec![Kind::Script],
        sources: vec![SRC.into()],
        ceiling: vec![],
    }
}

// 12.
#[test]
fn rotation_accepts_both_keys_until_the_old_is_removed() {
    use futures::executor::block_on;
    let rig = Rig::new();
    let (old, new) = (key(), key());
    let added = block_on(command::add(&rig.kernel, &root(), &new_entry(&old))).unwrap();
    assert_eq!(
        added,
        format!(
            "Added {}, which speaks for urn:iki:principal:name:acme.\n",
            id(&old)
        )
    );
    let rotated = block_on(command::rotate(&rig.kernel, &root(), &id(&old), &pem(&new))).unwrap();
    assert!(rotated.starts_with(&format!("Added {} to replace {}.", id(&new), id(&old))));
    let accepts = |k: &ed25519_dalek::SigningKey| {
        let (st, sig) = script_package(k, "report");
        check_script(&rig, &st, &sig, "report", FETCHED, &script_digest())
    };
    let record = accepts(&new).expect("the new key");
    assert_eq!(record["replaces"], id(&old));
    accepts(&old).expect("the old key, during the overlap");
    let listed = block_on(command::list(&rig.kernel, &root())).unwrap();
    assert_eq!(listed.lines().count(), 2);
    assert!(listed.contains(&format!(
        "{}, speaks for urn:iki:principal:name:acme, trusted for script, replacing {}",
        id(&new),
        id(&old)
    )));
    block_on(command::remove(&rig.kernel, &root(), &id(&old))).unwrap();
    let err = accepts(&old).unwrap_err();
    assert_eq!(denied(&err), say::not_accepted(&id(&old)));
    accepts(&new).expect("the new key, after the old is removed");
    let err = block_on(command::remove(&rig.kernel, &root(), &id(&old))).unwrap_err();
    assert_eq!(err, say::not_present(&id(&old)));
}

// 13.
#[test]
fn a_concurrent_trust_set_write_is_conflict() {
    use futures::executor::block_on;
    let rig = Rig::new();
    let first = key();
    block_on(command::add(&rig.kernel, &root(), &new_entry(&first))).unwrap();
    let version = String::from_utf8(
        rig.issue(Request::new(
            Verb::Source,
            Iri::parse("urn:iki:trust:signer").unwrap(),
        ))
        .unwrap()
        .bytes,
    )
    .unwrap()
    .lines()
    .next()
    .unwrap()
    .strip_prefix("version ")
    .unwrap()
    .to_string();
    let sink = |k: &ed25519_dalek::SigningKey| {
        let text = format!(
            "publisher = \"urn:iki:principal:name:acme\"\nkinds = [\"script\"]\nkey = {:?}\n",
            pem(k)
        );
        rig.issue(
            Request::new(
                Verb::Sink,
                Iri::parse(format!("urn:iki:trust:signer:id:{}", id(k))).unwrap(),
            )
            .with_arg("content", ArgRef::Inline(text.into_bytes()))
            .with_arg("if-version", ArgRef::Inline(version.clone().into_bytes())),
        )
    };
    let (a, b) = (key(), key());
    sink(&a).expect("the first write from that version");
    assert_eq!(
        sink(&b).unwrap_err(),
        Error::Conflict(say::write_conflict())
    );
    // Adding one already present, without a version, is Conflict too.
    let err = block_on(command::add(&rig.kernel, &root(), &new_entry(&first))).unwrap_err();
    assert_eq!(err, say::already_present(&id(&first)));
}

// 14.
#[test]
fn the_check_is_cached_until_the_trust_set_changes() {
    use futures::executor::block_on;
    let (rig, k) = acme_rig(&["script"]);
    let (st, sig) = script_package(&k, "report");
    let calls = || rig.verifies().len();
    check_script(&rig, &st, &sig, "report", FETCHED, &script_digest()).unwrap();
    check_script(&rig, &st, &sig, "report", FETCHED, &script_digest()).unwrap();
    assert_eq!(calls(), 1, "two checks issue one verify");
    block_on(command::add(&rig.kernel, &root(), &new_entry(&key()))).unwrap();
    check_script(&rig, &st, &sig, "report", FETCHED, &script_digest()).unwrap();
    assert_eq!(
        calls(),
        2,
        "a write between them makes the second check verify again"
    );
    // A refusal is never cached: the check runs again, though the verdict it asked for may be.
    let tampered = st.replace("report", "rep0rt");
    let request = |st: &str| {
        let mut r = Request::new(
            Verb::Source,
            Iri::parse("urn:iki:trust:check:kind:script").unwrap(),
        );
        for (n, v) in [
            ("name", "rep0rt"),
            ("statement", st),
            ("sig", sig.as_str()),
            ("source", FETCHED),
            ("digest", script_digest().as_str()),
        ] {
            r = r.with_arg(n, ArgRef::Inline(v.as_bytes().to_vec()));
        }
        r
    };
    for _ in 0..2 {
        rig.issue(request(&tampered)).unwrap_err();
        assert!(!rig.kernel.is_cached(&request(&tampered), &root()));
    }
    let accepted = {
        let mut r = Request::new(
            Verb::Source,
            Iri::parse("urn:iki:trust:check:kind:script").unwrap(),
        );
        for (n, v) in [
            ("name", "report"),
            ("statement", st.as_str()),
            ("sig", sig.as_str()),
            ("source", FETCHED),
            ("digest", script_digest().as_str()),
        ] {
            r = r.with_arg(n, ArgRef::Inline(v.as_bytes().to_vec()));
        }
        r
    };
    assert!(rig.kernel.is_cached(&accepted, &root()));
}

// 15.
#[test]
fn refusal_sentences_name_the_refused_input_and_carry_no_markdown() {
    let id = format!("sha256-{}", "d".repeat(64));
    let (n, src) = ("daily_report", "url:https://example.org/x");
    let named: Vec<(String, &str)> = vec![
        (say::not_accepted(&id), &id),
        (say::missing_signature(n), n),
        (say::not_application_form(n), n),
        (say::sig_unusable(n), n),
        (say::malformed_statement(n, "line 3 is empty"), n),
        (say::other_kind(n, Kind::Script, Kind::Bundle), n),
        (say::untrusted_kind(&id, n), &id),
        (say::untrusted_source(&id, src, n), src),
        (say::publisher_mismatch(n, &id), &id),
        (say::name_mismatch(n), n),
        (say::digest_mismatch(n, src, "sha256:1", "sha256:2"), n),
        (say::bad_name(n, Kind::Bundle), n),
        (say::form_mismatch(n), n),
        (say::description_mismatch(n, "blake3:1", "blake3:2"), n),
        (say::bad_source(n), n),
        (say::already_present(&id), &id),
        (say::id_mismatch(&id, "sha256-e"), &id),
        (say::not_present(&id), &id),
        (say::application_key_not_ed25519(&id, "ES256"), &id),
        (say::value_not_ed25519(n), n),
        (
            say::would_not_parse("the file holds more than 1024 signers"),
            "1024 signers",
        ),
    ];
    let unnamed = [
        say::write_conflict(),
        say::file_broken(),
        say::file_unreadable(),
    ];
    for (sentence, input) in &named {
        assert!(sentence.contains(input), "{sentence}");
    }
    for sentence in named.iter().map(|(s, _)| s).chain(unnamed.iter()) {
        // No Markdown punctuation. The underscore in daily_report is the sender's name.
        assert!(!sentence.contains(['`', '*', '#']), "{sentence}");
        assert!(sentence.ends_with('.'), "{sentence}");
    }
    // Echoed sender text loses control and format characters and is cut at 128.
    assert_eq!(say::echo("a\u{202E}b\u{7}c"), "abc");
    let long = say::echo(&"x".repeat(500));
    assert_eq!(long.chars().count(), 128);
    assert!(long.ends_with('…'));
}

// 16, the check's part only: the case test is the loader's, and needs ikigai-ui's list.
#[test]
fn a_statement_whose_form_differs_is_refused_after_verification() {
    let (rig, k) = acme_rig(&["arrangement"]);
    let mut args = package_args("arrangement", &k);
    args[5].1 = b"jsonld".to_vec();
    let err = check_args(&rig, "arrangement", &args).unwrap_err();
    assert_eq!(
        invalid_on(&err),
        ("form".into(), say::form_mismatch("report"))
    );
    assert_eq!(rig.verifies().len(), 1, "after verification");
}

// 17.
#[test]
fn the_application_check_builds_one_graph_and_answers_one_value() {
    let (rig, known) = acme_rig(&["application"]);
    let unknown = key();
    // A signature that does not verify, for a known and an unknown id.
    let forger = key();
    let mut graphs = Vec::new();
    for signer in [id(&known), id(&unknown)] {
        let args = application_args(&forger, &signer, "notes");
        let err = check_args(&rig, "application", &args).unwrap_err();
        assert_eq!(denied(&err), say::not_accepted(&signer));
        let seen = rig.verifies().last().cloned().unwrap();
        let graph = String::from_utf8(seen.args["sig"].clone()).unwrap();
        assert!(!graph.contains("sig:signer"));
        assert_eq!(seen.args["in"], args[4].1);
        graphs.push(graph);
    }
    assert_eq!(
        graphs[0], graphs[1],
        "byte-identical for a known and an unknown id"
    );
    // The log tells unknown from does-not-verify; the caller cannot.
    let log = rig.log().join("\n");
    assert!(log.contains(&format!(
        "{} is not in the trust set for application documents",
        id(&unknown)
    )));
    assert!(log.contains("did not answer valid"));
    // An in that is not core's signed form, for both ids, before the trust set.
    for signer in [id(&known), id(&unknown)] {
        for bad in [
            "ikigai-application-v2\nnotes\nb3:00".to_string(),
            format!("ikigai-application-v1\nother\nb3:{}", "c".repeat(64)),
            format!("ikigai-application-v1\nnotes\nb3:{}\n", "c".repeat(64)),
        ] {
            let mut args = application_args(&known, &signer, "notes");
            args[4].1 = bad.into_bytes();
            let err = check_args(&rig, "application", &args).unwrap_err();
            assert_eq!(
                invalid_on(&err),
                ("in".into(), say::not_application_form("notes"))
            );
        }
    }
    // Statement arguments sent to kind:application, and the reverse.
    let mut args = application_args(&known, &id(&known), "notes");
    args.push(("statement".into(), b"x".to_vec()));
    assert_eq!(
        invalid_on(&check_args(&rig, "application", &args).unwrap_err()).0,
        "statement"
    );
    let mut args = package_args("script", &known);
    args.push(("value".into(), b"x".to_vec()));
    assert_eq!(
        invalid_on(&check_args(&rig, "script", &args).unwrap_err()).0,
        "value"
    );
    // Another algorithm: the not-accepted sentence at once, with no verify.
    let before = rig.verifies().len();
    let mut args = application_args(&known, &id(&known), "notes");
    args[2].1 = b"es256".to_vec();
    assert_eq!(
        denied(&check_args(&rig, "application", &args).unwrap_err()),
        say::not_accepted(&id(&known))
    );
    assert_eq!(rig.verifies().len(), before);
}

// Review finding 1.
#[test]
fn an_entry_not_trusted_for_application_is_absent_to_the_application_check() {
    let (rig, k) = acme_rig(&["script"]);
    let err = check_args(&rig, "application", &application_args(&k, &id(&k), "notes")).unwrap_err();
    assert_eq!(denied(&err), say::not_accepted(&id(&k)));
    let seen = rig.verifies().last().cloned().unwrap();
    assert!(
        !seen.args.contains_key("key"),
        "verified against the decoy, as an absent id is"
    );
    assert_eq!(rig.verifications(), 1);
}

fn p256_pem() -> String {
    use p256::pkcs8::EncodePublicKey as _;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).unwrap();
    let secret = p256::SecretKey::from_slice(&seed).unwrap();
    secret
        .public_key()
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
}

// Review finding 2.
#[test]
fn an_application_entry_with_a_key_that_is_not_ed25519_is_refused_at_load_and_on_a_sink() {
    let rig = Rig::new();
    let es = p256_pem();
    let es_id = ikigai_trust::id::read_public_key(&es).unwrap().id;
    let err = ikigai_trust::TrustSet::parse(
        file(&[entry(&es, "acme", &["application"], &[SRC])]).as_bytes(),
    )
    .unwrap_err();
    assert!(err.detail.contains("Ed25519"));
    ikigai_trust::TrustSet::parse(file(&[entry(&es, "acme", &["script"], &[SRC])]).as_bytes())
        .expect("fine for a script");
    let text = format!(
        "publisher = \"urn:iki:principal:name:acme\"\nkinds = [\"application\"]\nkey = {es:?}\n"
    );
    let err = rig
        .issue(
            Request::new(
                Verb::Sink,
                Iri::parse(format!("urn:iki:trust:signer:id:{es_id}")).unwrap(),
            )
            .with_arg("content", ArgRef::Inline(text.into_bytes())),
        )
        .unwrap_err();
    assert_eq!(
        invalid_on(&err),
        (
            "key".into(),
            say::application_key_not_ed25519(&es_id, "ES256")
        )
    );
    assert!(rig.host.file.lock().unwrap().is_none(), "nothing written");
}

// 19.
#[test]
fn source_entries_are_refused_or_canonicalized_as_stated() {
    let k = key();
    for bad in [
        "url:https://example.org/a/",
        "url:https://example.org/",
        "url:https://example.org/a\\b",
        "url:https://example.org//a",
        "url:https://example.org/a?x=1",
        "dir:/srv/a/",
        "dir:/srv/./a",
        "dir:/srv//a",
        "dir:relative",
    ] {
        let err = ikigai_trust::TrustSet::parse(
            file(&[entry(&pem(&k), "acme", &["script"], &[bad])]).as_bytes(),
        );
        assert!(err.is_err(), "{bad}");
    }
    // A backslash and an empty segment in a checked URL are refused too.
    let (rig, k) = acme_rig(&["script"]);
    let (st, sig) = script_package(&k, "report");
    for bad in [
        "url:https://example.org/scripts\\report",
        "url:https://example.org/scripts//report",
    ] {
        let err = check_script(&rig, &st, &sig, "report", bad, &script_digest()).unwrap_err();
        assert_eq!(invalid_on(&err).0, "source", "{bad}");
    }
    // An entry under a symbolic link matches the checked path under its target.
    let tmp = std::env::temp_dir().join(format!("ikigai-trust-19-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join("real/ui")).unwrap();
    #[cfg(unix)]
    {
        let link = tmp.join("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(tmp.join("real"), &link).unwrap();
        let rig = Rig::new();
        let entry_dir = format!("dir:{}/ui", link.to_str().unwrap());
        rig.write_file(&file(&[entry(
            &pem(&k),
            "acme",
            &["script"],
            &[&entry_dir],
        )]));
        let checked = format!(
            "dir:{}/ui",
            std::fs::canonicalize(tmp.join("real"))
                .unwrap()
                .to_str()
                .unwrap()
        );
        check_script(&rig, &st, &sig, "report", &checked, &script_digest())
            .expect("canonicalized alike");
        // An entry whose directory does not exist matches nothing.
        rig.write_file(&file(&[entry(
            &pem(&k),
            "acme",
            &["script"],
            &[&format!("dir:{}/gone", tmp.to_str().unwrap())],
        )]));
        assert!(check_script(&rig, &st, &sig, "report", &checked, &script_digest()).is_err());
    }
    std::fs::remove_dir_all(&tmp).ok();
}

// 20.
#[test]
fn a_script_named_daily_report_can_be_signed() {
    let (rig, k) = acme_rig(&["script"]);
    let (st, sig) = script_package(&k, "daily_report");
    check_script(&rig, &st, &sig, "daily_report", FETCHED, &script_digest()).expect("daily_report");
    // eval, as the name argument.
    let err = check_script(&rig, &st, &sig, "eval", FETCHED, &script_digest()).unwrap_err();
    assert_eq!(
        invalid_on(&err),
        ("name".into(), say::bad_name("eval", Kind::Script))
    );
    // eval, as the statement's name line.
    let st = statement("script", "eval", "acme", &id(&k), &script_digest());
    let sig = sign(&k, st.as_bytes());
    let err = check_script(&rig, &st, &sig, "report", FETCHED, &script_digest()).unwrap_err();
    assert_eq!(
        invalid_on(&err),
        ("name".into(), say::bad_name("eval", Kind::Script))
    );
}

#[test]
fn a_missing_signature_and_an_oversized_one_are_refused_before_the_trust_set() {
    let (rig, k) = acme_rig(&["script"]);
    let (st, _) = script_package(&k, "report");
    let err = check_script(&rig, &st, "", "report", FETCHED, &script_digest()).unwrap_err();
    assert_eq!(denied(&err), say::missing_signature("report"));
    let big = "x".repeat(16 * 1024 + 1);
    let err = check_script(&rig, &st, &big, "report", FETCHED, &script_digest()).unwrap_err();
    assert_eq!(
        invalid_on(&err),
        ("sig".into(), say::sig_unusable("report"))
    );
    assert!(rig.verifies().is_empty());
}

#[test]
fn the_names_need_their_capabilities() {
    let rig = Rig::new();
    let k = key();
    rig.write_file(&file(&[entry(&pem(&k), "acme", &["script"], &[SRC])]));
    let none = ikigai_core::Capability::scoped(Vec::<String>::new());
    for target in [
        "urn:iki:trust:signer".to_string(),
        "urn:iki:trust:signer:kind:script".to_string(),
        format!("urn:iki:trust:signer:id:{}", id(&k)),
        format!("urn:iki:trust:key:signer:{}", id(&k)),
        "urn:iki:trust:decoy:algorithm:ed25519".to_string(),
    ] {
        let r = futures::executor::block_on(rig.kernel.issue(
            Request::new(Verb::Source, Iri::parse(target.clone()).unwrap()),
            &none,
        ));
        assert!(matches!(r, Err(Error::Denied(_))), "{target}: {r:?}");
    }
    let read = ikigai_core::Capability::scoped([ikigai_trust::space::CAP_READ]);
    let del = futures::executor::block_on(rig.kernel.issue(
        Request::new(
            Verb::Delete,
            Iri::parse(format!("urn:iki:trust:signer:id:{}", id(&k))).unwrap(),
        ),
        &read,
    ));
    assert!(matches!(del, Err(Error::Denied(_))), "{del:?}");
    // A name that is not a signer id names nothing.
    let r = rig.issue(Request::new(
        Verb::Source,
        Iri::parse(format!("urn:iki:trust:signer:id:{}:key", id(&k))).unwrap(),
    ));
    assert!(matches!(r, Err(Error::NotFound(_))), "{r:?}");
}

#[test]
fn trust_id_prints_the_id_from_the_key_alone() {
    let k = key();
    assert_eq!(
        command::trust_id(&pem(&k)).unwrap(),
        format!("{}\n", id(&k))
    );
    // The same key, with other whitespace around its block, has the same id.
    let rewrapped = format!("\n\n  {}\n\n", pem(&k));
    assert_eq!(
        command::trust_id(&rewrapped).unwrap(),
        format!("{}\n", id(&k))
    );
    // A compressed and an uncompressed P-256 SPKI of one key have one id.
    let es = p256_pem();
    let public =
        <p256::PublicKey as p256::pkcs8::DecodePublicKey>::from_public_key_pem(&es).unwrap();
    let compressed = {
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;
        let point = public.to_encoded_point(true);
        let spki = spki::SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifierOwned {
                oid: spki::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
                parameters: Some(spki::ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7").into()),
            },
            subject_public_key: spki::der::asn1::BitString::from_bytes(point.as_bytes()).unwrap(),
        };
        use spki::der::EncodePem as _;
        spki.to_pem(spki::der::pem::LineEnding::LF).unwrap()
    };
    assert_ne!(compressed, es);
    assert_eq!(
        command::trust_id(&compressed).unwrap(),
        command::trust_id(&es).unwrap()
    );
    assert!(command::trust_id("not a key")
        .unwrap_err()
        .starts_with("This key cannot be read"));
}

#[test]
fn a_written_file_reads_back_as_the_same_set() {
    use futures::executor::block_on;
    let rig = Rig::new();
    block_on(command::add(&rig.kernel, &root(), &new_entry(&key()))).unwrap();
    let bytes = rig.host.file.lock().unwrap().clone().unwrap();
    let set = ikigai_trust::TrustSet::parse(&bytes).unwrap();
    assert_eq!(
        ikigai_trust::TrustSet::parse(set.render().as_bytes())
            .unwrap()
            .signers,
        set.signers
    );
    assert_eq!(
        block_on(command::list(&Rig::new().kernel, &root())).unwrap(),
        "This host trusts no signers.\n"
    );
}
