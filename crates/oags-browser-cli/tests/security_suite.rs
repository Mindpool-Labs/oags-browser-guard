#![forbid(unsafe_code)]
use ed25519_dalek::SigningKey;
use oags_browser_cli::{egress_proxy::Policy, mcp, operator, supervisor};
use oags_browser_core::{
    approval::*,
    grant::*,
    method_gate::*,
    tools::{DenyReason::*, ToolAction},
    url_guard::*,
    wire::*,
    CoreError,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    process::Command,
};

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn grant(now: u64, nonce: &str) -> oags_browser_core::Result<VerifiedGrant> {
    let v = parse(include_str!("../../../spec/vectors/grant_v1.json"))?;
    VerifiedGrant::accept(
        &v["object"].to_string(),
        &IssuerKeyring::from([("issuer-1".into(), key(1).verifying_key())]),
        SessionHandshake::new(&key(2).verifying_key(), nonce.into())?,
        now,
        0,
    )
}
#[test]
fn expired_and_replayed_grants() {
    assert_eq!(
        grant(1300, &"01".repeat(16)).err(),
        Some(CoreError::Expired)
    );
    assert_eq!(
        grant(1000, &"02".repeat(16)).err(),
        Some(CoreError::InvalidGrant)
    );
}
#[test]
fn pin_rejects_mixed_answers_and_mapped_addresses() {
    let p = Policy::default();
    let good = "1.1.1.1:443".parse().unwrap();
    assert_eq!(p.pin([good].into_iter()), Ok(good));
    for bad in [
        "127.0.0.1:443",
        "169.254.169.254:443",
        "[::ffff:127.0.0.1]:443",
        "[::1]:443",
        "[fe80::1]:443",
    ] {
        assert_eq!(
            p.pin([good, bad.parse().unwrap()].into_iter()),
            Err(UrlDenied)
        )
    }
}
fn origin() -> NormalizedOrigin {
    NormalizedOrigin::parse("https://example.org").unwrap()
}
fn local() -> MethodGate {
    MethodGate::read_only(ReadOnlyPolicy {
        allowed_origins: vec![origin()],
        allowed_read_path_prefixes: vec!["/dashboard".into()],
    })
}
#[test]
fn schemes_redirects_and_background() {
    let mut gate = local();
    let h = SemanticHeaders::default();
    let o = origin();
    let mut r = Request {
        method: "GET",
        url: "https://example.org/dashboard",
        headers: &h,
        body: BodyState::Bytes(&[]),
        initiating_origin: &o,
        is_form_submit: false,
        is_subresource: false,
    };
    assert_eq!(gate.inspect(&r, 0).err(), Some(BackgroundRequestDenied));
    gate.begin("a".into(), ToolAction::Navigate, 0).unwrap();
    assert!(matches!(gate.inspect(&r, 1), Ok(Decision::Read)));
    for url in [
        "file:///tmp",
        "chrome://settings",
        "javascript:alert(1)",
        "data:,text",
        "ws://example.org",
        "wss://example.org",
        "https://evil.example/dashboard",
        "https://example.org/dashboard2",
        "https://example.org/dashboard/%2e%2e/private",
    ] {
        r.url = url;
        assert_eq!(gate.inspect(&r, 2).err(), Some(UrlDenied))
    }
    r.url = "https://example.org/dashboard";
    r.method = "POST";
    assert_eq!(gate.inspect(&r, 3).err(), Some(ReadOnly));
    r.method = "GET";
    r.is_form_submit = true;
    assert_eq!(gate.inspect(&r, 4).err(), Some(ReadOnly));
    gate.finish(true).unwrap();
    assert_eq!(gate.begin("b".into(), ToolAction::Submit, 5), Err(ReadOnly));
}
#[test]
fn exact_approval_rejects_tampering_expiry_and_nonce_reuse() {
    let o = origin();
    let h = SemanticHeaders {
        content_type: Some("application/json".into()),
        ..Default::default()
    };
    let changed = SemanticHeaders {
        has_authorization_header: true,
        ..h.clone()
    };
    let mut gate = MethodGate::new(grant(1000, &"01".repeat(16)).unwrap());
    gate.begin("call".into(), ToolAction::Submit, 0).unwrap();
    for n in 0..4 {
        let mut r = Request {
            method: "POST",
            url: "https://example.org/save",
            headers: &h,
            body: BodyState::Bytes(b"{}"),
            initiating_origin: &o,
            is_form_submit: true,
            is_subresource: false,
        };
        let Decision::Pause(p) = gate.inspect(&r, 0).unwrap() else {
            panic!()
        };
        let mut a =
            parse(include_str!("../../../spec/vectors/approval_v1.json")).unwrap()["object"].take();
        a["pause_handle"] = json!(p.pause_handle);
        a["action_digest"] = json!(p.action_digest);
        a["signature_b64"] = json!(sign("oags.browser.approval.v1", &a, &key(1)).unwrap());
        let verified = gate.approve(&a.to_string(), 1010, 1).unwrap();
        match n {
            0 => r.body = BodyState::Bytes(b"[]"),
            1 => r.headers = &changed,
            _ => {}
        }
        let result = gate.release(verified, &r, 2);
        if n == 2 {
            let (reason, token) = result.unwrap().dispatch(60001).unwrap_err();
            assert_eq!(reason, Expired);
            gate.abort_mutation(token).unwrap()
        } else {
            assert_eq!(result.err(), Some(InvalidApproval))
        }
    }
}
#[test]
fn no_authority_or_eval_over_mcp() {
    for args in [
        json!({"grant":{}}),
        json!({"approval":"signed"}),
        json!({"action":"browser.submit"}),
        json!({"expression":"1"}),
    ] {
        assert_eq!(
            mcp::request(&json!({"name":"browser.snapshot","arguments":args})).err(),
            Some(InvalidRequest)
        )
    }
    assert_eq!(
        mcp::request(&json!({"name":"Runtime.evaluate"})).err(),
        Some(InvalidRequest)
    )
}
#[test]
fn profile_flags_and_fd_mapping() {
    for flag in ["--no-sandbox", "--remote-debugging-port=9222"] {
        assert_eq!(
            supervisor::validate(&[flag]).unwrap_err().to_string(),
            "UNSAFE_FLAGS"
        )
    }
    let profile = supervisor::Profile::new().unwrap();
    let path = profile.path().to_owned();
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o700);
    drop(profile);
    assert!(!path.exists());
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("fixture");
    fs::write(
        &bin,
        b"#!/bin/sh\nread -r text <&3\nprintf '%s' \"$text\" >&4\n",
    )
    .unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(supervisor::launch(&bin, Some("bad"), 1234).is_err());
    let (child, mut reader, mut writer) = supervisor::launch(&bin, None, 1234).unwrap();
    writer.write_all(b"frame\n").unwrap();
    let mut bytes = [0; 5];
    reader.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"frame");
    drop(child)
}
fn verify(path: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_oags-browser-guard"))
        .arg("verify-ledger")
        .arg("--ledger")
        .arg(path)
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn offline_chain_pins_and_uncertainty() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ledger");
    let mut records: Vec<Value> = parse(include_str!("../../../spec/vectors/ledger_chain_v1.json"))
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["object"].clone())
        .collect();
    let public = encode(key(1).verifying_key().as_bytes());
    let args = ["--issuer-pubkey", &public];
    fs::write(&path, json!(records).to_string()).unwrap();
    assert!(verify(&path, &args).status.success());
    records.pop();
    fs::write(&path, json!(records).to_string()).unwrap();
    let report = verify(&path, &args);
    assert_eq!(
        parse(std::str::from_utf8(&report.stdout).unwrap()).unwrap()["uncertain"],
        json!(["call-1"])
    );
    assert_eq!(
        verify(
            &path,
            &["--issuer-pubkey", &public, "--expected-min-seq", "2"]
        )
        .stderr,
        b"INVALID_LEDGER\n"
    );
    records[1]["tool_call_id"] = json!("changed");
    fs::write(&path, json!(records).to_string()).unwrap();
    assert_eq!(verify(&path, &args).stderr, b"INVALID_LEDGER\n")
}
#[test]
fn local_jsonl_needs_explicit_trust() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ledger");
    let p = tmp.path().join("policy");
    fs::write(
        &p,
        r#"{"allowed_origins":["https://example.org"],"allowed_read_path_prefixes":["/"]}"#,
    )
    .unwrap();
    drop(operator::session(None, Some(&p), &Default::default(), &path, None).unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
    assert!(verify(&path, &["--allow-unanchored-readonly"])
        .status
        .success());
    assert_eq!(
        verify(
            &path,
            &[
                "--issuer-pubkey",
                &encode(key(1).verifying_key().as_bytes())
            ]
        )
        .stderr,
        b"INVALID_LEDGER\n"
    );
    assert_eq!(
        verify(
            &path,
            &["--allow-unanchored-readonly", "--require-attestation"]
        )
        .stderr,
        b"INVALID_LEDGER\n"
    )
}

#[test]
fn operator_handshake_and_durable_checkpoint() {
    use oags_browser_core::receipt::ReceiptOutcome;
    use std::{
        io::{BufRead, BufReader},
        os::unix::net::UnixListener,
    };
    let tmp = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let socket = tmp.path().join("op");
    let ledger = tmp.path().join("ledger");
    let listener = UnixListener::bind(&socket).unwrap();
    let keys = operator::Keys {
        issuer_pubkey: Some(encode(key(1).verifying_key().as_bytes())),
        issuer_keyring: None,
    };
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(operator::session(Some(&socket), None, &keys, &ledger, None).is_err());
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let path = ledger.clone();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
        let mut next = || parse(&lines.next().unwrap().unwrap()).unwrap();
        let h = next();
        let now = oags_browser_transport::cdp_pipe::unix();
        let mut g =
            parse(include_str!("../../../spec/vectors/grant_v1.json")).unwrap()["object"].take();
        g["audience_sha256"] = h["audience_sha256"].clone();
        g["session_nonce"] = h["session_nonce"].clone();
        g["issued_at_unix"] = json!(now);
        g["expires_at_unix"] = json!(now + 300);
        g["signature_b64"] = json!(sign("oags.browser.grant.v1", &g, &key(1)).unwrap());
        writeln!(stream, "{g}").unwrap();
        let required = next();
        assert_eq!(required["type"], "ApprovalRequired");
        let mut a =
            parse(include_str!("../../../spec/vectors/approval_v1.json")).unwrap()["object"].take();
        for k in ["session_nonce", "audience_sha256"] {
            a[k] = g[k].clone()
        }
        for k in ["action_digest", "pause_handle"] {
            a[k] = required["request"][k].clone()
        }
        a["grant_sha256"] = json!(canonical_object_sha256(&g).unwrap());
        a["approved_at_unix"] = json!(now);
        a["expires_at_unix"] = json!(now + 60);
        a["signature_b64"] = json!(sign("oags.browser.approval.v1", &a, &key(1)).unwrap());
        writeln!(stream, "{a}").unwrap();
        let mut checkpoint = next();
        let contents = fs::read_to_string(path).unwrap();
        let intent = parse(contents.lines().last().unwrap()).unwrap();
        assert_eq!(intent["outcome"], "intent");
        assert_eq!(
            checkpoint["head_digest"],
            json!(canonical_object_sha256(&intent).unwrap())
        );
        assert_eq!(checkpoint["receipt_seq"], intent["seq"]);
        checkpoint["type"] = json!("ack");
        checkpoint["durable"] = json!(true);
        writeln!(stream, "{checkpoint}").unwrap();
    });
    let (mut session, _) = operator::session(Some(&socket), None, &keys, &ledger, None).unwrap();
    let ms = || session.started.elapsed().as_millis() as u64;
    let gate = &mut session.gate;
    gate.begin("a".into(), ToolAction::Submit, ms()).unwrap();
    let o = origin();
    let h = SemanticHeaders::default();
    let r = Request {
        url: "https://example.org/save",
        headers: &h,
        body: BodyState::Bytes(&[]),
        method: "POST",
        initiating_origin: &o,
        is_form_submit: true,
        is_subresource: false,
    };
    let Decision::Pause(a) = gate.inspect(&r, ms()).unwrap() else {
        panic!()
    };
    let reply = session.operator.approve(&a).unwrap();
    let approved = gate
        .approve(&reply, oags_browser_transport::cdp_pipe::unix(), ms())
        .unwrap();
    let signed = approved.signed().clone();
    let ticket = gate.release(approved, &r, ms()).unwrap();
    session
        .operator
        .record(
            Some("a"),
            ReceiptOutcome::Intent,
            None,
            Some(a.action_digest),
            Some(signed),
        )
        .unwrap();
    session.operator.checkpoint().unwrap();
    ticket.dispatch(ms()).unwrap().commit();
    peer.join().unwrap();
    drop(session);
    assert_eq!(
        operator::verify(&ledger, &keys, &Default::default())
            .unwrap()
            .uncertain_tool_calls,
        ["a"]
    );
}

#[test]
fn matching_digest_cannot_pin_a_script() {
    use sha2::{Digest, Sha256};
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("launcher");
    let bytes = b"#!/bin/sh\nexit 0\n";
    fs::write(&bin, bytes).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(supervisor::check(&bin, Some(&format!("{:x}", Sha256::digest(bytes)))).is_err());
}

#[cfg(feature = "live-chromium")]
#[test]
#[ignore = "requires OAGS_TEST_CHROMIUM_BIN and a sandbox-capable Chromium installation"]
fn chromium_pipe_blocks_wss_constructor() {
    let bin = std::env::var_os("OAGS_TEST_CHROMIUM_BIN")
        .expect("set OAGS_TEST_CHROMIUM_BIN to a sandbox-capable Chromium executable");
    let output = Command::new(env!("CARGO_BIN_EXE_oags-browser-guard"))
        .args(["doctor", "--chromium-bin"])
        .arg(bin)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["runtime_flags_verified"], true);
    assert_eq!(report["wss_constructor_blocked"], true);
    assert_eq!(report["digest_scope"], "launcher_executable");
}
