use super::*;
#[test]
fn ambiguous_input() {
    for s in [
        r#"{"a":[{"b":1,"\u0062":2}]}"#,
        "9007199254740992",
        "-9007199254740992",
        "1.1",
    ] {
        assert_eq!(wire::parse(s), Err(CoreError::InputAmbiguous));
    }
}
use crate::{approval::*, grant::*, method_gate::*, receipt::*, tools::*, url_guard::*, wire::*};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
const GRANT: &str = include_str!("../../../spec/vectors/grant_v1.json");
const APPROVAL: &str = include_str!("../../../spec/vectors/approval_v1.json");
const LEDGER: &str = include_str!("../../../spec/vectors/ledger_chain_v1.json");
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn keys() -> IssuerKeyring {
    IssuerKeyring::from([("issuer-1".into(), key(1).verifying_key())])
}
fn session() -> SessionHandshake {
    SessionHandshake::new(&key(2).verifying_key(), "01".repeat(16)).unwrap()
}
fn object(s: &str) -> Value {
    parse(s).unwrap()["object"].take()
}
fn resign(v: &mut Value, n: u8) {
    v["signature_b64"] = json!(sign(v["schema"].as_str().unwrap(), v, &key(n)).unwrap())
}
fn accept(v: &Value) -> Result<VerifiedGrant> {
    VerifiedGrant::accept(&v.to_string(), &keys(), session(), 1000, 0)
}
fn grant() -> VerifiedGrant {
    accept(&object(GRANT)).unwrap()
}
fn ledger() -> Vec<Value> {
    parse(LEDGER)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["object"].clone())
        .collect()
}
fn check(records: &[Value]) -> Result<VerificationReport> {
    verify_ledger(
        &json!(records).to_string(),
        &keys(),
        &VerificationOptions::default(),
    )
}
fn origin() -> NormalizedOrigin {
    NormalizedOrigin::parse("https://example.org").unwrap()
}
#[test]
fn utf16_order_and_null() {
    let v = parse(include_str!("../../../spec/vectors/jcs_utf16_sort.json")).unwrap();
    assert_eq!(
        canonical(&v["object"]).unwrap(),
        v["canonical"].as_str().unwrap().as_bytes()
    );
    assert_ne!(canonical(&json!({"k":null})), canonical(&json!({})));
    assert!(canonical(&json!([1.2])).is_err());
    assert!(parse("9007199254740991").is_ok());
}
#[test]
fn base64_and_digest() {
    assert_eq!(encode(&[251, 255]), "+/8=");
    for bad in ["+/8", "+/8==", "+/9=", "-_8=", "+/8=\n", "AB=="] {
        assert!(decode(bad).is_err())
    }
    for s in ["A".repeat(64), "0".repeat(63), "f".repeat(65)] {
        assert!(DigestSha256::try_from(format!("sha-256:{s}")).is_err())
    }
}
#[test]
fn golden_signatures() {
    let mut vectors = vec![parse(GRANT).unwrap(), parse(APPROVAL).unwrap()];
    vectors.extend(parse(LEDGER).unwrap().as_array().unwrap().clone());
    for v in vectors {
        let o = &v["object"];
        let tag = o["schema"].as_str().unwrap();
        let sk = key(v["seed_byte"].as_u64().unwrap() as u8);
        assert_eq!(encode(&canonical(o).unwrap()), v["canonical_b64"]);
        assert_eq!(encode(&preimage(tag, o).unwrap()), v["preimage_b64"]);
        assert_eq!(canonical_object_sha256(o).unwrap().to_string(), v["digest"]);
        assert_eq!(sign(tag, o, &sk).unwrap(), o["signature_b64"]);
        verify(tag, o, &sk.verifying_key()).unwrap();
        assert!(
            verify(domain_tags::GRANT_V1, o, &sk.verifying_key()).is_err()
                || tag == domain_tags::GRANT_V1
        );
    }
}
#[test]
fn signed_policy_rejections() {
    for (name, value) in [
        ("extra", json!(true)),
        ("allowed_origins", json!([])),
        ("allowed_origins", json!(["https://Example.org:443"])),
        ("allowed_read_path_prefixes", Value::Null),
        ("allowed_read_path_prefixes", json!(["/a/../b"])),
        ("allowed_ip_cidrs", json!(["0.0.0.0/0"])),
        ("allowed_actions", json!(["browser.wait", "browser.wait"])),
        ("max_snapshot_bytes", json!(65537)),
        ("issued_at_unix", json!(1031)),
        ("expires_at_unix", json!(4601)),
        ("expires_at_unix", json!(1000)),
        ("session_nonce", json!("aa".repeat(16))),
        ("audience_sha256", json!(sha256(b"x"))),
    ] {
        let mut v = object(GRANT);
        v[name] = value;
        resign(&mut v, 1);
        assert!(accept(&v).is_err(), "{name}")
    }
    for field in [
        "allowed_ip_cidrs",
        "allowed_subresource_origins",
        "allowed_read_path_prefixes",
    ] {
        let mut v = object(GRANT);
        v.as_object_mut().unwrap().remove(field);
        resign(&mut v, 1);
        assert!(accept(&v).is_err(), "{field}")
    }
}
#[test]
fn grant_clock_and_pins() {
    let s = object(GRANT).to_string();
    assert!(VerifiedGrant::accept(&s, &IssuerKeyring::new(), session(), 1000, 0).is_err());
    assert!(VerifiedGrant::accept(&s, &keys(), session(), 1300, 0).is_err());
    let g = VerifiedGrant::accept(&s, &keys(), session(), 1299, 50).unwrap();
    assert!(g.check_live(49).is_err());
    g.check_live(1049).unwrap();
    assert!(g.check_live(1050).is_err());
}
#[test]
fn reservation_ownership_and_rollback() {
    let g = grant();
    let mut b = SessionBudgets::new(g.policy());
    let t = b.reserve_tool(ToolAction::Navigate).unwrap();
    assert!(b.reserve_tool(ToolAction::Navigate).is_err());
    assert_eq!(b.remaining(), [3, 0, 1]);
    b.release(t).unwrap();
    assert_eq!(b.remaining(), [4, 1, 1]);
    b.reserve_mutation().unwrap().commit();
    assert!(b.reserve_mutation().is_err());
    let t = b.reserve_tool(ToolAction::Snapshot).unwrap();
    assert!(SessionBudgets::new(g.policy()).release(t).is_err());
}
#[test]
fn origins_and_segment_boundaries() {
    assert_eq!(
        NormalizedOrigin::parse("HTTPS://BÜCHER.example:443")
            .unwrap()
            .as_str(),
        "https://xn--bcher-kva.example"
    );
    for bad in [
        "http://example.org",
        "https://@example.org",
        "https://a@example.org",
        "https://example.org.",
        "https://*.example.org",
        "https://example.org/path",
        "https://example.org?query",
        "https://example.org#fragment",
        "https://example.org%2e",
        "https://example.org\\x",
    ] {
        assert!(NormalizedOrigin::parse(bad).is_err(), "{bad}")
    }
    let g = grant();
    let p = g.policy();
    for path in ["/dashboard", "/dashboard/123", "/other/../%64ashboard?x=1"] {
        check_navigation(
            &format!("https://example.org{path}"),
            &p.allowed_origins,
            &p.allowed_read_path_prefixes,
        )
        .unwrap();
    }
    for path in [
        "/dashboard-admin",
        "/dashboard/%2e%2e/x",
        "/dashboard/%00",
        "/dashboard/%",
        "/dashboard/%2F",
        "/dashboard/%5c",
        "/dashboard/%zz/../a",
    ] {
        assert!(
            check_redirect(
                &format!("https://example.org{path}"),
                &p.allowed_origins,
                &p.allowed_read_path_prefixes
            )
            .is_err(),
            "{path}"
        )
    }
    for scheme in [
        "file",
        "chrome",
        "chrome-extension",
        "devtools",
        "javascript",
        "data",
        "view-source",
        "ws",
        "wss",
        "blob",
        "http",
    ] {
        assert!(check_navigation(
            &format!("{scheme}://example.org/dashboard"),
            &p.allowed_origins,
            &p.allowed_read_path_prefixes
        )
        .is_err())
    }
    assert!(check_navigation("https://example.org/", &p.allowed_origins, &[]).is_err());
    check_subresource(
        "https://static.example.org/image",
        &p.allowed_origins,
        &p.allowed_subresource_origins,
    )
    .unwrap();
}
#[test]
fn loopback_fixture_only() {
    for port in [0, 1234, 4321] {
        let pin = TestLoopbackPin {
            fixture_port: port,
            proxy_port: 1234,
        };
        assert_eq!(
            pin.origin(&format!("http://127.0.0.1:{port}")).is_ok(),
            port == 4321
        )
    }
}
#[test]
fn address_policy() {
    let nets = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
        .map(|s| PrivateCidr::try_from(s.to_string()).unwrap());
    for s in [
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "0.1.2.3",
        "100.64.1.1",
        "127.0.0.1",
        "169.254.0.1",
        "::",
        "::1",
        "fe80::2",
        "64:ff9b::1",
        "224.0.0.1",
        "ff00::1",
        "255.255.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "240.0.0.1",
        "2001:db8::1",
        "fec0::1",
    ] {
        assert!(!ip_allowed(s.parse().unwrap(), &nets), "{s}")
    }
    for s in [
        "::ffff:10.0.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "fd00::1",
    ] {
        let ip = s.parse().unwrap();
        assert!(!ip_allowed(ip, &[]));
        assert!(ip_allowed(ip, &nets))
    }
    for s in ["8.8.8.8", "2606:4700:4700::1111"] {
        assert!(ip_allowed(s.parse().unwrap(), &[]))
    }
    for s in [
        "10.0.0.0/7",
        "172.16.0.1/16",
        "127.0.0.0/8",
        "::/0",
        "8.8.8.8/32",
    ] {
        assert!(PrivateCidr::try_from(s.to_string()).is_err())
    }
}
#[test]
fn tools_and_secret_fields() {
    for v in [
        json!({"action":"browser.wait","timeout_ms":15001}),
        json!({"action":"browser.snapshot","extra":1}),
        json!({"action":"browser.eval"}),
    ] {
        assert!(serde_json::from_value::<ToolRequest>(v).is_err())
    }
    let r: ToolRequest =
        serde_json::from_value(json!({"action":"browser.wait","timeout_ms":15000})).unwrap();
    assert_eq!(r.action(), ToolAction::Wait);
    let val: FillValue = serde_json::from_value(json!("secret")).unwrap();
    assert_eq!(format!("{val} {val:?}"), "[REDACTED] [REDACTED]");
    for hint in [
        "current-password",
        "new-password",
        "one-time-code",
        "section-blue billing CC-EXP",
        "cc-number",
        "cc-csc",
        "cc-exp-year",
    ] {
        assert!(FieldSecurityMeta {
            input_type: "text",
            name: "",
            id: "",
            autocomplete: hint
        }
        .check()
        .is_err())
    }
    assert!(FieldSecurityMeta {
        input_type: "PASSWORD",
        name: "",
        id: "",
        autocomplete: ""
    }
    .check()
    .is_err());
    let e = ElementRef {
        session_id: "s".into(),
        frame_id: "f".into(),
        doc_epoch: 1,
        node_id: 4,
    };
    e.check("s", "f", 1).unwrap();
    for (s, f, n) in [("x", "f", 1), ("s", "x", 1), ("s", "f", 2)] {
        assert!(e.check(s, f, n).is_err())
    }
}

fn headers() -> SemanticHeaders {
    SemanticHeaders {
        content_type: Some("application/json".into()),
        has_authorization_header: true,
        ..Default::default()
    }
}
fn request<'a>(h: &'a SemanticHeaders, o: &'a NormalizedOrigin) -> Request<'a> {
    Request {
        method: "POST",
        url: "https://example.org/save?q=1",
        headers: h,
        body: BodyState::Bytes(b"{}"),
        initiating_origin: o,
        is_form_submit: false,
        is_subresource: false,
    }
}
fn gate() -> MethodGate {
    let mut gate = MethodGate::new(grant());
    gate.begin("call-1".into(), ToolAction::Click, 10000)
        .unwrap();
    gate
}
fn pause(g: &mut MethodGate, r: &Request<'_>) -> Box<ApprovalRequired> {
    let Decision::Pause(p) = g.inspect(r, 10000).unwrap() else {
        panic!()
    };
    p
}
#[test]
fn exact_release_and_replay() {
    let mut g = gate();
    let h = headers();
    let o = origin();
    let r = request(&h, &o);
    let p = pause(&mut g, &r);
    let mut a = object(APPROVAL);
    assert_eq!(p.action_digest.to_string(), a["action_digest"]);
    let verified = g.approve(&a.to_string(), 1010, 10000).unwrap();
    let t = g.release(verified, &r, 10001).unwrap();
    g.abort_mutation(t.dispatch(10002).unwrap()).unwrap();
    assert!(g.approve(&a.to_string(), 1010, 10002).is_err());
    a["pause_handle"] = json!(pause(&mut g, &r).pause_handle);
    resign(&mut a, 1);
    let verified = g.approve(&a.to_string(), 1010, 10000).unwrap();
    assert_eq!(
        g.release(verified, &r, 10001).unwrap_err(),
        DenyReason::InvalidApproval
    );
}
#[test]
fn changed_request_aborts() {
    let h = headers();
    let o = origin();
    let changed = SemanticHeaders::default();
    for i in 0..6 {
        let mut g = gate();
        let mut r = request(&h, &o);
        pause(&mut g, &r);
        let a = g
            .approve(&object(APPROVAL).to_string(), 1010, 10000)
            .unwrap();
        match i {
            0 => r.method = "PUT",
            1 => r.url = "https://example.org/save?q=2",
            2 => r.body = BodyState::Bytes(b"x"),
            3 => r.headers = &changed,
            4 => r.is_form_submit = true,
            _ => r.is_subresource = true,
        }
        assert!(g.release(a, &r, 10001).is_err())
    }
}
#[test]
fn approval_constraints_and_deadlines() {
    let mut g = gate();
    let h = headers();
    let o = origin();
    let r = request(&h, &o);
    pause(&mut g, &r);
    for (k, v) in [
        ("expires_at_unix", json!(1071)),
        ("expires_at_unix", json!(1010)),
        ("approved_at_unix", json!(1041)),
        ("issuer_kid", json!("other")),
        ("grant_sha256", json!(sha256(b""))),
        ("session_nonce", json!("ab".repeat(16))),
        ("audience_sha256", json!(sha256(b""))),
        ("action_digest", json!(sha256(b""))),
        ("pause_handle", json!("other")),
        ("unknown", json!(null)),
    ] {
        let mut a = object(APPROVAL);
        a[k] = v;
        resign(&mut a, 1);
        assert!(g.approve(&a.to_string(), 1010, 10000).is_err(), "{k}")
    }
    let mut a = object(APPROVAL);
    a["expires_at_unix"] = json!(1011);
    resign(&mut a, 1);
    let verified = g.approve(&a.to_string(), 1010, 10000).unwrap();
    assert_eq!(
        g.release(verified, &r, 11000).unwrap_err(),
        DenyReason::Expired
    );
    let g = grant();
    let a: BrowserApprovalV1 = serde_json::from_value(object(APPROVAL)).unwrap();
    let verified = a
        .verify(&g, "pause-1", &a.action_digest, 1010, 299000)
        .unwrap();
    assert!(verified.check_live(300000).is_err());
}
#[test]
fn method_matrix_and_pending_bound() {
    let o = origin();
    let h = headers();
    let mut r = request(&h, &o);
    let mut g = MethodGate::new(grant());
    assert!(matches!(
        g.inspect(&r, 0),
        Err(DenyReason::BackgroundRequestDenied)
    ));
    g.begin("call".into(), ToolAction::Snapshot, 0).unwrap();
    for method in [
        "MOVE", "COPY", "PROPFIND", "MKCOL", "TRACE", "get", "CONNECT",
    ] {
        r.method = method;
        assert!(matches!(
            g.inspect(&r, 0),
            Err(DenyReason::UnsupportedHttpMethod)
        ))
    }
    r.url = "https://example.org/dashboard";
    r.body = BodyState::Bytes(b"");
    for m in ["GET", "HEAD", "OPTIONS"] {
        r.method = m;
        assert!(matches!(g.inspect(&r, 0), Ok(Decision::Read)))
    }
    r.body = BodyState::Bytes(b"{}");
    assert!(matches!(g.inspect(&r, 0), Ok(Decision::Pause(_))));
    for m in ["POST", "PUT", "PATCH", "DELETE"] {
        r.method = m;
        assert!(matches!(g.inspect(&r, 0), Ok(Decision::Pause(_))))
    }
    for b in [BodyState::Unavailable, BodyState::Oversized] {
        r.body = b;
        assert!(matches!(
            g.inspect(&r, 0),
            Err(DenyReason::UninspectableRequestBody)
        ))
    }
    g.finish(true).unwrap();
    g.begin("next".into(), ToolAction::Submit, 0).unwrap();
    r.method = "GET";
    r.body = BodyState::Bytes(b"");
    for _ in 0..64 {
        assert!(matches!(g.inspect(&r, 0), Ok(Decision::Pause(_))))
    }
    assert!(matches!(g.inspect(&r, 0), Err(DenyReason::PendingLimit)));
    assert!(matches!(g.inspect(&r, 60000), Ok(Decision::Pause(_))));
}
fn readonly() -> ReadOnlyPolicy {
    ReadOnlyPolicy {
        allowed_origins: vec![origin()],
        allowed_read_path_prefixes: vec!["/".into()],
    }
}
#[test]
fn local_mode_denies_overrides() {
    let mut g = MethodGate::read_only(readonly());
    assert!(g.begin("id".into(), ToolAction::Fill, 0).is_err());
    g.begin("id".into(), ToolAction::Navigate, 0).unwrap();
    let o = origin();
    let h = headers();
    let mut r = request(&h, &o);
    assert!(matches!(g.inspect(&r, 0), Err(DenyReason::ReadOnly)));
    r.method = "GET";
    r.body = BodyState::Bytes(b"");
    r.is_form_submit = true;
    assert!(matches!(g.inspect(&r, 0), Err(DenyReason::ReadOnly)));
    for h in [
        SemanticHeaders {
            x_method_override: Some("".into()),
            ..headers()
        },
        SemanticHeaders {
            x_http_method_override: Some("DELETE".into()),
            ..headers()
        },
    ] {
        let mut r = request(&h, &o);
        r.method = "GET";
        r.body = BodyState::Bytes(b"");
        assert!(matches!(g.inspect(&r, 0), Err(DenyReason::ReadOnly)))
    }
}
#[test]
fn ax_filter_and_limits() {
    use dom_sanitizer::*;
    let id = json!({"session_id":"s","frame_id":"f","doc_epoch":1,"node_id":4});
    let input=json!([{"tag":"script"},{"tag":"STYLE"},{"tag":"#comment"},{"hidden":true},{"aria_hidden":true},{"tag":"iframe","origin":"https://other.org","ref_id":id,"children":[{"text":"secret"}]},{"tag":"button","ref_id":id}]).to_string();
    let run = |l| sanitize(input.as_bytes(), origin(), 1, &[], l).unwrap();
    let d = Limits::default();
    let s = run(d);
    assert!(!s.incomplete);
    assert_eq!(s.stripped_hidden_node_count, 5);
    assert_eq!(s.nodes.len(), 2);
    assert_eq!(s.nodes[0].text, "iframe(https://other.org)");
    assert!(s.nodes[0].ref_id.is_none() && s.nodes[0].children.is_empty());
    assert!(s.nodes[1].ref_id.is_some());
    let size = serde_json::to_vec(&s).unwrap().len();
    assert!(
        !run(Limits {
            max_output_bytes: size,
            ..d
        })
        .incomplete
    );
    for l in [
        Limits {
            max_input_bytes: 1,
            ..d
        },
        Limits { max_nodes: 7, ..d },
        Limits { max_depth: 1, ..d },
        Limits {
            max_string_len: 5,
            ..d
        },
        Limits {
            max_output_bytes: size - 1,
            ..d
        },
    ] {
        let s = run(l);
        assert!(s.incomplete && s.nodes.is_empty())
    }
}
#[test]
fn chain_roundtrip_and_pins() {
    let v = ledger();
    let mut chain = LedgerChain::new(
        serde_json::from_value(v[0].clone()).unwrap(),
        key(2),
        &keys(),
    )
    .unwrap();
    for item in &v[1..] {
        chain
            .append(serde_json::from_value(item.clone()).unwrap())
            .unwrap();
    }
    assert_eq!(chain.bytes(), canonical(&json!(v)).unwrap());
    let opts = VerificationOptions {
        expected_min_seq: Some(2),
        expected_ledger_id: Some("ledger-1"),
        expected_head_digest: Some(chain.head()),
        require_anchored: true,
        ..Default::default()
    };
    let report =
        verify_ledger(std::str::from_utf8(chain.bytes()).unwrap(), &keys(), &opts).unwrap();
    assert_eq!(report.trust_mode, LedgerTrustMode::IssuerAnchored);
    assert!(report.uncertain_tool_calls.is_empty());
    assert_eq!(check(&v[..2]).unwrap().uncertain_tool_calls, ["call-1"]);
    for opts in [
        VerificationOptions {
            expected_min_seq: Some(3),
            ..Default::default()
        },
        VerificationOptions {
            expected_ledger_id: Some("other"),
            ..Default::default()
        },
        VerificationOptions {
            expected_head_digest: Some(&sha256(b"")),
            ..Default::default()
        },
        VerificationOptions {
            require_attestation: true,
            ..Default::default()
        },
    ] {
        assert!(verify_ledger(&json!(v).to_string(), &keys(), &opts).is_err())
    }
    chain.terminate().unwrap();
    assert!(chain.terminate().is_err());
}
#[test]
fn signed_chain_tampering() {
    for (idx, k, value) in [
        (0, "seq", json!(1)),
        (0, "grant_sha256", json!(sha256(b""))),
        (1, "approval", Value::Null),
        (1, "action_digest", json!(sha256(b""))),
        (1, "origin", json!("https://example.org/?secret")),
        (1, "prev_receipt_sha256", json!(sha256(b""))),
        (1, "seq", json!(2)),
        (2, "approval", object(APPROVAL)),
    ] {
        let mut v = ledger();
        v[idx][k] = value;
        resign(&mut v[idx], 2);
        assert!(check(&v[..=idx]).is_err(), "{k}")
    }
    let mut v = ledger();
    v[2]["approval"] = object(APPROVAL);
    v[2]["outcome"] = json!("intent");
    resign(&mut v[2], 2);
    assert_eq!(check(&v).unwrap_err(), CoreError::Replay);
    let mut v = ledger();
    v[1]["approval"]["nonce"] = json!("edited");
    resign(&mut v[1], 2);
    assert!(check(&v[..2]).is_err());
    let mut v = ledger();
    v[2]["signature_b64"] = v[1]["signature_b64"].clone();
    assert!(check(&v).is_err());
}
#[test]
fn local_ledger_and_attestation() {
    let mut g = ledger().remove(0);
    g["grant"] = Value::Null;
    g["grant_sha256"] = Value::Null;
    g["readonly_policy_sha256"] = json!(readonly().readonly_policy_sha256().unwrap());
    g["attestation_ref"] = json!("evidence");
    resign(&mut g, 2);
    let input = json!([g]).to_string();
    let empty = IssuerKeyring::new();
    assert_eq!(
        verify_ledger(&input, &empty, &VerificationOptions::default())
            .unwrap()
            .trust_mode,
        LedgerTrustMode::UnanchoredReadOnly
    );
    assert!(verify_ledger(&input, &keys(), &VerificationOptions::default()).is_err());
    assert!(verify_ledger(
        &input,
        &empty,
        &VerificationOptions {
            require_anchored: true,
            ..Default::default()
        }
    )
    .is_err());
    struct Mock;
    impl AttestationVerifier for Mock {
        fn verify(&self, e: &str, n: &str, k: &str) -> bool {
            e == "evidence" && n == session().session_nonce && k == session().session_pubkey_b64
        }
    }
    let opts = VerificationOptions {
        require_attestation: true,
        attestation: Some(&Mock),
        ..Default::default()
    };
    assert!(verify_ledger(&input, &empty, &opts).unwrap().attested);
}

#[test]
fn literal_addresses_cannot_bypass_policy() {
    for host in [
        "127.0.0.1",
        "[::ffff:127.0.0.1]",
        "10.0.0.1",
        "169.254.169.254",
    ] {
        let url = format!("https://{host}");
        let o = NormalizedOrigin::parse(&url).unwrap();
        let mut gate = MethodGate::read_only(ReadOnlyPolicy {
            allowed_origins: vec![o.clone()],
            allowed_read_path_prefixes: vec!["/".into()],
        });
        gate.begin("id".into(), ToolAction::Navigate, 0).unwrap();
        let h = headers();
        let mut r = request(&h, &o);
        r.url = &url;
        r.method = "GET";
        r.body = BodyState::Bytes(b"");
        assert!(matches!(gate.inspect(&r, 0), Err(DenyReason::UrlDenied)));
    }
}
#[test]
fn approval_wire_requires_an_object() {
    let a = object(APPROVAL);
    let array: Vec<_> = [
        "schema",
        "approval_id",
        "nonce",
        "issuer_kid",
        "grant_sha256",
        "audience_sha256",
        "session_nonce",
        "pause_handle",
        "action_digest",
        "approved_at_unix",
        "expires_at_unix",
        "signature_b64",
    ]
    .iter()
    .map(|name| a[*name].clone())
    .collect();
    let mut g = gate();
    pause(&mut g, &request(&headers(), &origin()));
    assert!(g.approve(&json!(array).to_string(), 1010, 10000).is_err());
}

#[test]
fn embedded_approval_must_match_genesis_even_with_valid_signatures() {
    for field in [
        "audience_sha256",
        "grant_sha256",
        "session_nonce",
        "issuer_kid",
        "action_digest",
    ] {
        let mut v = ledger();
        let a = &mut v[1]["approval"];
        a[field] = match field {
            "issuer_kid" => json!("other"),
            "session_nonce" => json!("02".repeat(16)),
            _ => json!(sha256(b"other")),
        };
        resign(a, 1);
        resign(&mut v[1], 2);
        assert!(check(&v[..2]).is_err(), "{field}");
    }
    let mut v = ledger();
    v[0]["grant"]["grant_id"] = json!("replaced");
    v[0]["grant_sha256"] = json!(canonical_object_sha256(&v[0]["grant"]).unwrap());
    resign(&mut v[0], 2);
    assert!(check(&v[..1]).is_err());
}
#[test]
fn large_snapshot_has_no_refs() {
    let data = json!([{"tag":"button","ref_id":{"session_id":"s","frame_id":"f","doc_epoch":1,"node_id":1},"text":"a".repeat(65536)}]);
    let limits = dom_sanitizer::Limits {
        max_string_len: 100000,
        max_output_bytes: 100000,
        ..Default::default()
    };
    let output =
        dom_sanitizer::sanitize(data.to_string().as_bytes(), origin(), 1, &[], limits).unwrap();
    assert!(output.incomplete && output.nodes.is_empty());
}

#[test]
fn audit_path_parameters() {
    for path in [
        "%252e%252e/admin",
        "..;/admin",
        "%2e%2e%3b/admin",
        ".;x/admin",
    ] {
        assert!(
            check_navigation(
                &format!("https://example.org/dashboard/{path}"),
                &[origin()],
                &["/dashboard".into()]
            )
            .is_err(),
            "{path}"
        );
    }
}
#[test]
fn audit_read_methods_with_body() {
    let (h, o) = (headers(), origin());
    let mut r = request(&h, &o);
    r.url = "https://example.org/dashboard";
    let mut local = MethodGate::read_only(readonly());
    local.begin("id".into(), ToolAction::Navigate, 0).unwrap();
    for method in ["GET", "HEAD", "OPTIONS"] {
        r.method = method;
        assert!(matches!(gate().inspect(&r, 10000), Ok(Decision::Pause(_))));
        assert!(matches!(local.inspect(&r, 0), Err(DenyReason::ReadOnly)));
    }
}
#[test]
fn audit_screenshot_opt_in() {
    assert!(!readonly().permits(ToolAction::Screenshot));
}
#[test]
fn audit_genesis_audience() {
    let mut v = ledger();
    assert_eq!(
        v[0]["audience_sha256"],
        json!(audience_sha256(key(2).verifying_key().as_bytes()))
    );
    v[0]["audience_sha256"] = json!(sha256(b"wrong"));
    resign(&mut v[0], 2);
    assert_eq!(check(&v[..1]).unwrap_err(), CoreError::InvalidLedger);
}
#[test]
fn audit_signed_keys() {
    for (index, field) in [
        (1, "reason_code"),
        (2, "approval"),
        (0, "attestation_ref"),
        (0, "readonly_policy_sha256"),
    ] {
        let mut v = ledger();
        assert_eq!(
            v[index].as_object_mut().unwrap().remove(field),
            Some(Value::Null)
        );
        resign(&mut v[index], 2);
        assert!(check(&v[..=index]).is_err(), "{field}");
    }
}
#[test]
fn audit_unmatched_terminal() {
    for outcome in ["executed", "aborted"] {
        for (field, value) in [
            ("tool_call_id", json!("other")),
            ("tool_call_id", Value::Null),
            ("action_digest", json!(sha256(b"other"))),
            ("action_digest", Value::Null),
        ] {
            let mut v = ledger();
            v[2]["outcome"] = json!(outcome);
            v[2][field] = value;
            resign(&mut v[2], 2);
            assert_eq!(check(&v).unwrap_err(), CoreError::InvalidLedger);
        }
    }
}
#[test]
fn audit_preview() {
    let o = origin();
    for (mime, body, expected) in [
        (
            "application/json",
            r#"{"item":2}"#,
            json!({"json":{"item":2}}),
        ),
        (
            "application/x-www-form-urlencoded; charset=UTF-8",
            "a=one+two&a=%33",
            json!({"form":[["a", "one two"], ["a", "3"]]}),
        ),
        ("", "", json!({"empty":true})),
    ] {
        let h = SemanticHeaders {
            content_type: Some(mime.into()),
            ..headers()
        };
        let mut r = request(&h, &o);
        r.body = BodyState::Bytes(body.as_bytes());
        assert_eq!(pause(&mut gate(), &r).structured_body_preview, expected);
    }
}
#[test]
fn audit_uninspectable() {
    let o = origin();
    for (mime, body) in [
        ("text/plain", "x"),
        ("application/json\r\n", "{}"),
        ("", "x"),
        ("application/json", "{"),
        ("application/json", r#"{"x":1,"x":2}"#),
        ("application/x-www-form-urlencoded", "a=%ff"),
        ("application/x-www-form-urlencoded", "a=%"),
    ] {
        let h = SemanticHeaders {
            content_type: Some(mime.into()),
            ..headers()
        };
        let mut r = request(&h, &o);
        r.body = BodyState::Bytes(body.as_bytes());
        assert!(matches!(
            gate().inspect(&r, 10000),
            Err(DenyReason::UninspectableRequestBody)
        ));
    }
}
#[test]
fn audit_checkpoint_expiry() {
    let (h, o) = (headers(), origin());
    let r = request(&h, &o);
    for (start, end) in [(10000, 70000), (299000, 300000)] {
        let mut g = gate();
        g.inspect(&r, start).unwrap();
        let a = g
            .approve(&object(APPROVAL).to_string(), 1010, start)
            .unwrap();
        let ticket = g.release(a, &r, start + 1).unwrap();
        let (reason, reservation) = ticket.dispatch(end).unwrap_err();
        assert_eq!(reason, DenyReason::Expired);
        g.abort_mutation(reservation).unwrap();
    }
}

#[test]
fn golden_action_and_string_escaping() {
    let approval = parse(APPROVAL).unwrap();
    assert_eq!(
        canonical_object_sha256(&approval["action"])
            .unwrap()
            .to_string(),
        approval["object"]["action_digest"]
    );
    let v = parse(include_str!(
        "../../../spec/vectors/jcs_string_escaping.json"
    ))
    .unwrap();
    assert_eq!(
        canonical(&v["object"]).unwrap(),
        v["canonical"].as_str().unwrap().as_bytes()
    );
}

#[test]
fn released_mutation_spends_tool_budget() {
    let mut g = gate();
    let (h, o) = (headers(), origin());
    let r = request(&h, &o);
    pause(&mut g, &r);
    let a = g
        .approve(&object(APPROVAL).to_string(), 1010, 10000)
        .unwrap();
    g.release(a, &r, 10001)
        .unwrap()
        .dispatch(10002)
        .unwrap()
        .commit();
    g.finish(false).unwrap();
    for n in 2..=4 {
        g.begin(format!("call-{n}"), ToolAction::Click, 10003)
            .unwrap();
        g.finish(true).unwrap();
    }
    assert_eq!(
        g.begin("call-5".into(), ToolAction::Click, 10004),
        Err(DenyReason::BudgetExceeded)
    );
}
#[test]
fn grant_checks_both_literal_lists() {
    for field in ["allowed_origins", "allowed_subresource_origins"] {
        for (host, ok) in [
            ("127.0.0.1", false),
            ("10.2.0.1", false),
            ("10.1.0.1", true),
        ] {
            let mut v = object(GRANT);
            v[field] = json!([format!("https://{host}")]);
            resign(&mut v, 1);
            assert_eq!(accept(&v).is_ok(), ok);
        }
    }
}
#[test]
fn fill_checks_target_and_identifier() {
    let mut v = object(GRANT);
    v["allowed_actions"] = json!(["browser.fill"]);
    resign(&mut v, 1);
    let mut g = MethodGate::new(accept(&v).unwrap());
    let field = FieldSecurityMeta {
        name: "firstName",
        id: "user-name",
        input_type: "text",
        autocomplete: "",
    };
    assert_eq!(
        g.begin("id".into(), ToolAction::Fill, 0),
        Err(DenyReason::ActionDenied)
    );
    for id in ["a/b", "has space", &"a".repeat(129)] {
        assert_eq!(
            g.begin_fill(id.into(), &field, 0),
            Err(DenyReason::ActionDenied)
        );
    }
    for token in [
        "password", "passwd", "pwd", "secret", "token", "otp", "cvv", "cvc", "ssn",
    ] {
        let name = format!("user_{}_field", token.to_uppercase());
        for bad in [
            FieldSecurityMeta {
                name: &name,
                ..field
            },
            FieldSecurityMeta { id: &name, ..field },
        ] {
            assert_eq!(
                g.begin_fill("id".into(), &bad, 0),
                Err(DenyReason::SecretField)
            );
        }
    }
    g.begin_fill("id".into(), &field, 0).unwrap();
}
#[test]
fn opaque_embeds_and_snapshot_budget() {
    use dom_sanitizer::*;
    let data:Vec<_>=["frame","OBJECT","embed","portal","fencedframe","template","noscript"].into_iter().map(|tag|json!({"tag":tag,"origin":"https://example.org","text":"hidden","ref_id":{"session_id":"s","frame_id":"f","doc_epoch":1,"node_id":2},"children":[{"text":"hidden"}]})).collect();
    let bytes = serde_json::to_vec(&data).unwrap();
    let run = |limits| sanitize(&bytes, origin(), 1, &[origin()], limits).unwrap();
    let limits = Limits::default();
    let s = run(limits);
    assert_eq!(s.nodes.len(), 5);
    assert_eq!(s.stripped_hidden_node_count, 2);
    assert!(s
        .nodes
        .iter()
        .all(|n| n.children.is_empty() && n.ref_id.is_none() && !n.text.contains("hidden")));
    let cap = serde_json::to_vec(&s).unwrap().len() - 1;
    assert!(run(limits.with_snapshot_limit(cap as u64)).incomplete);
    assert_eq!(
        limits
            .with_snapshot_limit(10)
            .with_snapshot_limit(20)
            .max_output_bytes,
        10
    );
}
#[test]
fn preview_rejects_lossy_numbers() {
    for number in ["0.1", "1.00000000000000001", "1e-999", "9007199254740990.5"] {
        let body = format!(r#"{{"values":["12.3",{number}]}}"#);
        assert_eq!(
            body_preview(&headers(), body.as_bytes()),
            Err(DenyReason::UninspectableRequestBody),
            "{number}"
        );
    }
    assert!(body_preview(&headers(), br#"["0.1",1.25,-125e-2,0.00]"#).is_ok());
}

#[test]
fn preview_limits_and_decimals() {
    let h = headers();
    assert_eq!(
        body_preview(&h, br#"{"price":1.25}"#).unwrap(),
        json!({"json":{"price":1.25}})
    );
    let large = json!("x".repeat(MAX_PREVIEW_BYTES)).to_string();
    assert_eq!(
        body_preview(&h, large.as_bytes()),
        Err(DenyReason::UninspectableRequestBody)
    );
    let form = SemanticHeaders {
        content_type: Some("application/x-www-form-urlencoded".into()),
        ..h
    };
    assert_eq!(
        body_preview(&form, &b"a=b&".repeat(1500)),
        Err(DenyReason::UninspectableRequestBody)
    );
}

#[test]
fn writer_rejects_unmatched_terminal_without_advancing() {
    let v = ledger();
    let mut chain = LedgerChain::new(
        serde_json::from_value(v[0].clone()).unwrap(),
        key(2),
        &keys(),
    )
    .unwrap();
    let head = chain.head().clone();
    let before = chain.bytes().to_vec();
    let end: ReceiptRecordV1 = serde_json::from_value(v[2].clone()).unwrap();
    assert_eq!(
        chain.append(end.clone()).unwrap_err(),
        CoreError::InvalidLedger
    );
    assert_eq!(chain.head(), &head);
    assert_eq!(chain.bytes(), before);
    chain
        .append(serde_json::from_value(v[1].clone()).unwrap())
        .unwrap();
    chain.append(end.clone()).unwrap();
    assert_eq!(chain.append(end).unwrap_err(), CoreError::InvalidLedger);
}

#[test]
fn snapshot_budget_from_verified_grant() {
    let mut raw = object(GRANT);
    raw["max_snapshot_bytes"] = json!(256);
    resign(&mut raw, 1);
    let limits = dom_sanitizer::Limits::from_grant(&accept(&raw).unwrap());
    let input = json!([{"text":"x".repeat(256)}]).to_string();
    let snapshot = dom_sanitizer::sanitize(input.as_bytes(), origin(), 1, &[], limits).unwrap();
    assert!(snapshot.incomplete);
    assert!(serde_json::to_vec(&snapshot).unwrap().len() <= 256);
}

#[test]
fn intercept_wire_is_closed() {
    let event = BrowserGuardInterceptV1::from(CoreError::BudgetExceeded);
    let expected =
        r#"{"allowed_alternative_code":"abort_action","guard_reason_code":"budget_exhausted"}"#;
    assert_eq!(canonical(&json!(event)).unwrap(), expected.as_bytes());
    assert_eq!(BrowserGuardInterceptV1::parse(expected), Ok(event));
    for bad in [
        r#"{"guard_reason_code":"budget_exhausted","allowed_alternative_code":"abort_action","dom":"<script>"}"#,
        r#"{"guard_reason_code":"https://example.org","allowed_alternative_code":"abort_action"}"#,
        r#"{"guard_reason_code":"budget_exhausted","allowed_alternative_code":"<button>"}"#,
        r#"{"guard_reason_code":"budget_exhausted","allowed_alternative_code":"none","allowed_alternative_code":"abort_action"}"#,
        r#"["budget_exhausted","abort_action"]"#,
    ] {
        assert!(
            serde_json::from_str::<BrowserGuardInterceptV1>(bad).is_err(),
            "{bad}"
        );
        assert_eq!(
            BrowserGuardInterceptV1::parse(bad),
            Err(CoreError::InputAmbiguous)
        );
    }
}

#[test]
fn intercept_excludes_request_content() {
    let (h, o) = (headers(), origin());
    let mut r = request(&h, &o);
    r.url = "https://example.org/save?token=private";
    r.body = BodyState::Bytes(br#"{"text":"<button>private</button>"}"#);
    let mut g = gate();
    for (form, reason) in [
        (false, "mutation_requires_approval"),
        (true, "form_submit_requires_approval"),
    ] {
        r.is_form_submit = form;
        let result = g.inspect(&r, 10000);
        assert_eq!(
            json!(BrowserGuardInterceptV1::from_inspection(&result, &r)),
            json!({
                "guard_reason_code":reason,"allowed_alternative_code":"request_operator_approval"
            })
        );
    }
    r.method = "TRACE";
    assert_eq!(
        json!(BrowserGuardInterceptV1::from_inspection(
            &g.inspect(&r, 10000),
            &r
        )),
        json!({
            "guard_reason_code":"method_not_allowed","allowed_alternative_code":"abort_action"
        })
    );
    r.method = "GET";
    r.url = "https://example.org/dashboard";
    r.is_form_submit = false;
    r.body = BodyState::Bytes(b"");
    assert_eq!(
        BrowserGuardInterceptV1::from_inspection(&g.inspect(&r, 10000), &r),
        None
    );
}
